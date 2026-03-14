from __future__ import annotations

import asyncio
import os
import sys
import time
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlparse

import schedule
import typer
import yaml
from rich.console import Console

from .core.cache import Cache, CacheConfig
from .core.engine import run_recon
from .output import formatter

app = typer.Typer(help="ReconX - Async reconnaissance toolkit.")

stderr_console = Console(stderr=True)


@dataclass
class AppConfig:
    shodan_api_key: str = ""
    virustotal_api_key: str = ""
    discord_webhook: str = ""
    threads: int = 50
    cache_ttl_hours: int = 24
    timeout_seconds: int = 5
    monitor_interval_hours: int = 6


def load_config() -> AppConfig:
    base_dir = os.path.dirname(__file__)
    cfg_path = os.path.join(base_dir, "config", "config.yaml")
    if not os.path.isfile(cfg_path):
        return AppConfig()
    with open(cfg_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return AppConfig(
        shodan_api_key=data.get("shodan_api_key", ""),
        virustotal_api_key=data.get("virustotal_api_key", ""),
        discord_webhook=data.get("discord_webhook", ""),
        threads=int(data.get("threads", 50)),
        cache_ttl_hours=int(data.get("cache_ttl_hours", 24)),
        timeout_seconds=int(data.get("timeout_seconds", 5)),
        monitor_interval_hours=int(data.get("monitor_interval_hours", 6)),
    )


def print_banner() -> None:
    banner = r"""
========================
       reconx
========================
"""
    stderr_console.print(f"[bold magenta]{banner}[/bold magenta]")
    stderr_console.print("[bold white]reconx[/bold white] - async reconnaissance toolkit\n")


def _normalize_target(raw: str) -> str:
    """Normalize a user-supplied target into a bare hostname/domain."""
    text = raw.strip()
    if "://" not in text:
        # Handle things like example.com/, example.com/path
        text = f"http://{text}"
    parsed = urlparse(text)
    host = parsed.netloc or parsed.path
    # Strip possible trailing slash or path fragments
    host = host.strip().strip("/")
    return host.lower()


def _parse_sources(sources: str) -> List[str]:
    if sources == "all":
        return ["shodan", "crtsh"]
    parts = [s.strip() for s in sources.split(",") if s.strip()]
    if "all" in parts:
        return ["shodan", "crtsh"]
    return parts


async def _run_single_scan(
    target: str,
    output_format: str,
    sources: str,
    threads: int,
    silent: bool,
    no_cache: bool,
    verify: bool,
    config: AppConfig,
) -> None:
    if not silent:
        print_banner()

    src_list = _parse_sources(sources)
    cache = Cache(config=CacheConfig(ttl_hours=config.cache_ttl_hours))

    result = await run_recon(
        target=target,
        sources=src_list,
        threads=threads or config.threads,
        use_cache=not no_cache,
        cache=cache,
        shodan_api_key=config.shodan_api_key,
        timeout_seconds=config.timeout_seconds,
    )

    entries = result["entries"]

    if silent:
        formatter.print_silent_subdomains(entries)
        return

    if output_format == "json":
        sys.stdout.write(formatter.format_json(entries) + "\n")
    elif output_format == "csv":
        sys.stdout.write(formatter.format_csv(entries))
    elif output_format == "md":
        sys.stdout.write(formatter.format_markdown(entries) + "\n")
    elif output_format == "nmap":
        formatter.print_nmap_style(entries)
    else:
        formatter.print_table(entries, show_previews=verify)


def _run_monitor_loop(
    target: str,
    sources: str,
    threads: int,
    no_cache: bool,
    config: AppConfig,
    webhook: Optional[str],
) -> None:
    import httpx

    cache = Cache(config=CacheConfig(ttl_hours=config.cache_ttl_hours))
    src_list = _parse_sources(sources)

    async def scan_and_get() -> dict:
        return await run_recon(
            target=target,
            sources=src_list,
            threads=threads or config.threads,
            use_cache=not no_cache,
            cache=cache,
            shodan_api_key=config.shodan_api_key,
            timeout_seconds=config.timeout_seconds,
        )

    def diff_and_notify() -> None:
        stderr_console.print(f"[yellow]Running scheduled scan for {target}[/yellow]", file=sys.stderr)
        current = asyncio.run(scan_and_get())
        entries = current["entries"]
        baseline = cache.load_baseline(target) or {"entries": []}
        baseline_entries = baseline.get("entries", [])

        def index_entries(entries_list):
            idx = {}
            for e in entries_list:
                key = (e.get("subdomain"), e.get("ip"))
                idx[key] = e
            return idx

        cur_idx = index_entries(entries)
        base_idx = index_entries(baseline_entries)

        new_subdomains = sorted(
            {k[0] for k in cur_idx.keys() if k not in base_idx and k[0] is not None}
        )
        new_ports = []
        new_vulns = []

        for key, cur in cur_idx.items():
            base = base_idx.get(key)
            if not base:
                continue
            cur_ports = set(cur.get("ports", []))
            base_ports = set(base.get("ports", []))
            added_ports = sorted(cur_ports - base_ports)
            if added_ports:
                new_ports.append({"subdomain": cur.get("subdomain"), "ports": added_ports})

            cur_cves = set(cur.get("cves", []))
            base_cves = set(base.get("cves", []))
            added_cves = sorted(cur_cves - base_cves)
            if added_cves:
                new_vulns.append({"subdomain": cur.get("subdomain"), "cves": added_cves})

        payload = {
            "target": target,
            "new_subdomains": new_subdomains,
            "new_ports": new_ports,
            "new_vulns": new_vulns,
        }

        if (new_subdomains or new_ports or new_vulns) and webhook:
            try:
                httpx.post(webhook, json=payload, timeout=10)
            except Exception:
                stderr_console.print(
                    "[red]Failed to send webhook notification[/red]", file=sys.stderr
                )

        cache.save_baseline(target, {"entries": entries})

    initial = asyncio.run(scan_and_get())
    cache.save_baseline(target, {"entries": initial["entries"]})
    stderr_console.print(
        f"[green]Initial baseline saved for {target}. Starting monitor loop every {config.monitor_interval_hours}h[/green]",
        file=sys.stderr,
    )

    schedule.every(config.monitor_interval_hours).hours.do(diff_and_notify)
    while True:
        schedule.run_pending()
        time.sleep(1)


@app.command()
def reconx(
    target: str = typer.Argument(..., help="Target domain or URL, e.g. example.com or https://example.com"),
    output_format: str = typer.Option(
        "nmap", "--output", "-o", help="Output format: nmap | table | json | csv | md"
    ),
    sources: str = typer.Option(
        "all",
        "--sources",
        "-s",
        help="Data sources to use: shodan,crtsh,all",
    ),
    threads: int = typer.Option(50, "--threads", "-t", help="Concurrency limit"),
    silent: bool = typer.Option(False, "--silent", help="Suppress banner, print only results"),
    verify: bool = typer.Option(False, "--verify", help="Include content previews for exposure findings"),
    monitor: bool = typer.Option(False, "--monitor", help="Enable monitor mode"),
    webhook: Optional[str] = typer.Option(
        None, "--webhook", help="Discord/Slack webhook URL for monitor mode"
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass SQLite cache"),
) -> None:
    """Run reconnaissance against a target."""
    normalized_target = _normalize_target(target)
    config = load_config()

    if monitor:
        if webhook is None:
            webhook = config.discord_webhook or None
        _run_monitor_loop(
            target=normalized_target,
            sources=sources,
            threads=threads,
            no_cache=no_cache,
            config=config,
            webhook=webhook,
        )
        return

    asyncio.run(
        _run_single_scan(
            target=normalized_target,
            output_format=output_format,
            sources=sources,
            threads=threads,
            silent=silent,
            no_cache=no_cache,
            verify=verify,
            config=config,
        )
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()


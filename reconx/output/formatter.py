from __future__ import annotations

import csv
import json
import sys
from io import StringIO
from typing import Any, Dict, List

from rich.console import Console
from rich.table import Table


def format_json(entries: List[Dict[str, Any]]) -> str:
    return json.dumps(entries, indent=2)


def format_csv(entries: List[Dict[str, Any]]) -> str:
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["Subdomain", "IP", "Ports", "CVEs", "Exposed Paths", "Risk"])
    for e in entries:
        paths = ",".join(sorted({ex["path"] for ex in e.get("exposures", [])}))
        writer.writerow(
            [
                e.get("subdomain", ""),
                e.get("ip", ""),
                ",".join(str(p) for p in e.get("ports", [])),
                ",".join(e.get("cves", [])),
                paths,
                e.get("risk", "INFO"),
            ]
        )
    return output.getvalue()


def format_markdown(entries: List[Dict[str, Any]]) -> str:
    lines = ["| Subdomain | IP | Ports | CVEs | Exposed Paths | Risk |", "|---|---|---|---|---|---|"]
    for e in entries:
        paths = ", ".join(sorted({ex["path"] for ex in e.get("exposures", [])}))
        line = (
            f"| {e.get('subdomain','')} | {e.get('ip','')} | "
            f"{','.join(str(p) for p in e.get('ports', []))} | "
            f"{','.join(e.get('cves', []))} | {paths} | {e.get('risk','INFO')} |"
        )
        lines.append(line)
    return "\n".join(lines)


def print_table(entries: List[Dict[str, Any]], show_previews: bool = False) -> None:
    console = Console()
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Subdomain")
    table.add_column("IP")
    table.add_column("Ports")
    table.add_column("CVEs")
    table.add_column("Exposed Paths")
    table.add_column("Risk")

    for e in entries:
        ports = ",".join(str(p) for p in e.get("ports", []))
        cves = ",".join(e.get("cves", []))
        if show_previews:
            parts: List[str] = []
            for ex in e.get("exposures", []):
                path = ex.get("path", "")
                preview = (ex.get("content_preview") or "").replace("\n", " ")
                if preview:
                    preview = preview[:80]
                    parts.append(f"{path} ({preview})")
                else:
                    parts.append(path)
            paths = "\n".join(parts)
        else:
            paths = ", ".join(sorted({ex["path"] for ex in e.get("exposures", [])}))
        risk = e.get("risk", "INFO")
        style = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "INFO": "green",
        }.get(risk, "white")
        table.add_row(
            e.get("subdomain", ""),
            e.get("ip", ""),
            ports,
            cves,
            paths,
            f"[{style}]{risk}[/{style}]",
        )

    console.print(table)


def print_silent_subdomains(entries: List[Dict[str, Any]]) -> None:
    for e in entries:
        sub = e.get("subdomain")
        if sub:
            sys.stdout.write(f"{sub}\n")


def print_nmap_style(entries: List[Dict[str, Any]]) -> None:
    """Print findings in a vertical, Nmap-like style (one host per block)."""
    console = Console()
    for e in entries:
        sub = e.get("subdomain", "") or ""
        ip = e.get("ip", "") or ""
        ports = ", ".join(str(p) for p in e.get("ports", [])) or "none"
        cves = ", ".join(e.get("cves", [])) or "none"
        risk = e.get("risk", "INFO")
        exposures = e.get("exposures", []) or []

        style = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "INFO": "green",
        }.get(risk, "white")

        console.print(f"[bold]Host[/bold]: {sub} ({ip})")
        console.print(f"  [bold]Risk[/bold]: [{style}]{risk}[/{style}]")
        console.print(f"  [bold]Ports[/bold]: {ports}")
        console.print(f"  [bold]CVEs[/bold]: {cves}")

        if exposures:
            console.print("  [bold]Exposed paths[/bold]:")
            for ex in exposures:
                path = ex.get("path", "")
                preview = (ex.get("content_preview") or "").replace("\n", " ")
                if preview:
                    preview = preview[:120]
                    console.print(f"    - {path} :: {preview}")
                else:
                    console.print(f"    - {path}")
        console.print("")  # blank line between hosts


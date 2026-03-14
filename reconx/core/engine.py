from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Sequence

from ..modules import crtsh_module, exposure, http_probe, shodan_module
from ..output.reporter import prioritize_findings
from .cache import Cache
from .resolver import bulk_resolve


SourceType = str


async def _maybe_cached(
    cache: Cache,
    target: str,
    module_name: str,
    use_cache: bool,
    coro_factory,
) -> Any:
    loop = asyncio.get_running_loop()
    if use_cache:
        cached = await loop.run_in_executor(None, cache.get_result, target, module_name)
        if cached is not None:
            return cached

    result = await coro_factory()
    if use_cache:
        await loop.run_in_executor(None, cache.set_result, target, module_name, result)
    return result


async def run_recon(
    target: str,
    sources: Sequence[SourceType],
    threads: int,
    use_cache: bool,
    cache: Cache,
    shodan_api_key: str,
    timeout_seconds: int,
) -> Dict[str, Any]:
    semaphore = asyncio.Semaphore(threads)

    async def run_shodan():
        if "shodan" not in sources:
            return []

        async def inner():
            return await shodan_module.fetch_shodan_data(target, shodan_api_key, semaphore)

        return await _maybe_cached(cache, target, "shodan", use_cache, inner)

    async def run_crtsh():
        if "crtsh" not in sources:
            return []

        async def inner():
            return await crtsh_module.fetch_crtsh_subdomains(target, timeout_seconds)

        return await _maybe_cached(cache, target, "crtsh", use_cache, inner)

    shodan_task = asyncio.create_task(run_shodan())
    crtsh_task = asyncio.create_task(run_crtsh())

    shodan_results, crtsh_subdomains = await asyncio.gather(shodan_task, crtsh_task, return_exceptions=True)

    if isinstance(shodan_results, Exception):
        shodan_results = []
    if isinstance(crtsh_subdomains, Exception):
        crtsh_subdomains = []

    subdomains: List[str] = sorted(set(crtsh_subdomains))

    async def run_dns():
        return await _maybe_cached(
            cache,
            target,
            "dns_resolve",
            use_cache,
            lambda: bulk_resolve(subdomains, concurrency=threads),
        )

    live_dns = await run_dns()

    live_subdomains = [d["subdomain"] for d in live_dns]
    ip_by_subdomain = {d["subdomain"]: d["ip"] for d in live_dns}

    async def run_internetdb():
        ips = [d["ip"] for d in live_dns if d.get("ip")]
        return await _maybe_cached(
            cache,
            target,
            "internetdb",
            use_cache,
            lambda: shodan_module.fetch_internetdb_for_ips(
                ips, concurrency=threads, timeout=timeout_seconds
            ),
        )

    # Run HTTP probing and InternetDB enrichment concurrently
    http_task = asyncio.create_task(
        _maybe_cached(
            cache,
            target,
            "http_probe",
            use_cache,
            lambda: http_probe.bulk_probe(
                live_subdomains, concurrency=threads, timeout=timeout_seconds
            ),
        )
    )
    internetdb_task = asyncio.create_task(run_internetdb())

    http_results, internetdb_results = await asyncio.gather(
        http_task, internetdb_task, return_exceptions=True
    )

    if isinstance(http_results, Exception):
        http_results = []
    if isinstance(internetdb_results, Exception):
        internetdb_results = []

    base_urls = [h["url"] for h in http_results if "url" in h]

    async def run_exposure():
        return await _maybe_cached(
            cache,
            target,
            "exposure",
            use_cache,
            lambda: exposure.bulk_check_exposures(base_urls, concurrency=threads, timeout=timeout_seconds),
        )

    exposure_results = await run_exposure()

    exposures_by_subdomain: Dict[str, List[Dict[str, Any]]] = {}
    for exp in exposure_results:
        url = exp.get("url", "")
        host = ""
        if "://" in url:
            host = url.split("://", 1)[1].split("/", 1)[0]
        subdomain = host
        exposures_by_subdomain.setdefault(subdomain, []).append(exp)

    cves_by_ip: Dict[str, List[str]] = {}
    ports_by_ip: Dict[str, List[int]] = {}

    # From full Shodan results (where API credits exist)
    for host in shodan_results:
        ip = host.get("ip")
        if not ip:
            continue
        cves = host.get("vulns") or []
        ports = host.get("ports") or []
        cves_by_ip.setdefault(ip, [])
        for c in cves:
            if c not in cves_by_ip[ip]:
                cves_by_ip[ip].append(c)
        ports_by_ip.setdefault(ip, [])
        for p in ports:
            if p not in ports_by_ip[ip]:
                ports_by_ip[ip].append(p)

    # From Shodan InternetDB (free, no key required)
    for host in internetdb_results:
        ip = host.get("ip")
        if not ip:
            continue
        cves = host.get("vulns") or []
        ports = host.get("ports") or []
        cves_by_ip.setdefault(ip, [])
        for c in cves:
            if c not in cves_by_ip[ip]:
                cves_by_ip[ip].append(c)
        ports_by_ip.setdefault(ip, [])
        for p in ports:
            if p not in ports_by_ip[ip]:
                ports_by_ip[ip].append(p)

    entries: List[Dict[str, Any]] = []
    for sub in live_subdomains:
        ip = ip_by_subdomain.get(sub)
        cves = cves_by_ip.get(ip, []) if ip else []
        ports = ports_by_ip.get(ip, []) if ip else []
        exposures_for_sub = exposures_by_subdomain.get(sub, [])
        http_info = next((h for h in http_results if h.get("subdomain") == sub), {})

        entry: Dict[str, Any] = {
            "subdomain": sub,
            "ip": ip,
            "ports": ports,
            "cves": cves,
            "exposures": exposures_for_sub,
            "http": http_info,
        }
        entries.append(entry)

    prioritized = prioritize_findings(entries)

    return {
        "entries": prioritized,
        "raw": {
            "shodan": shodan_results,
            "crtsh": crtsh_subdomains,
            "dns": live_dns,
            "http": http_results,
            "exposures": exposure_results,
        },
    }


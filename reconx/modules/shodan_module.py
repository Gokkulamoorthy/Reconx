from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

import aiohttp
import shodan


async def fetch_shodan_data(
    target: str,
    api_key: str,
    concurrency_semaphore: asyncio.Semaphore,
) -> List[Dict[str, Any]]:
    """Query Shodan for the given target's hosts and CVEs.

    Returns list of dicts:
    {ip, ports[], vulns[], org, os, banners[]}
    """
    if not api_key:
        return []

    loop = asyncio.get_running_loop()

    async with concurrency_semaphore:

        def _worker() -> List[Dict[str, Any]]:
            api = shodan.Shodan(api_key)
            results: List[Dict[str, Any]] = []
            try:
                search = api.search(f"hostname:{target}")
            except shodan.APIError:
                return []

            for match in search.get("matches", []):
                ip = match.get("ip_str")
                if not ip:
                    continue
                try:
                    host = api.host(ip)
                except shodan.APIError:
                    continue
                ports = host.get("ports", []) or []
                vulns_raw = host.get("vulns", []) or []
                # shodan may return dict or list
                if isinstance(vulns_raw, dict):
                    vulns = list(vulns_raw.keys())
                else:
                    vulns = list(vulns_raw)
                org = host.get("org")
                os_name = host.get("os")

                banners: List[str] = []
                for d in host.get("data", []):
                    banner = d.get("data")
                    if banner:
                        banners.append(banner[:200])

                results.append(
                    {
                        "ip": ip,
                        "ports": ports,
                        "vulns": vulns,
                        "org": org,
                        "os": os_name,
                        "banners": banners,
                    }
                )
            return results

        return await loop.run_in_executor(None, _worker)


async def _fetch_internetdb_single(
    session: aiohttp.ClientSession,
    ip: str,
    timeout: int,
) -> Optional[Dict[str, Any]]:
    url = f"https://internetdb.shodan.io/{ip}"
    for attempt in range(3):
        try:
            async with session.get(url, timeout=timeout) as resp:
                if resp.status == 429:
                    await asyncio.sleep(2**attempt)
                    continue
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
                return {
                    "ip": ip,
                    "ports": data.get("ports", []) or [],
                    "vulns": data.get("vulns", []) or [],
                    "cpes": data.get("cpes", []) or [],
                    "tags": data.get("tags", []) or [],
                }
        except asyncio.TimeoutError:
            if attempt == 2:
                return None
        except Exception:
            if attempt == 2:
                return None
    return None


async def fetch_internetdb_for_ips(
    ips: List[str],
    concurrency: int,
    timeout: int,
) -> List[Dict[str, Any]]:
    """Fetch open ports and CVEs from Shodan's free InternetDB API for a list of IPs."""
    unique_ips = sorted({ip for ip in ips if ip})
    if not unique_ips:
        return []

    semaphore = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        async def wrapped(ip: str) -> Optional[Dict[str, Any]]:
            async with semaphore:
                return await _fetch_internetdb_single(session, ip, timeout)

        tasks = [wrapped(ip) for ip in unique_ips]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    out: List[Dict[str, Any]] = []
    for res in results:
        if isinstance(res, dict):
            out.append(res)
    return out

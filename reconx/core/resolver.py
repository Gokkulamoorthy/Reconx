from __future__ import annotations

import asyncio
import socket
from typing import Any, Dict, List

import aiodns


NAMESERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


async def resolve_subdomain(
    resolver: aiodns.DNSResolver,
    subdomain: str,
    semaphore: asyncio.Semaphore,
) -> Dict[str, Any]:
    async with semaphore:
        try:
            answer = await resolver.gethostbyname(subdomain, socket.AF_INET)
            if answer.addresses:
                return {"subdomain": subdomain, "ip": answer.addresses[0], "status": "live"}
        except Exception:
            return {"subdomain": subdomain, "ip": None, "status": "dead"}
    return {"subdomain": subdomain, "ip": None, "status": "dead"}


async def bulk_resolve(subdomains: List[str], concurrency: int = 50) -> List[Dict[str, Any]]:
    """Resolve many subdomains concurrently, only returning live ones."""
    if not subdomains:
        return []
    semaphore = asyncio.Semaphore(concurrency)
    resolver = aiodns.DNSResolver(nameservers=NAMESERVERS)
    tasks = [resolve_subdomain(resolver, s, semaphore) for s in subdomains]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    live: List[Dict[str, Any]] = []
    for r in results:
        if isinstance(r, dict) and r.get("status") == "live":
            live.append(r)
    return live


from __future__ import annotations

import asyncio
from typing import List, Set

import aiohttp


async def _fetch_with_retry(session: aiohttp.ClientSession, url: str, timeout: int) -> bytes:
    for attempt in range(3):
        try:
            async with session.get(url, timeout=timeout) as resp:
                if resp.status == 429:
                    await asyncio.sleep(2**attempt)
                    continue
                if resp.status != 200:
                    return b""
                return await resp.read()
        except asyncio.TimeoutError:
            if attempt == 2:
                return b""
        except Exception:
            if attempt == 2:
                return b""
    return b""


async def fetch_crtsh_subdomains(domain: str, timeout: int = 5) -> List[str]:
    """Query crt.sh for subdomains of given domain."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    connector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        raw = await _fetch_with_retry(session, url, timeout)
        if not raw:
            return []
        try:
            import json

            data = json.loads(raw)
        except Exception:
            return []

    subs: Set[str] = set()
    for entry in data:
        name_value = entry.get("name_value", "")
        for line in name_value.splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith("*."):
                line = line[2:]
            subs.add(line.lower())

    return sorted(subs)


from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

import httpx


TECH_SIGNATURES = {
    "wordpress": ["wp-content", "wp-includes"],
    "django": ["csrftoken", "django"],
    "laravel": ["laravel_session"],
    "spring": ["JSESSIONID"],
}


async def _request_with_retry(
    client: httpx.AsyncClient,
    url: str,
    timeout: int,
) -> Optional[httpx.Response]:
    for attempt in range(3):
        try:
            resp = await client.get(url, timeout=timeout, follow_redirects=True)
            if resp.status_code == 429:
                await asyncio.sleep(2**attempt)
                continue
            return resp
        except httpx.ReadTimeout:
            if attempt == 2:
                return None
        except Exception:
            if attempt == 2:
                return None
    return None


def _detect_tech(headers: httpx.Headers, body: str) -> List[str]:
    tech: List[str] = []
    joined = " ".join([headers.get("Server", ""), headers.get("X-Powered-By", ""), body[:500]]).lower()
    for name, patterns in TECH_SIGNATURES.items():
        if any(p.lower() in joined for p in patterns):
            tech.append(name)
    return tech


async def probe_host(
    client: httpx.AsyncClient,
    subdomain: str,
    semaphore: asyncio.Semaphore,
    timeout: int,
) -> Optional[Dict[str, Any]]:
    async with semaphore:
        https_url = f"https://{subdomain}"
        http_url = f"http://{subdomain}"

        resp = await _request_with_retry(client, https_url, timeout)
        used_url = https_url
        if resp is None:
            resp = await _request_with_retry(client, http_url, timeout)
            used_url = http_url

        if resp is None:
            return None

        text = resp.text or ""
        title = ""
        if "<title>" in text.lower():
            try:
                low = text.lower()
                start = low.index("<title>") + len("<title>")
                end = low.index("</title>", start)
                title = text[start:end].strip()
            except ValueError:
                title = ""

        server = resp.headers.get("Server")
        powered_by = resp.headers.get("X-Powered-By")
        tech = _detect_tech(resp.headers, text)

        return {
            "subdomain": subdomain,
            "url": str(used_url),
            "status": resp.status_code,
            "title": title,
            "server": server,
            "powered_by": powered_by,
            "tech": tech,
        }


async def bulk_probe(
    subdomains: List[str],
    concurrency: int,
    timeout: int,
) -> List[Dict[str, Any]]:
    if not subdomains:
        return []
    semaphore = asyncio.Semaphore(concurrency)
    async with httpx.AsyncClient() as client:
        tasks = [probe_host(client, s, semaphore, timeout) for s in subdomains]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    out: List[Dict[str, Any]] = []
    for r in results:
        if isinstance(r, dict):
            out.append(r)
    return out


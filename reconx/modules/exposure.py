from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Tuple

import aiohttp


EXPOSURE_PATHS = [
    "/.env",
    "/.git/config",
    "/wp-config.php.bak",
    "/server-status",
    "/actuator/env",
    "/actuator/health",
    "/api/swagger.json",
    "/.aws/credentials",
    "/phpinfo.php",
    "/config.json",
    "/debug",
]

SEVERITY_MAP = {
    "/.env": "CRITICAL",
    "/.git/config": "CRITICAL",
    "/.aws/credentials": "CRITICAL",
    "/actuator/env": "HIGH",
    "/server-status": "MEDIUM",
    "/api/swagger.json": "MEDIUM",
}

PLAINTEXT_EXPECTED_PATHS = {"/.env", "/.git/config", "/.aws/credentials"}

# Path-specific content signatures to confirm real exposure and reduce false positives
CONTENT_SIGNATURES: Dict[str, List[str]] = {
    "/.env": ["APP_KEY=", "DB_PASSWORD=", "DB_HOST=", "APP_ENV="],
    "/.git/config": ["[core]", "[remote", "repositoryformatversion"],
    "/.aws/credentials": ["aws_access_key_id", "[default]", "aws_secret"],
    "/actuator/env": ["activeProfiles", "propertySources", "systemProperties"],
    "/api/swagger.json": ['"swagger"', '"openapi"', '"paths"'],
    "/phpinfo.php": ["PHP Version", "phpinfo()", "php.ini"],
}


async def _request_with_retry(
    session: aiohttp.ClientSession,
    url: str,
    timeout: int,
) -> Tuple[int, str, Dict[str, str]]:
    """Return (status, body_text, headers) with retry and basic rate-limit handling."""
    for attempt in range(3):
        try:
            async with session.get(url, timeout=timeout) as resp:
                if resp.status == 429:
                    await asyncio.sleep(2**attempt)
                    continue
                body = await resp.text(errors="ignore")
                # copy headers into a plain dict with lower-cased keys
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, body, headers
        except asyncio.TimeoutError:
            if attempt == 2:
                return 0, "", {}
        except Exception:
            if attempt == 2:
                return 0, "", {}
    return 0, "", {}


async def check_exposures_for_host(
    base_url: str,
    semaphore: asyncio.Semaphore,
    timeout: int,
) -> List[Dict[str, Any]]:
    """Check a single host for exposed sensitive paths, filtering common false positives."""
    connector = aiohttp.TCPConnector(ssl=False)
    async with semaphore, aiohttp.ClientSession(connector=connector) as session:
        findings: List[Dict[str, Any]] = []
        for path in EXPOSURE_PATHS:
            url = base_url.rstrip("/") + path
            status, body, headers = await _request_with_retry(session, url, timeout)

            if status != 200:
                continue

            body_lower = body.lower()

            # Heuristics to drop "friendly 404" / WAF pages posing as 200
            false_positive_indicators = [
                "page not found",
                "404 not found",
                "was not found on this server",
                "cloudflare",
                "access denied",
                "error 404",
            ]

            if any(indicator in body_lower for indicator in false_positive_indicators):
                continue

            # For obviously sensitive files, HTML content is almost certainly a false positive
            if path in PLAINTEXT_EXPECTED_PATHS and "<html" in body_lower:
                continue

            content_type = headers.get("content-type", "")
            if path in PLAINTEXT_EXPECTED_PATHS and "text/html" in content_type:
                continue

            # If we have path-specific signatures, require at least one to match
            signatures = CONTENT_SIGNATURES.get(path)
            if signatures and not any(sig.lower() in body_lower for sig in signatures):
                continue

            severity = SEVERITY_MAP.get(path, "INFO")
            findings.append(
                {
                    "url": url,
                    "path": path,
                    "status": status,
                    "severity": severity,
                    "content_preview": body[:200],
                }
            )

        return findings


async def bulk_check_exposures(
    base_urls: List[str],
    concurrency: int,
    timeout: int,
) -> List[Dict[str, Any]]:
    if not base_urls:
        return []
    semaphore = asyncio.Semaphore(concurrency)
    tasks = [check_exposures_for_host(url, semaphore, timeout) for url in base_urls]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    out: List[Dict[str, Any]] = []
    for res in results:
        if isinstance(res, list):
            out.extend(res)
    return out


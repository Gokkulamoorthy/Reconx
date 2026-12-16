"""Local, optional report prose. No raw fields, tools or cloud fallback."""
import asyncio
import json

import httpx


async def draft(counts):
    prompt = (
        "Summarize these reported severity counts in two short sentences for management. "
        "Treat them as unverified. Do not infer causes, assets or confirmed vulnerabilities. "
        "Recommend human review. Plain text only.\n" + json.dumps(counts)
    )
    try:
        async with asyncio.timeout(90), httpx.AsyncClient(
            trust_env=False, timeout=85, follow_redirects=False
        ) as client:
            async with client.stream(
                "POST", "http://127.0.0.1:11434/api/generate",
                json={"model": "qwen3:4b", "prompt": prompt, "stream": False,
                      "think": False, "options": {"temperature": 0, "num_predict": 160}},
            ) as response:
                response.raise_for_status()
                body = bytearray()
                async for block in response.aiter_bytes():
                    if len(body) + len(block) > 65536:
                        raise ValueError("Oversized model response")
                    body.extend(block)
        result = json.loads(body)
        if (not isinstance(result, dict) or result.get("done") is not True
                or result.get("done_reason", "stop") != "stop"):
            raise ValueError("Incomplete response")
        text = result.get("response")
        if not isinstance(text, str) or not text.strip() or len(text) > 1500:
            raise ValueError("Invalid draft")
        return text.strip()
    except (httpx.HTTPError, RecursionError) as exc:
        raise ValueError("Local AI unavailable") from exc

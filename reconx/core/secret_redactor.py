"""
Secret redaction utilities for ReconX — masks explicitly supplied strings.
Do not log raw exceptions or rely on pattern detection as a security boundary.

Usage:
    try:
        api_call(api_key)
    except Exception as e:
        # BAD: print(f"API call failed: {e}")  — might leak key in error message
        # GOOD:
        print(f"API call failed: {redact_exception(e, secrets=[api_key])}")
"""
from __future__ import annotations

import re
from typing import List


def redact_secrets(text: str, secrets: List[str]) -> str:
    """
    Redact all occurrences of secrets from text.

    Args:
        text: Text that might contain secrets
        secrets: List of secret strings to redact

    Returns:
        Text with secrets replaced by "[REDACTED]"
    """
    if not text:
        return text

    # Mark the union of matching spans, including overlapping credentials.
    spans = []
    for secret in set(filter(None, secrets)):
        for match in re.finditer("(?=" + re.escape(secret) + ")", text, re.I):
            spans.append((match.start(), match.start() + len(secret)))
    if not spans:
        return text
    parts = []
    end = 0
    for start, stop in sorted(spans):
        if start >= end:
            parts.extend((text[end:start], "[REDACTED]"))
        end = max(end, stop)
    parts.append(text[end:])
    return "".join(parts)


def redact_exception(exception: Exception, secrets: List[str]) -> str:
    """
    Convert exception to string with secrets redacted.

    Args:
        exception: Exception to convert
        secrets: List of secret strings to redact

    Returns:
        Exception type and redacted message
    """
    exc_type = type(exception).__name__
    exc_message = str(exception)
    redacted_message = redact_secrets(exc_message, secrets)
    return f"{exc_type}: {redacted_message}"


def redact_api_key(api_key: str) -> str:
    """
    Redact an API key for display, showing only first/last few characters.

    Args:
        api_key: API key to redact

    Returns:
        Partially redacted key (e.g., "sk-ant-...abc123")
    """
    if not api_key or len(api_key) < 24:
        return "[REDACTED]"

    return f"{api_key[:6]}...{api_key[-6:]}"


def detect_secrets_in_text(text: str) -> List[str]:
    """
    Detect common secret patterns in text (for validation/testing).

    Patterns:
    - Anthropic API keys (sk-ant-api03-...)
    - Generic API keys (starts with common prefixes)
    - AWS keys (AKIA...)
    - Environment variable patterns (PASSWORD=..., TOKEN=...)

    Returns:
        List of warning messages about detected secrets
    """
    warnings = []

    # Anthropic API key pattern
    if re.search(r"sk-ant-api\d+-[A-Za-z0-9_-]{95,}", text):
        warnings.append("Detected Anthropic API key pattern")

    # Generic API key patterns
    if re.search(r"(?:api[_-]?key|apikey|token)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9_-]{20,}", text, re.IGNORECASE):
        warnings.append("Detected API key/token assignment pattern")

    # AWS access key pattern
    if re.search(r"AKIA[0-9A-Z]{16}", text):
        warnings.append("Detected AWS access key pattern")

    # Password assignments
    if re.search(r"(?:password|passwd|pwd)[\"']?\s*[:=]\s*[\"']?[^\s\"']{8,}", text, re.IGNORECASE):
        warnings.append("Detected password assignment pattern")

    # Shodan API key (32 hex chars)
    if re.search(r"\b[A-Fa-f0-9]{32}\b", text):
        warnings.append("Detected potential Shodan API key (32 hex chars)")

    return warnings


class SecretRedactor:
    """
    Context manager for redacting secrets from exceptions and output.

    Usage:
        with SecretRedactor([api_key, password]) as redactor:
            try:
                risky_operation()
            except Exception as e:
                print(redactor.redact(str(e)))
    """

    def __init__(self, secrets: List[str]):
        self.secrets = [s for s in secrets if s]  # Filter out empty strings

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # If an exception occurred, redact it before propagating
        if exc_val:
            exc_val.args = tuple(
                redact_secrets(str(arg), self.secrets) if isinstance(arg, str) else arg
                for arg in exc_val.args
            )
        return False  # Don't suppress the exception

    def redact(self, text: str) -> str:
        """Redact secrets from text."""
        return redact_secrets(text, self.secrets)

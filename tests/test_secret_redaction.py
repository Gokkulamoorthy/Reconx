"""
Tests for secret redaction functionality.

These tests ensure API keys, passwords, and credentials never appear in
console output, logs, or error messages.
"""
import pytest
from reconx.core.secret_redactor import (
    redact_secrets,
    redact_exception,
    redact_api_key,
    detect_secrets_in_text,
    SecretRedactor,
)


def test_redact_single_secret():
    """Single secret should be redacted."""
    text = "API call failed with key: sk-ant-api03-abcdef123456"
    result = redact_secrets(text, ["sk-ant-api03-abcdef123456"])
    assert "sk-ant-api03-abcdef123456" not in result
    assert "[REDACTED]" in result


def test_redact_multiple_secrets():
    """Multiple secrets should all be redacted."""
    text = "User: admin, Password: secret123, Token: abc-xyz"
    secrets = ["admin", "secret123", "abc-xyz"]
    result = redact_secrets(text, secrets)
    for secret in secrets:
        assert secret not in result
    assert result.count("[REDACTED]") == 3


def test_redact_case_insensitive():
    """Secret redaction should be case-insensitive."""
    text = "Password is SecReT123"
    result = redact_secrets(text, ["secret123"])
    assert "SecReT123" not in result
    assert "[REDACTED]" in result


def test_redact_empty_text():
    """Empty text should return empty."""
    result = redact_secrets("", ["secret"])
    assert result == ""


def test_redact_empty_secrets():
    """Empty secrets list should not modify text."""
    text = "No secrets here"
    result = redact_secrets(text, [])
    assert result == text


def test_redact_exception_message():
    """Exception message should have secrets redacted."""
    api_key = "sk-ant-api03-test123"
    try:
        raise ValueError(f"Authentication failed with key {api_key}")
    except Exception as e:
        result = redact_exception(e, [api_key])
        assert api_key not in result
        assert "[REDACTED]" in result
        assert "ValueError:" in result


def test_redact_api_key_display():
    """API key should be partially redacted for display."""
    key = "sk-ant-api03-VeryLongSecretKeyHere123456"
    result = redact_api_key(key)
    assert result.startswith("sk-ant")
    assert "..." in result
    assert "VeryLongSecretKeyHere123456" not in result
    assert len(result) < len(key)


def test_redact_short_api_key():
    """Short API keys should be fully redacted."""
    result = redact_api_key("short")
    assert result == "[REDACTED]"


def test_detect_anthropic_api_key():
    """Should detect Anthropic API key pattern."""
    text = "export ANTHROPIC_API_KEY=sk-ant-api03-" + "A" * 95
    warnings = detect_secrets_in_text(text)
    assert any("Anthropic" in w for w in warnings)


def test_detect_generic_api_key():
    """Should detect generic API key patterns."""
    text = "api_key=abc123def456ghi789jkl012"
    warnings = detect_secrets_in_text(text)
    assert any("API key" in w or "token" in w for w in warnings)


def test_detect_aws_key():
    """Should detect AWS access key pattern."""
    text = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    warnings = detect_secrets_in_text(text)
    assert any("AWS" in w for w in warnings)


def test_detect_password_assignment():
    """Should detect password assignments."""
    text = "password=mysecretpassword123"
    warnings = detect_secrets_in_text(text)
    assert any("password" in w.lower() for w in warnings)


def test_detect_shodan_api_key():
    """Should detect Shodan API key (32 hex chars)."""
    text = "SHODAN_API_KEY=" + "a" * 32
    warnings = detect_secrets_in_text(text)
    assert any("Shodan" in w or "32 hex" in w for w in warnings)


def test_no_false_positives_in_clean_text():
    """Clean text should not trigger secret detection."""
    text = "This is a normal log message with no secrets."
    warnings = detect_secrets_in_text(text)
    assert len(warnings) == 0


def test_secret_redactor_context_manager():
    """SecretRedactor should work as context manager."""
    api_key = "secret-key-12345"
    with SecretRedactor([api_key]) as redactor:
        text = f"API call with key {api_key} failed"
        redacted = redactor.redact(text)
        assert api_key not in redacted
        assert "[REDACTED]" in redacted


def test_secret_redactor_filters_empty_secrets():
    """SecretRedactor should ignore empty secrets."""
    redactor = SecretRedactor(["secret", "", None, "key"])
    assert len(redactor.secrets) == 2


def test_redact_regex_special_characters():
    """Secrets with regex special characters should be escaped."""
    secret = "password.with[special]chars?"
    text = f"Auth failed: {secret}"
    result = redact_secrets(text, [secret])
    assert secret not in result
    assert "[REDACTED]" in result


def test_redact_multiple_occurrences():
    """Multiple occurrences of same secret should all be redacted."""
    secret = "apikey123"
    text = f"First: {secret}, Second: {secret}, Third: {secret}"
    result = redact_secrets(text, [secret])
    assert secret not in result
    assert result.count("[REDACTED]") == 3


# Integration test: Simulate API failure with secret in error message
def test_integration_api_failure_redaction():
    """Real-world scenario: API auth failure with key in error."""
    api_key = "sk-ant-api03-real-key-here-12345"

    try:
        # Simulate API call that fails with key in error message
        raise ConnectionError(f"Authentication failed: invalid key '{api_key}'")
    except Exception as e:
        redacted = redact_exception(e, [api_key])

        # Verify key is not in output
        assert api_key not in redacted
        assert "[REDACTED]" in redacted
        assert "ConnectionError" in redacted
        assert "Authentication failed" in redacted


def test_overlaps_in_both_orders():
    for values in (["abc", "bcd", "abcdef"], ["abcdef", "bcd", "abc"]):
        assert redact_secrets("!ABCdef!", values) == "![REDACTED]!"
    assert redact_secrets("ababa", ["aba"]) == "[REDACTED]"


def test_short_display_cannot_reveal_entire_value():
    for length in range(1, 24):
        assert redact_api_key("x" * length) == "[REDACTED]"

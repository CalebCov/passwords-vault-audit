"""Sanitization and redaction helpers so secrets and control chars never leak."""

import re
from urllib.parse import urlparse

# Strip ASCII/Unicode control characters (including newlines and terminal escapes).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def strip_control_chars(value: str) -> str:
    """Remove control characters to prevent log injection or terminal spoofing."""
    return _CONTROL_CHARS_RE.sub("", value).strip()


def extract_host(raw_url: str) -> str:
    """Return a sanitized hostname from a URL, or an empty string if absent."""
    cleaned = strip_control_chars(raw_url)
    if not cleaned:
        return ""
    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    try:
        host = urlparse(candidate).hostname or ""
    except ValueError:
        return ""
    return strip_control_chars(host)[:80]


def format_display_label(
    row_number: int,
    name: str,
    url: str,
    username: str,
    *,
    include_details: bool = False,
) -> str:
    """Build a safe display label; redacted (row + host) by default."""
    host = extract_host(url) or "unknown-host"
    if not include_details:
        return f"row {row_number} ({host})"

    safe_name = strip_control_chars(name)[:40] or "unnamed"
    safe_user = strip_control_chars(username)[:32] or "no-user"
    return f"row {row_number} ({host} | {safe_name} | {safe_user})"

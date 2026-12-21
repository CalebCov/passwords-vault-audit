"""k-anonymity client for Have I Been Pwned (HIBP) Pwned Passwords range API."""

import hashlib
import time
from collections.abc import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_RANGE_URL = "https://api.pwnedpasswords.com/range"
DEFAULT_USER_AGENT = "passwords-vault-audit/0.1.0 (https://github.com/CalebCov/passwords-vault-audit)"
SUFFIX_LENGTH = 35
PREFIX_LENGTH = 5


class LookupResult:
    """Result of a range lookup: int count, 0 for no match, or None for incomplete."""

    def __init__(self, count: int | None, *, complete: bool) -> None:
        self.count = count
        self.complete = complete


def sha1_hex_upper(secret: str) -> str:
    """Compute uppercase SHA-1 hex solely for HIBP k-anonymity (never for storage)."""
    return hashlib.sha1(secret.encode("utf-8")).hexdigest().upper()


def parse_range_body(body: str, suffix: str) -> int:
    """Parse SUFFIX:COUNT lines; ignore 0-count padding; raise ValueError if malformed."""
    normalized_suffix = suffix.upper()
    if len(normalized_suffix) != SUFFIX_LENGTH:
        raise ValueError("Invalid SHA-1 suffix length.")

    matched_count = 0
    saw_valid_line = False

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if ":" not in line:
            raise ValueError("Malformed HIBP range response line.")
        line_suffix, count_str = line.split(":", 1)
        line_suffix = line_suffix.strip().upper()
        count_str = count_str.strip()

        if len(line_suffix) != SUFFIX_LENGTH or not all(c in "0123456789ABCDEF" for c in line_suffix):
            raise ValueError("Malformed HIBP suffix.")
        if not count_str.isdigit():
            raise ValueError("Malformed HIBP count.")

        saw_valid_line = True
        count = int(count_str)
        # Padding entries have count 0 per HIBP Add-Padding contract; ignore them.
        if count == 0:
            continue
        if line_suffix == normalized_suffix:
            matched_count = count

    if not saw_valid_line:
        raise ValueError("Empty HIBP range response.")
    return matched_count


def default_http_get(url: str, headers: dict[str, str], timeout_seconds: float) -> str:
    """Perform an HTTPS GET with TLS certificate verification enabled."""
    request = Request(url=url, headers=headers, method="GET")
    with urlopen(request, timeout=timeout_seconds) as response:
        status = getattr(response, "status", 200)
        if status != 200:
            raise HTTPError(url, status, f"HTTP {status}", response.headers, None)
        raw = response.read()
    return raw.decode("utf-8", errors="strict")


class HibpClient:
    """Range lookup client with bounded retries and safe failure semantics."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_RANGE_URL,
        user_agent: str = DEFAULT_USER_AGENT,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        backoff_seconds: float = 0.5,
        fetcher: Callable[[str, dict[str, str], float], str] = default_http_get,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.user_agent = user_agent
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, max_retries)
        self.backoff_seconds = max(0.0, backoff_seconds)
        self._fetcher = fetcher
        self._sleeper = sleeper

    def lookup_password(self, password: str) -> LookupResult:
        """Query only the 5-char SHA-1 prefix; never log or return the secret/hash."""
        digest = sha1_hex_upper(password)
        prefix = digest[:PREFIX_LENGTH]
        suffix = digest[PREFIX_LENGTH:]
        url = f"{self.base_url}/{prefix}"
        headers = {
            "User-Agent": self.user_agent,
            "Add-Padding": "true",
        }

        last_transient = False
        for attempt in range(self.max_retries + 1):
            try:
                body = self._fetcher(url, headers, self.timeout_seconds)
                count = parse_range_body(body, suffix)
                return LookupResult(count=count, complete=True)
            except ValueError:
                # Malformed payload is never treated as "no match found".
                return LookupResult(count=None, complete=False)
            except HTTPError as exc:
                # Retry 429 (rate limit) and 5xx; fail closed on other 4xx errors.
                retryable = exc.code == 429 or 500 <= exc.code < 600
                last_transient = retryable
                if not retryable or attempt == self.max_retries:
                    return LookupResult(count=None, complete=False)
            except (URLError, TimeoutError, OSError, UnicodeDecodeError):
                last_transient = True
                if attempt == self.max_retries:
                    return LookupResult(count=None, complete=False)

            if last_transient and attempt < self.max_retries:
                self._sleeper(self.backoff_seconds * (2**attempt))

        return LookupResult(count=None, complete=False)

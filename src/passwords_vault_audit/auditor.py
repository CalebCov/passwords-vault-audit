"""Core audit engine for password deduplication, reuse detection, and risk ranking."""

from collections import Counter

from .hibp_client import HibpClient, LookupResult
from .models import AuditItem, AuditReport, BadRow, Priority, VaultEntry


def classify_priority(*, breached: bool | None, reused: bool) -> Priority:
    """Map breach and reuse flags to a deterministic report priority."""
    if breached is None:
        return Priority.NOT_CHECKED
    if breached and reused:
        return Priority.BREACHED_AND_REUSED
    if breached:
        return Priority.BREACHED
    if reused:
        return Priority.REUSED
    return Priority.NO_MATCH_FOUND


_PRIORITY_RANK: dict[Priority, int] = {
    Priority.BREACHED_AND_REUSED: 0,
    Priority.BREACHED: 1,
    Priority.REUSED: 2,
    Priority.NO_MATCH_FOUND: 3,
    Priority.NOT_CHECKED: 4,
}


def run_audit(
    entries: list[VaultEntry],
    bad_rows: list[BadRow],
    total_rows_read: int,
    client: HibpClient,
) -> AuditReport:
    """Audit validated entries using one HIBP lookup per unique password."""
    # Exact byte-for-byte reuse counts across valid password-bearing rows only.
    password_counts = Counter(entry.password for entry in entries)
    unique_passwords = list(password_counts.keys())

    lookup_cache: dict[str, LookupResult] = {}
    incomplete_lookups = 0

    for secret in unique_passwords:
        result = client.lookup_password(secret)
        lookup_cache[secret] = result
        if not result.complete or result.count is None:
            incomplete_lookups += 1

    items: list[AuditItem] = []
    for entry in entries:
        reuse_count = password_counts[entry.password]
        reused = reuse_count > 1
        lookup = lookup_cache[entry.password]

        if not lookup.complete or lookup.count is None:
            breached: bool | None = None
            breach_count: int | None = None
            detail = "lookup incomplete; do not treat as no match"
        else:
            breach_count = lookup.count
            breached = breach_count > 0
            detail = (
                f"seen {breach_count} times in known breaches"
                if breached
                else "no match found in known breaches"
            )

        priority = classify_priority(breached=breached, reused=reused)
        items.append(
            AuditItem(
                row_number=entry.row_number,
                display_label=entry.display_label,
                priority=priority,
                breach_count=breach_count,
                reuse_count=reuse_count,
                status_detail=detail,
            )
        )

    items.sort(key=lambda item: (_PRIORITY_RANK[item.priority], item.row_number))

    return AuditReport(
        total_rows_read=total_rows_read,
        entries_checked=len(entries),
        unique_passwords_queried=len(unique_passwords),
        bad_rows=tuple(bad_rows),
        items=tuple(items),
        incomplete_lookups=incomplete_lookups,
    )

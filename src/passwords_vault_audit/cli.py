"""Command-line entry point for passwords-vault-audit."""

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .auditor import run_audit
from .csv_loader import DEFAULT_MAX_BYTES, CsvInputError, load_vault_csv
from .hibp_client import DEFAULT_RANGE_URL, DEFAULT_USER_AGENT, HibpClient
from .models import AuditReport, ColumnConfig, Priority

EXIT_CLEAN = 0
EXIT_FINDINGS = 2
EXIT_BAD_INPUT = 3
EXIT_INCOMPLETE = 4

PLAINTEXT_WARNING = (
    "WARNING: CSV exports contain plaintext passwords. Keep them off cloud-synced "
    "folders, treat this tool as read-only, and note that deleting a file may not "
    "fully erase disk blocks."
)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser; intentionally omits any password flag."""
    parser = argparse.ArgumentParser(
        prog="passwords-vault-audit",
        description="Audit a password manager CSV export for breached and reused passwords.",
    )
    parser.add_argument("--csv", required=True, type=Path, help="Path to read-only CSV export.")
    parser.add_argument("--name-col", default="name", help="Column name for entry label.")
    parser.add_argument("--url-col", default="url", help="Column name for URL.")
    parser.add_argument("--username-col", default="username", help="Column name for username.")
    parser.add_argument("--password-col", default="password", help="Column name for password.")
    parser.add_argument(
        "--max-mb",
        type=float,
        default=DEFAULT_MAX_BYTES / (1024 * 1024),
        help="Maximum allowed CSV size in megabytes (default: 5).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP timeout per range request in seconds.",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=2,
        help="Maximum retries for transient API errors (429/5xx/network).",
    )
    parser.add_argument(
        "--include-details",
        action="store_true",
        help="Include sanitized name and username in report labels (default: redacted).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit a JSON report (never includes passwords, hashes, or raw rows).",
    )
    parser.add_argument(
        "--api-url",
        default=DEFAULT_RANGE_URL,
        help="Override HIBP range endpoint (for local testing).",
    )
    return parser


def compute_exit_code(report: AuditReport) -> int:
    """Apply exit-code precedence: incomplete > bad input > findings > clean."""
    if report.incomplete_lookups > 0:
        return EXIT_INCOMPLETE
    if report.bad_rows:
        return EXIT_BAD_INPUT
    finding_priorities = {
        Priority.BREACHED_AND_REUSED,
        Priority.BREACHED,
        Priority.REUSED,
    }
    if any(item.priority in finding_priorities for item in report.items):
        return EXIT_FINDINGS
    return EXIT_CLEAN


def format_text_report(report: AuditReport) -> str:
    """Render a concise, priority-ordered text report."""
    lines = [
        PLAINTEXT_WARNING,
        "",
        "=== Vault Audit Summary ===",
        f"Rows read: {report.total_rows_read}",
        f"Entries audited: {report.entries_checked}",
        f"Unique passwords queried: {report.unique_passwords_queried}",
        f"Incomplete lookups: {report.incomplete_lookups}",
        f"Bad/empty rows: {len(report.bad_rows)}",
    ]

    if report.items:
        lines.append("")
        lines.append("=== Findings (Fix-First Order) ===")
        for item in report.items:
            count_text = "unknown" if item.breach_count is None else str(item.breach_count)
            lines.append(
                f"[{item.priority.value}] {item.display_label} | "
                f"reuse={item.reuse_count} | breach_hits={count_text} | {item.status_detail}"
            )

    if report.bad_rows:
        lines.append("")
        lines.append("=== Bad or Empty Rows ===")
        for bad in report.bad_rows:
            lines.append(f"Row {bad.row_number}: {bad.reason}")

    return "\n".join(lines)


def format_json_report(report: AuditReport) -> str:
    """Render JSON output strictly free of passwords, full hashes, and raw rows."""
    payload = {
        "warning": PLAINTEXT_WARNING,
        "summary": {
            "total_rows_read": report.total_rows_read,
            "entries_checked": report.entries_checked,
            "unique_passwords_queried": report.unique_passwords_queried,
            "incomplete_lookups": report.incomplete_lookups,
            "bad_row_count": len(report.bad_rows),
        },
        "items": [
            {
                "row_number": item.row_number,
                "display_label": item.display_label,
                "priority": item.priority.value,
                "breach_count": item.breach_count,
                "reuse_count": item.reuse_count,
                "status_detail": item.status_detail,
            }
            for item in report.items
        ],
        "bad_rows": [
            {"row_number": bad.row_number, "reason": bad.reason}
            for bad in report.bad_rows
        ],
    }
    return json.dumps(payload, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a deterministic exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.max_mb <= 0:
        print("Error: --max-mb must be greater than 0.", file=sys.stderr)
        return EXIT_BAD_INPUT

    columns = ColumnConfig(
        name=args.name_col,
        url=args.url_col,
        username=args.username_col,
        password=args.password_col,
    )
    max_bytes = int(args.max_mb * 1024 * 1024)

    try:
        entries, bad_rows, total_rows = load_vault_csv(
            args.csv,
            columns,
            max_bytes=max_bytes,
            include_details=args.include_details,
        )
    except CsvInputError as exc:
        print(f"{PLAINTEXT_WARNING}", file=sys.stderr)
        print(f"Input error: {exc}", file=sys.stderr)
        return EXIT_BAD_INPUT

    client = HibpClient(
        base_url=args.api_url,
        user_agent=DEFAULT_USER_AGENT,
        timeout_seconds=args.timeout,
        max_retries=args.retries,
    )
    report = run_audit(entries, bad_rows, total_rows, client)

    if args.json:
        print(format_json_report(report))
    else:
        print(format_text_report(report))

    return compute_exit_code(report)


if __name__ == "__main__":
    raise SystemExit(main())

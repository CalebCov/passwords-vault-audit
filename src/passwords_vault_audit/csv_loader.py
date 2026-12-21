"""Read-only CSV loader with strict size, encoding, BOM, and column validation."""

import csv
from pathlib import Path

from .models import BadRow, ColumnConfig, VaultEntry
from .redact import format_display_label, strip_control_chars

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MB


class CsvInputError(Exception):
    """Raised when the CSV file itself cannot be safely opened or parsed."""


def load_vault_csv(
    csv_path: Path,
    columns: ColumnConfig = ColumnConfig(),
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    include_details: bool = False,
) -> tuple[list[VaultEntry], list[BadRow], int]:
    """Read a CSV in read-only mode and return (entries, bad_rows, total_rows)."""
    if not csv_path.exists() or not csv_path.is_file():
        raise CsvInputError("Input CSV file does not exist or is not a regular file.")

    try:
        size_bytes = csv_path.stat().st_size
    except OSError as exc:
        raise CsvInputError("Unable to inspect CSV file size.") from exc

    if size_bytes == 0:
        raise CsvInputError("Input CSV file is empty.")
    if size_bytes > max_bytes:
        raise CsvInputError(f"Input CSV exceeds maximum allowed size ({max_bytes} bytes).")

    try:
        raw_bytes = csv_path.read_bytes()
    except OSError as exc:
        raise CsvInputError("Unable to read CSV file.") from exc

    if b"\x00" in raw_bytes:
        raise CsvInputError("Input CSV contains null bytes and was rejected.")

    try:
        # utf-8-sig transparently strips a UTF-8 BOM if present while rejecting invalid UTF-8.
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CsvInputError("Input CSV must be valid UTF-8.") from exc

    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames is None:
        raise CsvInputError("Input CSV is missing a header row.")

    headers = {strip_control_chars(h) for h in reader.fieldnames if h is not None}
    required = {columns.name, columns.url, columns.username, columns.password}
    missing = sorted(required - headers)
    if missing:
        joined = ", ".join(strip_control_chars(col) for col in missing)
        raise CsvInputError(f"Missing required CSV column(s): {joined}")

    entries: list[VaultEntry] = []
    bad_rows: list[BadRow] = []
    total_rows = 0

    for row_number, row in enumerate(reader, start=2):
        total_rows += 1
        if None in row and row[None]:
            bad_rows.append(BadRow(row_number=row_number, reason="extra columns beyond header"))
            continue

        raw_password = row.get(columns.password)
        if raw_password is None or raw_password == "":
            bad_rows.append(BadRow(row_number=row_number, reason="missing or blank password"))
            continue

        label = format_display_label(
            row_number=row_number,
            name=row.get(columns.name) or "",
            url=row.get(columns.url) or "",
            username=row.get(columns.username) or "",
            include_details=include_details,
        )
        entries.append(
            VaultEntry(
                row_number=row_number,
                display_label=label,
                password=raw_password,
            )
        )

    return entries, bad_rows, total_rows

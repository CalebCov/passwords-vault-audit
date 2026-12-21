"""Data models for CSV rows, validation issues, and audit outcomes."""

from dataclasses import dataclass
from enum import Enum


class Priority(str, Enum):
    """Report ordering from highest risk to lowest risk."""

    BREACHED_AND_REUSED = "breached_and_reused"
    BREACHED = "breached"
    REUSED = "reused"
    NO_MATCH_FOUND = "no_match_found"
    NOT_CHECKED = "not_checked"


@dataclass(frozen=True)
class ColumnConfig:
    """Configurable CSV column names."""

    name: str = "name"
    url: str = "url"
    username: str = "username"
    password: str = "password"


@dataclass(frozen=True)
class BadRow:
    """Row-numbered input issue; never includes passwords or raw row dumps."""

    row_number: int
    reason: str


@dataclass(frozen=True)
class VaultEntry:
    """Validated password-bearing row ready for reuse and breach evaluation."""

    row_number: int
    display_label: str
    password: str


@dataclass(frozen=True)
class AuditItem:
    """Per-entry audit outcome for reporting."""

    row_number: int
    display_label: str
    priority: Priority
    breach_count: int | None
    reuse_count: int
    status_detail: str


@dataclass(frozen=True)
class AuditReport:
    """Complete run summary without secrets or full hashes."""

    total_rows_read: int
    entries_checked: int
    unique_passwords_queried: int
    bad_rows: tuple[BadRow, ...]
    items: tuple[AuditItem, ...]
    incomplete_lookups: int

"""Unit tests for passwords-vault-audit using fake HIBP responses."""

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from urllib.error import URLError

from passwords_vault_audit.auditor import run_audit
from passwords_vault_audit.cli import (
    EXIT_BAD_INPUT,
    EXIT_CLEAN,
    EXIT_FINDINGS,
    EXIT_INCOMPLETE,
    compute_exit_code,
    format_json_report,
    format_text_report,
    main,
)
from passwords_vault_audit.csv_loader import CsvInputError, load_vault_csv
from passwords_vault_audit.hibp_client import HibpClient, sha1_hex_upper
from passwords_vault_audit.models import ColumnConfig, Priority


def _range_lines_for(secret: str, count: int, *, include_padding: bool = True) -> str:
    digest = sha1_hex_upper(secret)
    suffix = digest[5:]
    lines = [f"{suffix}:{count}"]
    if include_padding:
        fake_pad = "F" * 35
        lines.append(f"{fake_pad}:0")
    lines.append("00000000000000000000000000000000000:42")
    return "\n".join(lines)


class AuditTests(unittest.TestCase):
    def _write_csv(self, tmp_dir: Path, content: str, *, encoding: str = "utf-8") -> Path:
        path = tmp_dir / "vault.csv"
        path.write_bytes(content.encode(encoding))
        return path

    def test_match_no_match_padding_and_reuse_priority(self) -> None:
        breached_shared = "SharedBreachedSecret!1"
        clean_unique = "UniqueCleanSecret!9"
        seen_urls: list[str] = []
        seen_headers: list[dict[str, str]] = []

        def fake_fetcher(url: str, headers: dict[str, str], timeout: float) -> str:
            self.assertGreater(timeout, 0)
            seen_urls.append(url)
            seen_headers.append(headers)
            prefix = url.rsplit("/", 1)[-1]
            if prefix == sha1_hex_upper(breached_shared)[:5]:
                return _range_lines_for(breached_shared, 17, include_padding=True)
            if prefix == sha1_hex_upper(clean_unique)[:5]:
                return "11111111111111111111111111111111111:5\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"
            raise AssertionError(f"Unexpected prefix requested: {prefix}")

        csv_text = (
            "name,url,username,password\n"
            f"Mail,https://mail.example.com,alice,{clean_unique}\n"
            f"Bank,https://bank.example.com,alice,{breached_shared}\n"
            f"Shop,https://shop.example.com,alice,{breached_shared}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = self._write_csv(Path(tmp), csv_text)
            entries, bad_rows, total_rows = load_vault_csv(csv_path)

        self.assertEqual(total_rows, 3)
        self.assertEqual(bad_rows, [])
        # Deduplication: only 2 unique passwords should trigger API calls.
        client = HibpClient(fetcher=fake_fetcher, max_retries=0)
        report = run_audit(entries, bad_rows, total_rows, client)

        self.assertEqual(report.unique_passwords_queried, 2)
        self.assertEqual(len(seen_urls), 2)
        for url in seen_urls:
            prefix = url.rsplit("/", 1)[-1]
            self.assertEqual(len(prefix), 5)
        for headers in seen_headers:
            self.assertEqual(headers.get("Add-Padding"), "true")
            self.assertIn("passwords-vault-audit", headers.get("User-Agent", ""))

        # Highest priority first: rows 3 and 4 are breached + reused; row 2 is no_match_found.
        self.assertEqual(report.items[0].priority, Priority.BREACHED_AND_REUSED)
        self.assertEqual(report.items[1].priority, Priority.BREACHED_AND_REUSED)
        self.assertEqual(report.items[2].priority, Priority.NO_MATCH_FOUND)
        self.assertEqual(compute_exit_code(report), EXIT_FINDINGS)

        # Verify no secrets, full hashes, or raw usernames leak in text or JSON output.
        text_out = format_text_report(report)
        json_out = format_json_report(report)
        forbidden = (
            breached_shared,
            clean_unique,
            sha1_hex_upper(breached_shared),
            sha1_hex_upper(clean_unique),
            "alice",
        )
        for secret_or_hash in forbidden:
            self.assertNotIn(secret_or_hash, text_out)
            self.assertNotIn(secret_or_hash, json_out)
        parsed = json.loads(json_out)
        self.assertEqual(parsed["summary"]["unique_passwords_queried"], 2)

    def test_malformed_reply_is_not_checked_and_beats_findings_exit_code(self) -> None:
        breached_pw = "LeakedPass!2026"
        unknown_pw = "TimeoutPass!2026"

        def fake_fetcher(url: str, headers: dict[str, str], timeout: float) -> str:
            prefix = url.rsplit("/", 1)[-1]
            if prefix == sha1_hex_upper(breached_pw)[:5]:
                return _range_lines_for(breached_pw, 9)
            return "NOT-A-VALID-HIBP-RESPONSE"

        csv_text = (
            "name,url,username,password\n"
            f"A,https://a.example.com,u1,{breached_pw}\n"
            f"B,https://b.example.com,u2,{unknown_pw}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = self._write_csv(Path(tmp), csv_text)
            entries, bad_rows, total_rows = load_vault_csv(csv_path)

        client = HibpClient(fetcher=fake_fetcher, max_retries=0)
        report = run_audit(entries, bad_rows, total_rows, client)

        self.assertEqual(report.incomplete_lookups, 1)
        priorities = {item.priority for item in report.items}
        self.assertIn(Priority.BREACHED, priorities)
        self.assertIn(Priority.NOT_CHECKED, priorities)
        self.assertEqual(compute_exit_code(report), EXIT_INCOMPLETE)

    def test_timeout_retries_and_marks_incomplete(self) -> None:
        calls = 0

        def slow_fetcher(url: str, headers: dict[str, str], timeout: float) -> str:
            nonlocal calls
            calls += 1
            raise URLError("timed out")

        client = HibpClient(
            fetcher=slow_fetcher,
            max_retries=2,
            backoff_seconds=0.0,
            sleeper=lambda _: None,
        )
        result = client.lookup_password("SomePassword!123")
        self.assertFalse(result.complete)
        self.assertIsNone(result.count)
        self.assertEqual(calls, 3)

    def test_missing_column_raises_csv_input_error(self) -> None:
        csv_text = "name,url,password\nMail,https://mail.example.com,Secret!1\n"
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = self._write_csv(Path(tmp), csv_text)
            with self.assertRaises(CsvInputError):
                load_vault_csv(csv_path)

    def test_blank_password_recorded_as_bad_row_and_custom_columns(self) -> None:
        csv_text = (
            "\ufeffTitle,Website,Login,Secret\n"
            "One,https://one.example.com,user1,\n"
            "Two,https://two.example.com,user2,ValidSecret!1\n"
        )
        cols = ColumnConfig(name="Title", url="Website", username="Login", password="Secret")
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = self._write_csv(Path(tmp), csv_text)
            entries, bad_rows, total_rows = load_vault_csv(csv_path, cols)

        self.assertEqual(total_rows, 2)
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(bad_rows), 1)
        self.assertEqual(bad_rows[0].row_number, 2)
        self.assertIn("blank", bad_rows[0].reason)

    def test_cli_bad_input_exit_code_and_clean_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_path = Path(tmp) / "does_not_exist.csv"
            rc = main(["--csv", str(missing_path)])
            self.assertEqual(rc, EXIT_BAD_INPUT)

            clean_pw = "CleanPass!999"
            csv_path = self._write_csv(
                Path(tmp),
                f"name,url,username,password\nMail,https://mail.example.com,u,{clean_pw}\n",
            )
            prefix = sha1_hex_upper(clean_pw)[:5]

            # Point --api-url at a file:// URI? No, use a tiny monkeypatch on default_http_get via unittest.mock.
            from unittest.mock import patch

            def fake_get(url: str, headers: dict[str, str], timeout: float) -> str:
                self.assertTrue(url.endswith(f"/{prefix}"))
                return "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"

            buf = io.StringIO()
            with patch("passwords_vault_audit.hibp_client.default_http_get", side_effect=fake_get):
                with redirect_stdout(buf):
                    rc_clean = main(["--csv", str(csv_path), "--retries", "0"])
            self.assertEqual(rc_clean, EXIT_CLEAN)
            self.assertNotIn(clean_pw, buf.getvalue())
            self.assertNotIn(hashlib.sha1(clean_pw.encode("utf-8")).hexdigest().upper(), buf.getvalue())


if __name__ == "__main__":
    unittest.main()

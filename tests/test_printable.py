"""The printable report: complete, honest about what it leaves out, and safe to open."""
import json
import re
import tempfile
import unittest
from pathlib import Path

from mobile_df import printable
from mobile_df.cli import main
from mobile_df.demo import create_demo
from mobile_df.pipeline import analyze


def sms(index, body, source_id=None):
    return {"id": source_id or f"id{index}", "source": "sqlite", "kind": "database_row", "path": "mmssms.db",
            "severity": "info", "timestamp": f"2026-01-01T00:{index:02d}:00+00:00",
            "detail": {"table": "sms", "values": {"type": 1, "address": "123", "body": body}}}


def case(findings, **extra):
    return {"case_id": "CASE-1", "status": "completed", "evidence": "phone", "evidence_kind": "directory",
            "started_utc": "2026-02-01T00:00:00+00:00", "completed_utc": "2026-02-01T00:10:00+00:00",
            "inventory": [{"path": f"f{i}", "size": 1, "sha256": "a" * 64} for i in range(30)],
            "integrity": {"status": "verified"}, "findings": findings, "tool_runs": [], "warnings": [],
            "limitations": [], **extra}


class RenderTests(unittest.TestCase):
    def test_evidence_text_cannot_add_markup_or_scripts(self):
        page = printable.render(case([sms(1, "<script>alert(1)</script><b>x")], case_id="<img src=x>"), "A & B")
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertIn("A &amp; B", page)

    def test_selection_keeps_the_most_recent_and_states_the_totals(self):
        page = printable.render(case([sms(i, f"message {i}") for i in range(40)]), per_category=5, manifest_hash="f" * 64)
        self.assertIn("Messages: 5 of 40 shown", page)
        self.assertEqual(re.findall(r"message (\d+)", page), ["35", "36", "37", "38", "39"])
        self.assertIn("First 20 of 30 files", page)
        self.assertIn("f" * 64, page, "the manifest hash ties the unlisted files to this report")

    def test_copies_print_once_and_bookkeeping_rows_come_last(self):
        bookkeeping = {"id": "b", "source": "sqlite", "kind": "database_row", "path": "mmssms.db", "timestamp": None,
                       "detail": {"table": "threads", "values": {"snippet": "x"}}}
        rows = printable.select([bookkeeping, sms(1, "hi"), sms(1, "hi", "copy"), sms(2, "bye")], 2)
        self.assertEqual([f["id"] for f, _ in rows], ["id1", "id2"])

    def test_changed_evidence_is_never_called_verified(self):
        page = printable.render(case([], integrity={"status": "changed"}))
        self.assertIn("changed: check before relying", page)
        self.assertNotIn("Verified.", page)


class CreateTests(unittest.TestCase):
    def test_real_case_to_html_and_pdf(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            analyze(create_demo(root / "fixture")["evidence"], root / "case", tools=["sqlite"], config={})
            before = (root / "case/results.json").read_bytes()
            self.assertEqual(main(["report", str(root / "case"), "--examiner", "N. M.", "--no-pdf"]), 0)
            page = (root / "case" / printable.HTML_NAME).read_text(encoding="utf-8")
            for text in ("Evidence integrity", "Verified.", "N. M.", "Sign-off", "Tools used"):
                self.assertIn(text, page)
            self.assertEqual((root / "case/results.json").read_bytes(), before, "the case record is not touched")
            if not printable.edge():
                self.skipTest("Microsoft Edge is not installed")
            self.assertIsNone(printable.to_pdf(root / "case" / printable.HTML_NAME, root / "out.pdf"))
            self.assertTrue((root / "out.pdf").read_bytes().startswith(b"%PDF"))

    def test_missing_browser_is_explained(self):
        with tempfile.TemporaryDirectory() as folder:
            page = Path(folder) / "p.html"
            page.write_text("x")
            self.assertIn("could not make the PDF", printable.to_pdf(page, Path(folder) / "p.pdf", browser="Z:/none.exe"))


if __name__ == "__main__":
    unittest.main()

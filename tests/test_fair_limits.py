"""The per-tool finding limit is shared between categories and reports, so small reports are never cut off."""
import collections
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from mobile_df.adapters import fair_json_lines
from mobile_df.limits import describe, plan, share
from mobile_df.pipeline import analyze

# Stands in for ALEAPP on a real phone: two huge reports sort before a small SMS report.
FAKE_ALEAPP = r'''
import sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index("-o") + 1]) / "_TSV Exports"
out.mkdir(parents=True)
for name, count in (("Digital Wellbeing - Events", 900), ("Netstats", 700), ("SMS Messages", 26)):
    (out / f"{name}.tsv").write_text("Name\tValue\n" + "".join(f"{name}\t{i}\n" for i in range(count)), encoding="utf-8")
'''


class ShareTests(unittest.TestCase):
    def test_small_counts_stay_whole_and_the_limit_is_used_fully(self):
        self.assertEqual(share({"a": 5, "b": 1000, "c": 1000}, 105), {"a": 5, "b": 50, "c": 50})
        self.assertEqual(sum(share({"a": 7, "b": 90, "c": 91}, 100).values()), 100)
        self.assertEqual(share({}, 10), {})
        self.assertEqual(sum(share({i: 5 for i in range(50)}, 10).values()), 10, "more groups than the limit")

    def test_categories_are_shared_before_groups(self):
        # 200 unimportant databases must not squeeze the one messages database.
        counts = {("files", f"db{i}"): 100 for i in range(200)} | {("messages", "sms"): 400}
        quotas = plan(counts, 1000)
        self.assertEqual(quotas[("messages", "sms")], 400)
        self.assertEqual(sum(quotas.values()), 1000)

    def test_nothing_is_trimmed_or_reported_below_the_limit(self):
        counts = {("web", "a"): 3, ("files", "b"): 4}
        self.assertEqual(plan(counts, 7), counts)
        self.assertIsNone(describe(counts, plan(counts, 7)))


class ToolLimitTests(unittest.TestCase):
    def test_aleapp_keeps_the_small_sms_report_whole(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "evidence").mkdir()
            (root / "evidence" / "note.txt").write_text("x")
            script = root / "fake.py"
            script.write_text(FAKE_ALEAPP, encoding="utf-8")
            result = analyze(root / "evidence", root / "case", tools=["aleapp"], max_findings=200,
                             config={"commands": {"aleapp": [sys.executable, str(script)]}})
            [run] = [r for r in result["tool_runs"] if r["tool"] == "aleapp"]
            names = collections.Counter(f["detail"]["Name"] for f in result["findings"] if f["source"] == "aleapp")
            self.assertEqual(names["SMS Messages"], 26)
            self.assertEqual(sum(names.values()), 200)
            self.assertEqual(run["status"], "partial")
            self.assertIn("kept 200 of 1,626 records", run["reason"])
            self.assertIn("Digital Wellbeing - Events (87 of 900)", run["reason"])

    def test_sqlite_keeps_messages_and_reports_both_limit_and_unreadable_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            evidence = root / "evidence"
            evidence.mkdir()
            for name, table, count in (("aaa.db", "noise", 500), ("bbb.db", "noise", 500), ("mmssms.db", "sms", 30)):
                with closing(sqlite3.connect(evidence / name)) as db:
                    db.execute(f"CREATE TABLE {table} (body TEXT)")
                    db.executemany(f"INSERT INTO {table} VALUES (?)", [(f"{name}{i}",) for i in range(count)])
                    db.commit()
            (evidence / "zzz.db").write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)
            result = analyze(evidence, root / "case", tools=["sqlite"], config={}, max_findings=200)
            [run] = [r for r in result["tool_runs"] if r["tool"] == "sqlite"]
            sms = [f for f in result["findings"] if f["kind"] == "database_row" and f["detail"]["table"] == "sms"]
            self.assertEqual(len(sms), 30, "messages sort after the noise but are all kept")
            self.assertEqual(run["findings_count"], 200)
            self.assertIn("could not read 1 of 4 databases", run["reason"])
            self.assertIn("Finding limit reached", run["reason"], "the limit is no longer hidden by the other problem")

    def test_half_written_last_line_after_a_timeout_is_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "out.txt"
            good = {"source": "sqlite", "kind": "database_row", "path": "a.db", "detail": {"table": "t"}}
            path.write_text(json.dumps(good) + "\n" + json.dumps(good)[:40], encoding="utf-8")
            self.assertEqual(fair_json_lines(path, 10), ([(1, good)], None))


if __name__ == "__main__":
    unittest.main()

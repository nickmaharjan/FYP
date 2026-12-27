"""Resource figures per tool, a report page of bounded size, and the generated scale data."""
import copy
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mobile_df import report
from mobile_df.core import artifact
from mobile_df.runner import execute
from mobile_df.scale import measure


class ResourceTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows job objects")
    def test_memory_and_cpu_of_child_processes_are_counted(self):
        with tempfile.TemporaryDirectory() as folder:
            child = "x = bytearray(120 * 1024 * 1024); sum(range(6_000_000))"
            parent = f"import subprocess, sys, time; time.sleep(0.3); subprocess.run([sys.executable, '-c', {child!r}])"
            step = execute("t", [sys.executable, "-c", parent], Path(folder), 60)
            self.assertEqual(step["status"], "success")
            self.assertGreater(step["peak_memory_mb"], 120)
            self.assertGreater(step["cpu_seconds"], 0.05)

    def test_docker_client_is_not_reported_as_the_tool(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch("mobile_df.runner.Meter", side_effect=AssertionError("measured")):
            step = execute("t", [str(Path(folder) / "docker.exe"), "run"], Path(folder), 5)
            self.assertNotIn("peak_memory_mb", step)


class CompactReportTests(unittest.TestCase):
    def case(self, count):
        findings = [artifact("inventory", "file", "a", {"sha256": "a" * 64})]
        findings += [artifact("sqlite", "database_row", "x.db", {"table": "t", "values": {"n": i}},
                              f"2026-01-01T{i // 3600:02d}:{i // 60 % 60:02d}:{i % 60:02d}+00:00") for i in range(count)]
        findings.append(artifact("sqlite", "database_row", "mmssms.db", {"table": "sms", "values": {"body": "y" * 9000}}))
        return {"case_id": "C", "evidence_kind": "directory", "findings": findings, "timeline": [f for f in findings if f["timestamp"]],
                "inventory": [{"path": str(i), "size": 1, "sha256": "a" * 64} for i in range(count)], "correlations": [],
                "integrity": {"status": "verified"}, "metrics": {}}

    def test_large_groups_are_trimmed_with_a_note_and_the_case_is_untouched(self):
        result = self.case(50)
        before = copy.deepcopy(result)
        with mock.patch.multiple(report, PER_CATEGORY=10, MAX_INVENTORY=20):
            page = report.compact(result)
        self.assertEqual(result, before)
        numbers = [f["detail"]["values"]["n"] for f in page["findings"] if "n" in f["detail"]["values"]]
        self.assertEqual(numbers, list(range(40, 50)), "the most recent are kept")
        self.assertIn("Files & system: 10 of 50", page["report_note"])
        self.assertIn("Evidence files: 20 of 50", page["report_note"])
        text = next(f for f in page["findings"] if f["path"] == "mmssms.db")["detail"]["values"]["body"]
        self.assertIn("shortened in this report; 9,000 characters", text)
        self.assertNotIn("timeline", page)

    def test_small_case_keeps_everything_and_counts_come_from_the_whole_case(self):
        page = report.render_report(self.case(5))
        data = json.loads(re.search(r"window\.CASE_DATA=(.*?);</script>", page).group(1))
        self.assertNotIn("report_note", data)
        self.assertEqual(len(data["findings"]), 6)
        self.assertEqual({c["key"]: c["count"] for c in data["overview"]["categories"]}, {"files": 5, "messages": 1, "evidence": 1})


class ScaleTests(unittest.TestCase):
    def test_generated_phone_is_analysed_and_measured(self):
        with tempfile.TemporaryDirectory() as folder:
            figures = measure(Path(folder) / "out", 4, {}, tools=["sqlite"])
            self.assertEqual((figures["content"]["databases"], figures["content"]["rows"]), (8, 4800))
            [run] = figures["tools"]
            self.assertEqual((run["status"], run["findings_count"]), ("success", 4 * (2 + 600 + 1)), "copies are read once")
            self.assertEqual(figures["integrity"], "verified")


if __name__ == "__main__":
    unittest.main()

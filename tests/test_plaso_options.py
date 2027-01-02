"""Plaso options: date range, Android parsers on phone extractions, and a shared finding limit."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from mobile_df.adapters import PLASO_ANDROID_PARSERS, looks_like_android, plaso_date_filter
from mobile_df.pipeline import analyze
from mobile_df.settings import DEFAULTS, plaso_range, validate

FAKE_EXTRACT = "import sys, pathlib; pathlib.Path(sys.argv[sys.argv.index('--storage-file') + 1]).write_text('x')"
FAKE_EXPORT = r'''
import json, sys
rows = [("fs:stat", 300)] + [("chrome:history:page_visited", 4)]
with open(sys.argv[sys.argv.index("-w") + 1], "w") as out:
    for kind, count in rows:
        for i in range(count):
            out.write(json.dumps({"data_type": kind, "timestamp": 1600000000000000 + i, "message": f"{kind} {i}"}) + "\n")
'''


class PlasoOptionTests(unittest.TestCase):
    def run_plaso(self, root, android, **options):
        evidence = root / "ev"
        note = evidence / ("Pixel 3/data/data/app" if android else "documents") / "note.txt"
        note.parent.mkdir(parents=True)
        note.write_text("x")
        for name, text in (("extract.py", FAKE_EXTRACT), ("export.py", FAKE_EXPORT)):
            (root / name).write_text(text)
        config = {"commands": {"plaso": [sys.executable, str(root / "extract.py")],
                               "psort": [sys.executable, str(root / "export.py")]}}
        result = analyze(evidence, root / "case", tools=["plaso"], config=config, **options)
        run = next(r for r in result["tool_runs"] if r["tool"] == "plaso")
        return result, run, [step["command"] for step in run["steps"]]

    def test_phone_uses_android_parsers_unless_all_is_chosen(self):
        for android, parsers, expected in ((True, "auto", True), (True, "all", False), (False, "auto", False)):
            with self.subTest(android=android, parsers=parsers), tempfile.TemporaryDirectory() as folder:
                _, run, commands = self.run_plaso(Path(folder), android, plaso_parsers=parsers)
                self.assertEqual(run["status"], "success")
                self.assertEqual(PLASO_ANDROID_PARSERS in commands[0], expected)

    def test_limit_keeps_rare_events_and_date_range_reaches_psort(self):
        with tempfile.TemporaryDirectory() as folder:
            result, run, commands = self.run_plaso(Path(folder), True, max_findings=50, plaso_from="2020-01-05",
                                                   plaso_to="2020-01-31")
            kinds = [f["detail"]["data_type"] for f in result["findings"] if f["source"] == "plaso"]
            self.assertEqual((len(kinds), kinds.count("chrome:history:page_visited")), (50, 4))
            self.assertIn("kept 50 of 304 records", run["reason"])
            self.assertEqual(commands[1][-1], "date >= datetime('2020-01-05T00:00:00') AND date < datetime('2020-02-01T00:00:00')")
            status = json.loads((Path(folder) / "case/status.json").read_text(encoding="utf-8"))
            self.assertEqual(status["rerun"]["plaso_from"], "2020-01-05", "a re-run uses the same range")

    def test_dates_are_validated(self):
        self.assertEqual(plaso_range(None, " 2026-07-15 "), ("", "2026-07-15"))
        self.assertEqual(plaso_date_filter("", ""), [])
        for bad in (("15/07/2026", ""), ("2026-08-01", "2026-07-01"), ("2026-01-01' OR 1", "")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                plaso_range(*bad)
        self.assertTrue(validate({**DEFAULTS, "plaso_from": "yesterday"})[1])

    def test_android_layouts(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertFalse(looks_like_android(Path(folder)))
            (Path(folder) / "dump/Pixel 3/data/data").mkdir(parents=True)
            self.assertTrue(looks_like_android(Path(folder)))


class DockerStoppedTests(unittest.TestCase):
    def test_reason_says_to_start_docker(self):
        """A stand-in for docker that fails as the real one does while Docker Desktop is closed."""
        import sys
        import tempfile
        from pathlib import Path

        from mobile_df.pipeline import analyze

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ev").mkdir()
            (root / "ev/a.txt").write_text("x")
            for text, expected in (("failed to connect to the docker API at npipe:////./pipe/x; check if the daemon is running", True),
                                   ("Unable to find image 'x' locally", False)):
                (root / "docker.py").write_text(f"import sys\nsys.stderr.write({text!r})\nsys.exit(1)\n")
                config = {"commands": {"docker": [sys.executable, str(root / "docker.py")]}, "plaso_docker_image": "example/plaso:1"}
                result = analyze(root / "ev", root / f"case-{expected}", tools=["plaso"], config=config)
                run = next(item for item in result["tool_runs"] if item["tool"] == "plaso")
                self.assertEqual(run["status"], "failed", run)
                self.assertEqual("Start Docker Desktop" in (run.get("reason") or ""), expected, run)


if __name__ == "__main__":
    unittest.main()

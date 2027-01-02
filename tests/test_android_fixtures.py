"""ext4, bug report and AndroidQF fixtures, their expected findings, and automatic AndroidQF detection."""
import sqlite3
import struct
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path

from mobile_df.adapters import Context, MVTAdapter
from mobile_df.config import doctor, load_config
from mobile_df.core import artifact
from mobile_df.evaluation import evaluate
from mobile_df.fixtures import BLOCK, PARTITION_SECTOR, SPY, bugreport_text, create_android_fixtures, create_androidqf, create_ext4_disk, sms_database
from mobile_df.pipeline import analyze


class FixtureTests(unittest.TestCase):
    """Run without any optional tool."""

    def test_ext4_disk_has_a_partition_table_and_file_system(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "disk.img"
            create_ext4_disk(path)
            data = path.read_bytes()
            self.assertEqual((data[450], struct.unpack_from("<I", data, 454)[0]), (0x83, PARTITION_SECTOR))
            system = data[PARTITION_SECTOR * 512:]
            self.assertEqual(struct.unpack_from("<H", system, 1024 + 56)[0], 0xEF53)
            free = struct.unpack_from("<I", system, 1024 + 12)[0]
            used = sum(bin(byte).count("1") for byte in system[2 * BLOCK:2 * BLOCK + 128])
            self.assertEqual(free + used, 1024, "superblock and block bitmap agree")
            self.assertIn(b"removed.txt", system)

    def test_sms_database_and_archives_are_readable(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sms.db"
            path.write_bytes(sms_database())
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM sms").fetchone()[0], 2)
            cases = create_android_fixtures(Path(folder) / "fixtures")
            with zipfile.ZipFile(cases["bugreport"]["evidence"]) as archive:
                self.assertIn(archive.read("main_entry.txt").decode(), archive.namelist())
            self.assertIn(f"Package [{SPY}]", bugreport_text())

    def test_androidqf_folder_is_recognised(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            create_androidqf(root / "qf")
            self.assertEqual(MVTAdapter().mode(Context(root / "qf", root, "directory", {})), "androidqf")
            (root / "other").mkdir()
            (root / "other/acquisition.json").write_text("{}")
            self.assertIsNone(MVTAdapter().mode(Context(root / "other", root, "directory", {})))

    def test_new_checks_pass_and_fail(self):
        case = {"evidence_kind": "image", "integrity": {"status": "verified"},
                "tool_runs": [{"tool": "sleuthkit", "status": "success"}, {"tool": "mvt", "status": "success"}],
                "findings": [artifact("sleuthkit", "filesystem_entry", "a/gone.txt", {"deleted": True}),
                             artifact("mvt", "mobile_artifact", "x", {}, provenance={"output": "tools/mvt/aqf_packages.json"}),
                             artifact("mvt", "indicator", "x", {"message": f'app "{SPY}"'})]}
        good = {"deleted_files": ["a/gone.txt"], "mvt_records": {"aqf_packages": 1}, "mvt_indicators": [SPY]}
        self.assertEqual(evaluate(case, good)["summary"], {"pass": 4, "fail": 0, "skipped": 0, "unsupported": 0})
        bad = {"deleted_files": ["a/kept.txt"], "mvt_records": {"aqf_packages": 2, "aqf_processes": 1}, "mvt_indicators": ["com.other"]}
        self.assertEqual(evaluate(case, bad)["summary"]["fail"], 3)


class RealToolTests(unittest.TestCase):
    """The same cases with the installed tools; skipped where they are missing."""

    def check(self, name):
        config = load_config()
        ready = doctor(config)
        with tempfile.TemporaryDirectory() as folder:
            case = create_android_fixtures(Path(folder) / "fixtures")[name]
            missing = [tool for tool in case["tools"] if not ready[tool]["available"]]
            if missing:
                self.skipTest("Not installed: " + ", ".join(missing))
            result = analyze(case["evidence"], Path(folder) / "case", tools=case["tools"], config=config, **case["options"])
            evaluation = evaluate(result, case["expected"])
            self.assertEqual(evaluation["verdict"], "pass", evaluation["checks"])
            self.assertEqual(evaluation["summary"]["pass"], len(evaluation["checks"]), evaluation["checks"])

    def test_ext4_disk(self):
        self.check("ext4")

    def test_bugreport(self):
        self.check("bugreport")

    def test_androidqf(self):
        self.check("androidqf")


if __name__ == "__main__":
    unittest.main()

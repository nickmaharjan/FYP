"""Byte-identical files are analysed once, and every other location is still recorded."""
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from mobile_df.pipeline import analyze
from mobile_df.summary import categorize, describe
from mobile_df.worker import with_copies


def database(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE sms (body TEXT)")
        db.execute("INSERT INTO sms VALUES (?)", (text,))
        db.commit()


class IdenticalCopiesTests(unittest.TestCase):
    def test_same_size_different_content_and_different_wal_are_not_copies(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, content in (("a", b"one"), ("b", b"two"), ("c", b"one"), ("d", b"one"), ("e", b""), ("f", b"")):
                (root / name).write_bytes(content)
            (root / "d-wal").write_bytes(b"pending change")
            files = [root / name for name in "abcdef"]
            found = {path.name: [copy.name for copy in copies] for path, copies in with_copies(files, ("-wal",))}
            self.assertEqual(found, {"a": ["c"], "b": [], "d": [], "e": [], "f": []})

    def test_sqlite_reads_a_mirrored_database_once_and_lists_the_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            first, mirror = root / "ev/data/data/app/mmssms.db", root / "ev/data/user/0/app/mmssms.db"
            database(first, "hello")
            mirror.parent.mkdir(parents=True)
            shutil.copyfile(first, mirror)
            database(root / "ev/data/user/10/app/mmssms.db", "other")      # a second user's own messages
            result = analyze(root / "ev", root / "case", tools=["sqlite"], config={})
            found = [f for f in result["findings"] if f["source"] == "sqlite"]
            rows = [(f["path"], f["detail"]["values"]["body"]) for f in found if f["kind"] == "database_row"]
            self.assertEqual(rows, [("data/data/app/mmssms.db", "hello"), ("data/user/10/app/mmssms.db", "other")])
            [copies] = [f for f in found if f["kind"] == "identical_copies"]
            self.assertEqual(copies["detail"]["copies"], ["data/user/0/app/mmssms.db"])
            self.assertEqual(categorize(copies), "files", "a copy note is not a message")
            self.assertIn("1 identical copy, analysed once: data/user/0/app/mmssms.db", describe(copies))
            self.assertEqual(result["metrics"]["files"], 3, "the manifest still lists and hashes every file")

    def test_yara_reports_one_match_with_the_other_locations(self):
        try:
            import yara  # noqa: F401
        except ImportError:
            self.skipTest("yara-python is not installed")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ev/b").mkdir(parents=True)
            for name in ("ev/a.txt", "ev/b/a.txt"):
                (root / name).write_text("marker here")
            (root / "ev/c.txt").write_text("marker elsewhere")
            for name in ("ev/plain1.txt", "ev/plain2.txt"):
                (root / name).write_text("nothing here")
            rules = root / "r.yar"
            rules.write_text('rule Marker { strings: $a = "marker" condition: $a }')
            result = analyze(root / "ev", root / "case", tools=["yara"], config={}, yara_rules=rules)
            found = [(f["kind"], f["path"], f["detail"].get("copies")) for f in result["findings"] if f["source"] == "yara"]
            self.assertEqual(sorted(found), [("identical_copies", "a.txt", ["b/a.txt"]), ("rule_match", "a.txt", None),
                                             ("rule_match", "c.txt", None)])


if __name__ == "__main__":
    unittest.main()

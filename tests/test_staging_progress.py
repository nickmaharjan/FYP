"""Hashing and copying show progress, can be cancelled, and never start without enough disk space."""
import collections
import json
import os
import stat
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from mobile_df import evidence
from mobile_df.pipeline import analyze
from mobile_df.progress import ProgressModel
from mobile_df.server import add_message

Usage = collections.namedtuple("Usage", "total used free")


def phone(root, files=40, size=20000):
    (root / "ev/data").mkdir(parents=True)
    for index in range(files):
        (root / f"ev/data/{index}.bin").write_bytes(bytes([index]) * size)
    return root / "ev"


class SpaceTests(unittest.TestCase):
    def test_case_is_refused_before_anything_is_written(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = phone(root)
            with mock.patch.object(evidence.shutil, "disk_usage", return_value=Usage(10**9, 10**9, 10**6)):
                with self.assertRaisesRegex(ValueError, "Not enough free space.*0.2 GB.*Settings"):
                    analyze(source, root / "cases/new", tools=["sqlite"], config={})
            self.assertFalse((root / "cases").exists())

    def test_archives_count_their_unpacked_size(self):
        with tempfile.TemporaryDirectory() as folder:
            packed = Path(folder) / "a.zip"
            with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("zeros", b"\0" * 5_000_000)
            self.assertGreater(evidence.space_needed(packed, "archive"), 5_000_000)
            self.assertLess(evidence.space_needed(packed, "image"), 100_000)
            self.assertEqual(evidence.space_needed(phone(Path(folder), 3, 100), "directory"), 300)


class CancelTests(unittest.TestCase):
    def cancel_at(self, label, source=None, **options):
        """Analyse and press cancel at the first message that starts with label."""
        with tempfile.TemporaryDirectory() as folder:
            root, cancel, messages = Path(folder), threading.Event(), []
            evidence_path = source(root) if source else phone(root)

            def progress(message):
                messages.append(message)
                if message.startswith(label):
                    cancel.set()

            result = analyze(evidence_path, root / "case", tools=["sqlite"], config={}, progress=progress, cancel=cancel, **options)
            left = (root / "case/working").exists()
            saved = json.loads((root / "case/results.json").read_text(encoding="utf-8"))
            self.assertTrue(evidence_path.exists())
            return result, messages, left, saved

    def test_cancel_while_hashing_or_copying_stops_and_cleans_up(self):
        for label in ("Hashing original evidence: ", "Copying the evidence: ", "Checking the working copy: "):
            with self.subTest(label=label):
                result, messages, left, saved = self.cancel_at(label)
                self.assertEqual((result["status"], saved["status"]), ("cancelled", "cancelled"))
                self.assertEqual(result["integrity"]["status"], "not_checked", "never called verified")
                self.assertFalse(left, "no half-made copy is left on the disk")
                self.assertFalse(any(m.startswith("Running") for m in messages))

    def test_cancel_while_unpacking(self):
        def archive(root):
            with zipfile.ZipFile(root / "a.zip", "w") as packed:
                for index in range(20):
                    packed.writestr(f"{index}.bin", os.urandom(1000))
            return root / "a.zip"

        result, messages, left, _ = self.cancel_at("Unpacking the archive", archive)
        self.assertEqual((result["status"], left), ("cancelled", False))
        self.assertEqual(messages.count("Unpacking the archive"), 1)

    def test_queued_files_are_dropped_after_a_cancel(self):
        started = []

        def work(item):
            started.append(item)
            raise evidence.Cancelled()

        with self.assertRaises(evidence.Cancelled):
            evidence.in_parallel(work, range(5000))
        self.assertLessEqual(len(started), evidence.PARALLEL_FILES)

    def test_large_file_copy_is_exact_and_read_only_copies_can_be_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder) / "big.dd", Path(folder) / "copy/big.dd"
            target.parent.mkdir()
            with source.open("wb") as stream:
                stream.seek(65 * 1024 * 1024)
                stream.write(b"end")
            os.utime(source, ns=(10**18, 10**18))
            os.chmod(source, stat.S_IREAD)
            seen = []
            evidence.copy_file(source, target, seen.append)
            self.assertEqual(sum(seen), source.stat().st_size)
            self.assertEqual((evidence.sha256(target), target.stat().st_mtime_ns), (evidence.sha256(source), 10**18))
            evidence.remove_tree(target.parent)
            self.assertFalse(target.parent.exists())
            os.chmod(source, stat.S_IWRITE)


class ProgressTests(unittest.TestCase):
    def test_percentages_move_the_bar_forward_only_and_stay_out_of_the_audit_log(self):
        with tempfile.TemporaryDirectory() as folder:
            root, model, steps = Path(folder), ProgressModel(["sqlite"]), []

            def progress(message):
                model.update(message)
                steps.append((message, model.fraction))

            result = analyze(phone(root), root / "case", tools=["sqlite"], config={}, progress=progress)
            self.assertEqual(result["status"], "completed")
            fractions = [fraction for _, fraction in steps]
            self.assertEqual(fractions, sorted(fractions))
            self.assertEqual(fractions[-1], 1.0)
            for label in ("Hashing original evidence: 100%", "Copying the evidence: 100%", "Checking the working copy: 100%",
                          "Verifying original evidence after analysis: 100%"):
                self.assertIn(label, [message for message, _ in steps])
            self.assertNotIn("%", (root / "case/audit.jsonl").read_text(encoding="utf-8"))

    def test_dashboard_replaces_percentages_of_one_stage(self):
        messages = []
        for message in ("Hashing original evidence", "Hashing original evidence: 1%", "Hashing original evidence: 2%",
                        "Copying the evidence: 1%", "sqlite: success (3 findings)", "yara: success (1 findings)"):
            add_message(messages, message)
        self.assertEqual(messages, ["Hashing original evidence", "Hashing original evidence: 2%", "Copying the evidence: 1%",
                                    "sqlite: success (3 findings)", "yara: success (1 findings)"])


if __name__ == "__main__":
    unittest.main()

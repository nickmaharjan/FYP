"""Samsung-style bug report archives: Windows-invalid file names and MVT bug report detection."""
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from mobile_df.adapters import Context, MVTAdapter
from mobile_df.evidence import RENAMED_ENTRIES, archive_target, unpack, windows_safe
from mobile_df.pipeline import analyze


def bugreport_zip(path, extra=()):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("main_entry.txt", "dumpstate-2026-11-27-07-26-24.txt")
        archive.writestr("dumpstate-2026-11-27-07-26-24.txt", "== dumpstate: 2026-11-27 07:26:24\n")
        # Real Samsung bug reports contain HAL service names with "::".
        archive.writestr("lshal-debug/android.frameworks.cameraservice.service@2.0::ICameraService_default.txt", "x")
        for name in extra:
            archive.writestr(name, "x")


class WindowsSafeNameTests(unittest.TestCase):
    def test_invalid_characters_and_device_names_are_neutralised(self):
        self.assertEqual(windows_safe("service@2.0::IFoo_default.txt"), "service@2.0__IFoo_default.txt")
        self.assertEqual(windows_safe('a<b>c"d|e?f*g'), "a_b_c_d_e_f_g")
        self.assertEqual(windows_safe("trailing. "), "trailing_")
        self.assertEqual(windows_safe("CON.txt"), "_CON.txt")
        self.assertEqual(windows_safe("normal.db"), "normal.db")

    def test_path_tricks_are_still_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for bad in ("../escape.txt", "a/../../b.txt", "/abs.txt"):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "Unsafe archive entry"):
                    archive_target(bad, root, set(), [])


class SamsungBugreportTests(unittest.TestCase):
    def test_archive_with_colons_unpacks_and_records_renames(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "bugreport.zip"
            bugreport_zip(source)
            (root / "working").mkdir()
            extracted = unpack(source, root / "working" / "extracted", 10 ** 9)
            stored = extracted / "lshal-debug" / "android.frameworks.cameraservice.service@2.0__ICameraService_default.txt"
            self.assertTrue(stored.is_file())
            [entry] = json.loads((root / "working" / RENAMED_ENTRIES).read_text(encoding="utf-8"))
            self.assertIn("::ICameraService", entry["original"])
            self.assertFalse((extracted / RENAMED_ENTRIES).exists(), "the rename log is not mixed into the evidence")

    def test_mvt_recognises_samsung_bugreport_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for files in (("main_entry.txt",), ("dumpstate-2026-11-27.txt",), ("bugreport-x.txt",)):
                evidence = root / files[0].split(".")[0]
                evidence.mkdir()
                for name in files:
                    (evidence / name).write_text("x")
                with self.subTest(files=files):
                    self.assertEqual(MVTAdapter().mode(Context(evidence, root, "directory", {})), "bugreport")
            plain = root / "plain"
            plain.mkdir()
            (plain / "notes.txt").write_text("x")
            self.assertIsNone(MVTAdapter().mode(Context(plain, root, "directory", {})))

    def test_case_completes_and_warns_about_renamed_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "bugreport.zip"
            bugreport_zip(source)
            result = analyze(source, root / "case", tools=["sqlite"], config={})
            self.assertNotEqual(result["status"], "failed")
            self.assertTrue(any("renamed" in warning and RENAMED_ENTRIES in warning for warning in result["warnings"]))
            self.assertEqual(result["integrity"]["status"], "verified")


if __name__ == "__main__":
    unittest.main()

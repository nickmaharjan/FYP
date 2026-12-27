"""Phone archives contain links and pipes; they are skipped and recorded instead of failing the case."""
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from mobile_df.evidence import SKIPPED_ENTRIES
from mobile_df.pipeline import analyze


def phone_tar(path):
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo("data/data/app/note.txt")
        info.size = 5
        archive.addfile(info, io.BytesIO(b"hello"))
        for name, kind, target in (("data/user/0", tarfile.SYMTYPE, "/data/data"),
                                   ("data/data/app/lib", tarfile.SYMTYPE, "../../../../../../Windows"),
                                   ("data/data/app/same.txt", tarfile.LNKTYPE, "data/data/app/note.txt"),
                                   ("data/data/app/lock", tarfile.FIFOTYPE, "")):
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            archive.addfile(info)


class ArchiveLinkTests(unittest.TestCase):
    def test_tar_with_links_is_analysed_and_the_links_are_listed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            phone_tar(root / "phone.tar")
            result = analyze(root / "phone.tar", root / "case", tools=["sqlite"], config={})
            self.assertEqual(result["status"], "completed_with_warnings")
            [warning] = [w for w in result["warnings"] if SKIPPED_ENTRIES in w]
            self.assertIn("2 symbolic links, 1 hard link, 1 special file", warning)
            extracted = root / "case/working/extracted"
            self.assertEqual([p.relative_to(extracted).as_posix() for p in extracted.rglob("*") if p.is_file()],
                             ["data/data/app/note.txt"], "no link is created on the investigator's disk")
            log = json.loads((root / "case/working" / SKIPPED_ENTRIES).read_text(encoding="utf-8"))
            self.assertEqual(log[1]["target"], "../../../../../../Windows")

    def test_zip_symbolic_link_is_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with zipfile.ZipFile(root / "phone.zip", "w") as archive:
                archive.writestr("a.txt", "x")
                link = zipfile.ZipInfo("link")
                link.create_system, link.external_attr = 3, 0o120777 << 16
                archive.writestr(link, "/etc/passwd")
            result = analyze(root / "phone.zip", root / "case", tools=["sqlite"], config={})
            self.assertFalse((root / "case/working/extracted/link").exists())
            self.assertTrue(any("1 symbolic link " in w for w in result["warnings"]))


if __name__ == "__main__":
    unittest.main()

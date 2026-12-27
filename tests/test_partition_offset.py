"""Whole-disk images: the partition is found automatically when the offset is left at 0."""
import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from mobile_df.adapters import mmls_command, parse_partitions
from mobile_df.config import load_config
from mobile_df.demo import create_fat12
from mobile_df.pipeline import analyze

MMLS = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000127   0000000128   Unallocated
002:  000:000   0000000128   0002091135   0002091008   NTFS / exFAT (0x07)
"""
CONFIG = Path(__file__).resolve().parents[1] / "tools.local.json"


def disk(path, *volumes):
    """A whole disk: an MBR partition table, then each (start sector, bytes) volume."""
    table = b"".join(struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x01, b"\0\0\0", start, len(data) // 512)
                     for start, data in volumes)
    with path.open("wb") as stream:
        stream.write((b"\0" * 446 + table).ljust(510, b"\0") + b"\x55\xaa")
        for start, data in volumes:
            stream.seek(start * 512)
            stream.write(data)


class PartitionTests(unittest.TestCase):
    def test_partition_table_rows_are_parsed_without_meta_and_unallocated(self):
        self.assertEqual(parse_partitions(MMLS), [
            {"start_sector": 128, "sectors": 2091008, "description": "NTFS / exFAT (0x07)"}])
        self.assertEqual(parse_partitions("Cannot determine partition type"), [])


@unittest.skipUnless(CONFIG.is_file() and mmls_command(load_config(CONFIG)), "The Sleuth Kit is not installed")
class RealSleuthKitTests(unittest.TestCase):
    def analyse(self, root, image, **options):
        result = analyze(image, root / "case", tools=["sleuthkit"], config=load_config(CONFIG), **options)
        return result, next(r for r in result["tool_runs"] if r["tool"] == "sleuthkit")

    def test_partition_is_found_and_files_recovered(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            create_fat12(root / "volume.img")
            volume = (root / "volume.img").read_bytes()
            junk = b"\xa5" * 512 * 40
            disk(root / "disk.dd", (128, volume), (128 + len(volume) // 512 + 8, junk))
            result, run = self.analyse(root, root / "disk.dd")
            self.assertEqual(run["status"], "success", run.get("reason"))
            self.assertEqual(result["parameters"]["image_offset_found"], 128)
            self.assertTrue([f for f in result["findings"] if f["kind"] == "filesystem_entry"])
            self.assertTrue(any((root / "case/tools/recovered").rglob("*.*")), "recovery uses the same partition")
            self.assertTrue(any("Only the partition at sector 128" in w for w in result["warnings"]),
                            "the investigator is told about the other partition")

    def test_image_without_any_file_system_still_fails_clearly(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "wiped.dd").write_bytes(b"\0" * 1024 * 1024)
            result, run = self.analyse(root, root / "wiped.dd")
            self.assertEqual(run["status"], "failed")
            self.assertNotIn("image_offset_found", result["parameters"])


if __name__ == "__main__":
    unittest.main()

"""Android-specific controlled fixtures: an ext4 disk image, a bug report and an AndroidQF acquisition.

Everything is synthetic and written byte by byte from code, so a run needs no phone, no Linux and no download.
The layouts follow what The Sleuth Kit and MVT read on real evidence, but they are far smaller, and the ext4
file system has no journal, checksums or encryption, which real phones do have.
"""
import io
import json
import sqlite3
import struct
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path

from .core import write_json

STAMP = 1789905600                      # 2026-09-20 12:00:00 UTC, as in the demo
SECTOR, BLOCK, PARTITION_SECTOR = 512, 4096, 2048
BLOCKS, INODES, INODE_SIZE, INODE_TABLE, FIRST_DATA = 1024, 128, 256, 4, 12
MARKER = b"Synthetic Android file. DFIR_DEMO_MARKER\n"
SPY = "com.example.trainingspy"         # invented package that the fixture's own indicator names
SMS_PATH = "data/com.android.providers.telephony/databases/mmssms.db"


def sms_database():
    """The bytes of a small SMS database with two messages."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "mmssms.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER, type INTEGER, body TEXT)")
            db.executemany("INSERT INTO sms VALUES (?,?,?,?,?)", [
                (1, "+15550100001", STAMP * 1000, 1, "Synthetic message one"),
                (2, "+15550100002", (STAMP + 60) * 1000, 2, "Synthetic message two")])
            db.commit()
        return path.read_bytes()


class _Ext4:
    """Just enough of an ext4 writer for one block group: extents, 256-byte inodes, linear directories."""

    def __init__(self):
        self.data = bytearray(BLOCKS * BLOCK)
        self.next_block, self.next_inode = FIRST_DATA, 11
        self.used_inodes, self.free_blocks = set(range(1, 11)), set()
        self.directories = 0

    def allocate(self, content):
        count = max(1, -(-len(content) // BLOCK))
        start, self.next_block = self.next_block, self.next_block + count
        self.data[start * BLOCK:start * BLOCK + len(content)] = content
        return start, count

    def inode(self, number, mode, size, start, count, links, deleted=False):
        extent = struct.pack("<HHHHI", 0xF30A, 1, 4, 0, 0) + struct.pack("<IHHI", 0, count, 0, start)
        entry = bytearray(INODE_SIZE)
        struct.pack_into("<HHIIIIIHHII", entry, 0, mode, 0, size, STAMP, STAMP, STAMP, STAMP + 3600 if deleted else 0,
                         0, 0 if deleted else links, count * BLOCK // 512, 0x80000)
        entry[40:40 + len(extent)] = extent
        struct.pack_into("<H", entry, 128, 32)              # extra inode fields present
        struct.pack_into("<I", entry, 144, STAMP - 86400)   # creation time, one day earlier
        offset = INODE_TABLE * BLOCK + (number - 1) * INODE_SIZE
        self.data[offset:offset + INODE_SIZE] = entry
        if not deleted:
            self.used_inodes.add(number)

    def new_inode(self):
        number, self.next_inode = self.next_inode, self.next_inode + 1
        return number

    def file(self, content, deleted=False):
        number, (start, count) = self.new_inode(), self.allocate(content)
        self.inode(number, 0o100600, len(content), start, count, 1, deleted)
        if deleted:
            self.free_blocks.update(range(start, start + count))
        return number

    def directory(self, tree, parent=2, number=None):
        """Write a nested dict of names; a (bytes, "deleted") value becomes a deleted file."""
        number = number or self.new_inode()
        entries, removed = [(number, b".", 2), (number if number == 2 else parent, b"..", 2)], []
        for name, value in tree.items():
            if isinstance(value, dict):
                entries.append((self.directory(value, number), name.encode(), 2))
            elif isinstance(value, tuple):
                removed.append((self.file(value[0], deleted=True), name.encode(), 1))
            else:
                entries.append((self.file(value), name.encode(), 1))
        block, position = bytearray(BLOCK), 0
        for index, (inode, name, kind) in enumerate(entries):
            need = (8 + len(name) + 3) & ~3
            length = BLOCK - position if index == len(entries) - 1 else need
            struct.pack_into("<IHBB", block, position, inode, length, len(name), kind)
            block[position + 8:position + 8 + len(name)] = name
            position += need
        for inode, name, kind in removed:
            # Deleting a file only extends the previous record over it, so the old name stays in the slack.
            struct.pack_into("<IHBB", block, position, inode, BLOCK - position, len(name), kind)
            block[position + 8:position + 8 + len(name)] = name
            position += (8 + len(name) + 3) & ~3
        start, count = self.allocate(bytes(block))
        self.inode(number, 0o040700, BLOCK, start, count, 2 + sum(isinstance(v, dict) for v in tree.values()))
        self.directories += 1
        return number

    def finish(self):
        def bitmap(used, valid):
            bits = bytearray(b"\0" * BLOCK)
            for bit in list(used) + list(range(valid, BLOCK * 8)):
                bits[bit // 8] |= 1 << bit % 8
            return bits

        used_blocks = set(range(self.next_block)) - self.free_blocks
        self.data[2 * BLOCK:3 * BLOCK] = bitmap(used_blocks, BLOCKS)
        self.data[3 * BLOCK:4 * BLOCK] = bitmap({n - 1 for n in self.used_inodes}, INODES)
        free_blocks, free_inodes = BLOCKS - len(used_blocks), INODES - len(self.used_inodes)
        struct.pack_into("<IIIHHH", self.data, BLOCK, 2, 3, INODE_TABLE, free_blocks, free_inodes, self.directories)
        block = bytearray(1024)
        struct.pack_into("<13I", block, 0, INODES, BLOCKS, 0, free_blocks, free_inodes, 0, 2, 2, 32768, 32768, INODES, STAMP, STAMP)
        struct.pack_into("<HHHHHHIIII", block, 52, 1, 0xFFFF, 0xEF53, 1, 1, 0, STAMP, 0, 0, 1)
        struct.pack_into("<IHHIII", block, 84, 11, INODE_SIZE, 0, 0, 0x2 | 0x40, 0x1 | 0x2 | 0x40)
        block[104:120] = b"DFIR-DEMO-EXT4-1"
        block[120:128] = b"userdata"
        struct.pack_into("<HH", block, 348, 32, 32)
        self.data[1024:2048] = block
        return bytes(self.data)


def create_ext4_disk(path):
    """A whole-disk image: a partition table, then an ext4 'userdata' partition that starts at sector 2048."""
    system = _Ext4()
    system.directory({
        "lost+found": {},
        "data": {"com.android.providers.telephony": {"databases": {"mmssms.db": sms_database()}},
                 "com.example.training": {"files": {"note.txt": MARKER, "removed.txt": (b"Deleted synthetic note\n", "deleted")}}},
        "media": {"0": {"Download": {"readme.txt": b"Synthetic download\n"}}}}, number=2)
    content = system.finish()
    table = bytearray(PARTITION_SECTOR * SECTOR)
    struct.pack_into("<B3sB3sII", table, 446, 0, b"\xfe\xff\xff", 0x83, b"\xfe\xff\xff", PARTITION_SECTOR, len(content) // SECTOR)
    table[510:512] = b"\x55\xaa"
    Path(path).write_bytes(table + content)


PROPERTIES = {"persist.sys.timezone": "UTC", "ro.build.version.release": "14", "ro.build.version.sdk": "34",
              "ro.product.vendor.manufacturer": "Synthetic", "ro.product.vendor.model": "DFIR-Demo"}
PROCESSES = [("u0_a101", 4100, "com.example.notes"), ("u0_a102", 4200, SPY)]


def _properties():
    return "".join(f"[{name}]: [{value}]\n" for name, value in PROPERTIES.items())


def bugreport_text():
    def package(name, uid, installer):
        return (f"  Package [{name}] (abc1234):\n    userId={uid}\n    pkg=Package{{abc {name}}}\n"
                f"    versionCode=7 minSdk=26 targetSdk=34\n    versionName=1.7\n    timeStamp=2026-09-19 10:00:00\n"
                f"    lastUpdateTime=2026-09-20 11:00:00\n    installerPackageName={installer}\n    pkgFlags=[ HAS_CODE ]\n"
                f"    requested permissions:\n      android.permission.INTERNET\n      android.permission.READ_SMS\n"
                f"    install permissions:\n      android.permission.INTERNET: granted=true\n"
                f"    User 0: ceDataInode=1 installed=true hidden=false stopped=false\n"
                f"      firstInstallTime=2026-09-19 10:00:00\n      runtime permissions:\n"
                f"        android.permission.READ_SMS: granted=true, flags=[ USER_SET ]\n")

    line = "-" * 78
    return ("=" * 56 + "\n== dumpstate: 2026-09-20 12:00:00\n" + "=" * 56 + "\n\n"
            f"------ SYSTEM PROPERTIES (getprop) ------\n{_properties()}"
            "------ 0.010s was the duration of 'SYSTEM PROPERTIES' ------\n"
            f"{line}\nDUMP OF SERVICE package:\nPackages:\n{package('com.example.notes', 10101, 'com.android.vending')}"
            f"{package(SPY, 10102, 'null')}\n--------- 0.020s was the duration of dumpsys package\n{line}\n")


def create_bugreport(path):
    """A bug report ZIP as 'adb bugreport' names and arranges it."""
    name = "bugreport-synthetic-2026-09-20-12-00-00.txt"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for entry, text in (("main_entry.txt", name), ("version.txt", "2.0"), (name, bugreport_text())):
            archive.writestr(zipfile.ZipInfo(entry, (2026, 9, 20, 12, 0, 0)), text)


def create_androidqf(folder):
    """An acquisition folder with the file names AndroidQF writes, including a nested bug report."""
    folder = Path(folder)
    folder.mkdir(parents=True)
    write_json(folder / "acquisition.json", {"uuid": "00000000-0000-4000-8000-000000000001",
                                             "started": "2026-09-20T12:00:00Z", "completed": "2026-09-20T12:05:00Z"})
    (folder / "getprop.txt").write_text(_properties(), encoding="utf-8", newline="\n")
    (folder / "ps.txt").write_text("USER PID PPID VSZ RSS WCHAN ADDR S NAME\n" + "".join(
        f"{user} {pid} 600 1000000 50000 0 0 S {name}\n" for user, pid, name in PROCESSES), encoding="utf-8", newline="\n")
    write_json(folder / "packages.json", [
        {"name": name, "files": [], "installer": installer, "uid": uid, "disabled": False, "system": False, "third_party": True}
        for name, uid, installer in (("com.example.notes", 10101, "com.android.vending"), (SPY, 10102, "null"))])
    create_bugreport(folder / "bugreport.zip")


def create_android_fixtures(root):
    """Write the three fixtures and their expected findings; {name: {evidence, expected, tools, options}}."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    rules, iocs = root / "android.yar", root / "android-iocs.json"
    rules.write_text('rule DFIR_Demo_Marker { strings: $marker = "DFIR_DEMO_MARKER" condition: $marker }\n', encoding="utf-8")
    created = "2026-09-20T00:00:00Z"
    write_json(iocs, {"type": "bundle", "id": "bundle--6d1b9d2e-6f0a-4b52-9a37-0c6f2f1d5a01", "objects": [
        {"type": "indicator", "spec_version": "2.1", "id": "indicator--0b0f3f0e-55a5-4c0c-8a8e-1d2f3a4b5c6d", "created": created,
         "modified": created, "valid_from": created, "name": "Synthetic training app", "pattern_type": "stix",
         "pattern": f"[app:id = '{SPY}']"}]})
    create_ext4_disk(root / "android-userdata.img")
    create_bugreport(root / "android-bugreport.zip")
    create_androidqf(root / "androidqf")
    cases = {
        "ext4": {"evidence": root / "android-userdata.img", "tools": ["sleuthkit", "sqlite", "yara"],
                 "options": {"yara_rules": rules}, "expected": {
                     "description": "Synthetic Android userdata partition (ext4) inside a whole-disk image",
                     "parameters": {"image_offset": 0, "image_offset_found": PARTITION_SECTOR},
                     "image_file": "mmssms.db", "image_file_time": {"file": "note.txt", "date": "2026-09-20"},
                     "deleted_files": ["data/com.example.training/files/removed.txt"], "yara_rule": "DFIR_Demo_Marker",
                     "sqlite_table_rows": {f"{SMS_PATH}::sms": 2}}},
        "bugreport": {"evidence": root / "android-bugreport.zip", "tools": ["mvt"], "options": {"iocs": iocs}, "expected": {
            "description": "Synthetic Android bug report", "tool_status": {"mvt": "success"},
            "mvt_records": {"dumpsys_get_prop": len(PROPERTIES), "dumpsys_packages": 2}, "mvt_indicators": [SPY]}},
        "androidqf": {"evidence": root / "androidqf", "tools": ["mvt"], "options": {"iocs": iocs}, "expected": {
            "description": "Synthetic AndroidQF acquisition with a nested bug report", "tool_status": {"mvt": "success"},
            "mvt_records": {"aqf_packages": 2, "aqf_processes": 2, "aqf_get_prop": len(PROPERTIES), "dumpsys_packages": 2},
            "mvt_indicators": [SPY]}}}
    for name, case in cases.items():
        write_json(root / f"expected-{name}.json", case["expected"])
    return cases

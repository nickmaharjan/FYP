"""Create verified working copies; never pass the original evidence to tools."""
import collections
import concurrent.futures
import json
import os
import re
import string
import shutil
import stat
import sys
import tarfile
import threading
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from .core import sha256

PARALLEL_FILES = 8
GB = 1024 ** 3


class Cancelled(Exception):
    """The investigator cancelled while evidence was being hashed, copied or unpacked."""


class Monitor:
    """Counts bytes handled by several threads, reports each new percent, and stops the work on cancel."""

    def __init__(self, label, total, progress=None, cancel=None):
        self.label, self.total, self.progress, self.cancel = label, total, progress, cancel
        self.done, self.shown, self.lock = 0, 0, threading.Lock()

    def __call__(self, count):
        if self.cancel is not None and self.cancel.is_set():
            raise Cancelled()
        with self.lock:
            self.done += count
            if not self.total and not self.shown:
                self.shown = 100        # size unknown: say once what is happening
                if self.progress:
                    self.progress(self.label)
            percent = min(100, self.done * 100 // self.total) if self.total else 0
            if percent <= self.shown:
                return
            self.shown = percent
            if self.progress:
                self.progress(f"{self.label}: {percent}% of {self.total / GB:.1f} GB" if self.total >= GB / 10
                              else f"{self.label}: {percent}%")


def copy_file(source, destination, tick=None):
    """copy2 that reports progress; a large file, such as a disk image, is copied in blocks so it can be cancelled."""
    size = source.stat().st_size
    if not tick or size < 64 * 1024 * 1024:
        shutil.copy2(source, destination)
        if tick:
            tick(size)
        return
    with source.open("rb") as reader, destination.open("wb") as writer:
        for block in iter(lambda: reader.read(4 * 1024 * 1024), b""):
            writer.write(block)
            tick(len(block))
    shutil.copystat(source, destination)


def remove_tree(folder):
    """Delete a folder the app made. Working copies can keep the evidence's read-only attribute on Windows."""
    def clear_readonly(function, path, _error):
        os.chmod(path, stat.S_IWRITE)
        function(path)

    shutil.rmtree(folder, **{"onexc" if sys.version_info >= (3, 12) else "onerror": clear_readonly})


def space_needed(evidence, kind, files=None):
    """The least disk space a case needs: the working copy plus, for an archive, its unpacked files."""
    if evidence.is_dir():
        size = 0
        for current, _, names in os.walk(evidence):
            for name in names:
                try:
                    size += os.lstat(os.path.join(current, name)).st_size
                except OSError:
                    pass
        return size
    size = sum(Path(path).stat().st_size for path in files or [evidence])
    if kind != "archive":
        return size
    try:
        with zipfile.ZipFile(evidence) as archive:
            return size + sum(member.file_size for member in archive.infolist())
    except (zipfile.BadZipFile, OSError):
        return size * 2             # a TAR unpacks to at least its own size


def check_space(output, needed):
    """Raise ValueError when the drive that will hold the case cannot fit it."""
    folder = output
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    free, wanted = shutil.disk_usage(folder).free, needed + max(200 * 1024 * 1024, needed // 10)
    if free < wanted:
        raise ValueError(f"Not enough free space for this case on {folder.anchor or folder}: it needs at least "
                         f"{wanted / GB:.1f} GB and {free / GB:.1f} GB is free. Free some space, or choose a case data "
                         "folder on another drive in Settings.")


def is_link(path):
    return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)


def files_under(root):
    if is_link(root):
        raise ValueError(f"Evidence links/reparse points are not supported: {root}")
    if root.is_file():
        return [root]
    files = []
    for current, directories, names in os.walk(root, followlinks=False):
        for name in directories + names:
            path = Path(current) / name
            if is_link(path):
                raise ValueError(f"Evidence links/reparse points are not supported: {path}")
            if path.is_file():
                files.append(path)
    return sorted(files)


def in_parallel(work, items):
    """[work(item)] in order. A phone has tens of thousands of small files, and opening each one takes longer than
    reading it, so several are handled at once; the first error is raised as usual."""
    items = list(items)
    if len(items) < 2:
        return [work(item) for item in items]
    stopped = threading.Event()

    def guarded(item):
        # After an error or a cancel, skip the thousands of files still waiting; map() then raises that error.
        if stopped.is_set():
            return None
        try:
            return work(item)
        except BaseException:
            stopped.set()
            raise

    with concurrent.futures.ThreadPoolExecutor(max_workers=PARALLEL_FILES) as pool:
        return list(pool.map(guarded, items))


def inventory(root, files=None, monitor=None):
    """Hash every evidence file. monitor(total bytes) gives a Monitor. ``files`` lists all segments of a split image (default: just ``root``)."""
    base = root if root.is_dir() else root.parent
    paths = files_under(root) if files is None else [Path(f) for f in files]
    tick = monitor(sum(path.stat().st_size for path in paths)) if monitor else None

    def describe(path):
        info = path.stat()
        return {"path": path.relative_to(base).as_posix(), "size": info.st_size,
                "mtime_ns": info.st_mtime_ns, "sha256": sha256(path, tick)}

    return in_parallel(describe, paths)


def _ewf_suffixes():
    """EnCase segment names in order: .E01-.E99, then .EAA-.EZZ."""
    yield from (f"E{n:02d}" for n in range(1, 100))
    yield from (f"E{a}{b}" for a in string.ascii_uppercase for b in string.ascii_uppercase)


def ewf_end_marker(path):
    """The type of an EnCase segment's last section: 'done' for the final segment, 'next' if more follow."""
    try:
        with Path(path).open("rb") as stream:
            stream.seek(-76, os.SEEK_END)
            kind = stream.read(16).rstrip(b"\x00")
    except OSError:
        return None
    return kind.decode("ascii", "replace") if kind in (b"done", b"next") else None


def image_segments(path):
    """Return (segments, problem) for a disk image that may be split into several files.

    Recognises EnCase sets (.E01, .E02, ...) and raw splits (.001, .002, ...) starting from the
    first segment. ``problem`` explains a set that is known to be incomplete, otherwise None.
    """
    path = Path(path)
    suffix = path.suffix
    if re.fullmatch(r"\.[Ee]01", suffix):
        upper = suffix[1] == "E"
        names = (s if upper else s.lower() for s in _ewf_suffixes())
    elif suffix == ".001":
        names = (f"{n:03d}" for n in range(1, 1000))
    elif re.fullmatch(r"\.([Ee]\d\d|[Ee][A-Za-z]{2}|\d{3})", suffix):
        first = "E01" if suffix[1] in "Ee" else "001"
        return [path], (f"{path.name} is not the first segment of a split image; choose "
                        f"{path.with_suffix('.' + (first if suffix[1] != 'e' else first.lower())).name} instead")
    else:
        return [path], None
    segments = []
    for name in names:
        candidate = path.with_suffix("." + name)
        if not candidate.is_file():
            missing = candidate.name
            break
        segments.append(candidate)
    else:
        missing = None
    problem = None
    if suffix[1] in "Ee" and missing and ewf_end_marker(segments[-1]) == "next":
        problem = (f"Image segment set is incomplete: {segments[-1].name} says more data follows but {missing} "
                   f"is missing. Put every segment in the same folder and analyse again.")
    return segments, problem


WINDOWS_INVALID = '<>:"|?*'
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", *[f"COM{i}" for i in range(10)], *[f"LPT{i}" for i in range(10)]}


def windows_safe(part):
    """A name part Windows can store: invalid characters become "_", trailing dots/spaces and device names
    are neutralised. Real phone archives (for example Samsung bug reports) use names like "service@2.0::IFoo"."""
    cleaned = "".join("_" if char in WINDOWS_INVALID or ord(char) < 32 else char for char in part)
    if cleaned.rstrip(" .") != cleaned:
        cleaned = cleaned.rstrip(" .") + "_"
    if cleaned.split(".")[0].upper() in RESERVED_NAMES:
        cleaned = "_" + cleaned
    return cleaned


def archive_target(name, root, seen, renamed=None):
    normalized = name.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    # Path tricks are refused outright; characters Windows cannot store are renamed and recorded.
    if not parts or normalized.startswith("/") or any(part in ("..", ".") for part in parts):
        raise ValueError(f"Unsafe archive entry: {name}")
    safe = tuple(windows_safe(part) for part in parts)
    if safe != parts:
        if renamed is None:
            raise ValueError(f"Unsafe archive entry: {name}")
        renamed.append({"original": name, "stored_as": "/".join(safe)})
        parts = safe
    key = "/".join(parts).casefold()
    if key in seen:
        raise ValueError(f"Duplicate archive entry: {name}")
    seen.add(key)
    destination = root.joinpath(*parts)
    if not destination.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Archive path escapes working directory: {name}")
    return destination


RENAMED_ENTRIES = "renamed-entries.json"
SKIPPED_ENTRIES = "skipped-entries.json"


def unpack(source, target, max_bytes, max_files=100000, tick=None):
    target.mkdir()

    def save(reader, path):
        with reader, path.open("xb") as writer:
            for block in iter(lambda: reader.read(1024 * 1024), b""):
                writer.write(block)
                if tick:
                    tick(len(block))

    total, count, seen, renamed, skipped = 0, 0, set(), [], []
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                if stat.S_ISLNK(member.external_attr >> 16):
                    skipped.append({"entry": member.filename, "type": "symbolic link"})
                    continue
                total += member.file_size
                count += 1
                if total > max_bytes or count > max_files:
                    raise ValueError("Archive exceeds configured extraction limit")
                path = archive_target(member.filename, target, seen, renamed)
                path.parent.mkdir(parents=True, exist_ok=True)
                save(archive.open(member), path)
    else:
        with tarfile.open(source) as archive:
            for member in archive:
                if member.isdir():
                    continue
                if not member.isfile():
                    # Phone archives hold links (data/user/0 -> data/data) and pipes. They carry no content of
                    # their own, and creating a link could lead outside the case, so record them and go on.
                    kind = "symbolic link" if member.issym() else "hard link" if member.islnk() else "special file"
                    skipped.append({"entry": member.name, "type": kind,
                                    **({"target": member.linkname} if member.linkname else {})})
                    continue
                total += member.size
                count += 1
                if total > max_bytes or count > max_files:
                    raise ValueError("Archive exceeds configured extraction limit")
                path = archive_target(member.name, target, seen, renamed)
                path.parent.mkdir(parents=True, exist_ok=True)
                save(archive.extractfile(member), path)
    # Kept beside (not inside) the extracted evidence so tools never see them as device data.
    for name, entries in ((RENAMED_ENTRIES, renamed), (SKIPPED_ENTRIES, skipped)):
        if entries:
            (target.parent / name).write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")
    return target


def unpack_warnings(work):
    """What unpacking an archive changed or left out, as sentences for the case."""
    def entries(name):
        path = work / name
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []

    warnings, renamed, skipped = [], entries(RENAMED_ENTRIES), entries(SKIPPED_ENTRIES)
    if renamed:
        one = len(renamed) == 1
        warnings.append(f"{len(renamed)} archive entr{'y' if one else 'ies'} had characters Windows cannot store and "
                        f"{'was' if one else 'were'} renamed (e.g. {renamed[0]['original']} -> "
                        f"{renamed[0]['stored_as']}); the full list is in working/{RENAMED_ENTRIES}")
    if skipped:
        kinds = collections.Counter(item["type"] for item in skipped)
        listed = ", ".join(f"{count:,} {kind}{'s' if count != 1 else ''}" for kind, count in kinds.most_common())
        warnings.append(f"Archive entries without content of their own were not unpacked: {listed} "
                        f"(e.g. {skipped[0]['entry']}); the full list is in working/{SKIPPED_ENTRIES}")
    return warnings


def stage(evidence, output, manifest, kind, max_bytes, monitor=None):
    """Make the verified working copy. monitor(label, total bytes) gives a Monitor for each part of the work."""
    size = sum(item["size"] for item in manifest)
    copying = monitor("Copying the evidence", size) if monitor else None
    work = output / "working"
    work.mkdir()
    target = work / ("evidence" if evidence.is_dir() else evidence.name)
    if evidence.is_dir():
        target.mkdir()
        for folder in sorted({(target / item["path"]).parent for item in manifest}):
            folder.mkdir(parents=True, exist_ok=True)
        in_parallel(lambda item: copy_file(evidence / item["path"], target / item["path"], copying), manifest)
        copied = None
    else:
        # A split image is copied segment by segment, keeping the names tools use to find the rest.
        copied = [work / item["path"] for item in manifest]
        for item, destination in zip(manifest, copied):
            copy_file(evidence.parent / item["path"], destination, copying)
    if [{k: item[k] for k in ("path", "size", "sha256")} for item in inventory(
            target, copied, (lambda total: monitor("Checking the working copy", total)) if monitor else None)] != [
        {k: item[k] for k in ("path", "size", "sha256")} for item in manifest
    ]:
        raise ValueError("Evidence changed during copy; working copy verification failed")
    if kind == "archive":
        # The unpacked size is not known in advance for every format, so this part shows no percentage.
        return unpack(target, work / "extracted", max_bytes, tick=monitor("Unpacking the archive", 0) if monitor else None)
    return target


ARCHIVE_SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz")


def _probe(check, path):
    """Run an archive check; a crash while probing means "not a readable archive"."""
    try:
        return check(path)
    except (EOFError, OSError, zlib.error, tarfile.TarError):
        # e.g. a .tar.gz cut off early raises EOFError inside tarfile.is_tarfile
        return False


def detect_kind(path, requested="auto"):
    if requested != "auto":
        return requested
    if path.is_dir():
        return "directory"
    if path.suffix.lower() == ".ab":
        return "backup"
    with path.open("rb") as stream:
        starts_empty = not any(stream.read(512))
    # A wiped disk image starts with zeros, which tarfile accepts as an archive with nothing in it.
    if _probe(zipfile.is_zipfile, path) or (not starts_empty and _probe(tarfile.is_tarfile, path)):
        return "archive"
    name = path.name.lower()
    if name.endswith(ARCHIVE_SUFFIXES):
        # Without this, a damaged or partly copied archive is treated as a disk image,
        # no extraction tool applies, and the case reports "completed" with nothing analysed.
        raise ValueError(f"{path.name} is named like an archive but is not a readable ZIP or TAR file; "
                         "it may be damaged, incomplete or in an unsupported format. "
                         "If it is really a disk image, analyse it from the command line with --kind image.")
    return "image"

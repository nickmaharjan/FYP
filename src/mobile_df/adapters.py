"""Tool adapters: commands, applicability, and provenance-preserving parsers."""
import collections
import csv
import itertools
import json
import os
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .config import command_for, plaso_docker_image
from .core import artifact, relative_source, timestamp_from
from .limits import describe, plan
from .runner import execute
from .summary import categorize


@dataclass
class Context:
    evidence: Path
    output: Path
    kind: str
    config: dict
    timeout: int = 300
    max_rows: int = 1000
    max_findings: int = 50000
    yara_rules: Path | None = None
    iocs: Path | None = None
    mvt_mode: str = "auto"
    image_offset: int = 0
    plaso_from: str = ""
    plaso_to: str = ""
    plaso_parsers: str = "auto"
    cancel: object = None
    steps: list = field(default_factory=list)
    segments: list = field(default_factory=list)     # every file of a split disk image, first segment first
    segment_problem: str | None = None
    warnings: list = field(default_factory=list)     # sentences for the case's warnings
    limit_notes: dict = field(default_factory=dict)    # tool name -> what the finding limit trimmed

    def run(self, name, command, env=None):
        env = dict(env or {})
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        result = execute(name, command, self.output, self.timeout, self.cancel, env)
        self.steps.append(result)
        return result

    def directory(self, name):
        path = self.output / "tools" / name
        path.mkdir(parents=True, exist_ok=True)
        return path


class Adapter:
    name = ""

    def applicable(self, ctx):
        return None

    def run(self, ctx):
        raise NotImplementedError


def json_lines(path, limit):
    values = []
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        for line in stream:
            if line.strip():
                values.append(json.loads(line))
                if len(values) >= limit:
                    break
    return values


def table_group(finding):
    return categorize(finding), (finding["path"], str(finding["detail"].get("table", "")))


def fair_json_lines(path, limit, group=table_group, name=lambda key: f"{Path(key[0]).name} {key[1]}".strip()):
    """Records of a JSON-lines file, sharing limit between categories and the groups in them.

    Returns ([(line number, record)], note about what was trimmed or None).
    """
    def records():
        with path.open(encoding="utf-8-sig", errors="replace") as stream:
            for number, line in enumerate(stream, 1):
                if line.strip():
                    try:
                        value = json.loads(line)
                    except ValueError:
                        continue      # a tool stopped by the time limit leaves its last line half written
                    yield group(value), (number, value)

    counts = collections.Counter(key for key, _ in records())
    quotas, taken, values = plan(counts, limit), collections.Counter(), []
    for key, value in records():
        if taken[key] < quotas[key]:
            taken[key] += 1
            values.append(value)
    return values, describe(counts, quotas, name)


class SQLiteAdapter(Adapter):
    name = "sqlite"

    def applicable(self, ctx):
        return None if ctx.evidence.is_dir() else "Requires extracted files; image recovery has not produced a directory"

    def run(self, ctx):
        step = ctx.run(self.name, [sys.executable, "-m", "mobile_df.worker", "sqlite", str(ctx.evidence), "--max-rows", str(ctx.max_rows)])
        summary = self.summary(ctx.output / step["stderr_log"])
        if (step["status"] == "failed" and step["exit_code"] == 1 and summary
                and summary["unreadable_databases"] < summary["databases"]):
            # The worker exits 1 when some databases or tables could not be read but the rest were
            # exported; that is a partial result, not a tool failure.
            parts = []
            if summary["unreadable_databases"]:
                parts.append(f"{summary['unreadable_databases']} of {summary['databases']} databases")
            if summary["unreadable_tables"]:
                count = summary["unreadable_tables"]
                parts.append(f"{count} table{'s' if count != 1 else ''}")
            names = ", ".join(summary.get("examples", []))
            step["status"] = "partial"
            step["reason"] = (f"SQLite could not read {' and '.join(parts)} (corrupt, encrypted or unsupported)"
                              f"{': ' + names if names else ''}; see analysis_error findings")
        values, note = fair_json_lines(ctx.output / step["stdout_log"], ctx.max_findings)
        if note:
            ctx.limit_notes[self.name] = note
        return [value for _, value in values]

    @staticmethod
    def summary(path):
        """The worker's last stderr line: counts of databases and tables it could not read."""
        try:
            lines = [line for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
            value = json.loads(lines[-1]) if lines else None
        except (OSError, ValueError):
            return None
        return value if isinstance(value, dict) and "unreadable_databases" in value else None


class YaraAdapter(Adapter):
    name = "yara"

    def applicable(self, ctx):
        return None if ctx.yara_rules else "No YARA rules supplied"

    def run(self, ctx):
        step = ctx.run(self.name, [sys.executable, "-m", "mobile_df.worker", "yara", str(ctx.evidence), "--rules", str(ctx.yara_rules)])
        return json_lines(ctx.output / step["stdout_log"], ctx.max_findings)


class ExifToolAdapter(Adapter):
    name = "exiftool"

    def applicable(self, ctx):
        return None if ctx.evidence.is_dir() else "Metadata extraction requires an extraction directory"

    def run(self, ctx):
        command = command_for(self.name, ctx.config) + ["-json", "-r", "-G1", "-n",
                   "-ext", "jpg", "-ext", "jpeg", "-ext", "png", "-ext", "heic",
                   "-ext", "mp4", "-ext", "pdf", str(ctx.evidence)]
        step = ctx.run(self.name, command)
        path = ctx.output / step["stdout_log"]
        if not path.stat().st_size:
            return []
        values = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        if not isinstance(values, list):
            raise ValueError("ExifTool output must be a JSON array")
        unreadable = [row for row in values if isinstance(row, dict) and ("ExifTool:Error" in row or "Error" in row)]
        if step["status"] == "failed" and step["exit_code"] == 1 and values:
            # ExifTool exits 1 when any single file cannot be read (for example NTFS-encrypted files)
            # even though every other file was processed; that is a partial result, not a tool failure.
            step["status"] = "partial"
            names = ", ".join(relative_source(row.get("SourceFile", ""), ctx.evidence) for row in unreadable[:3])
            step["reason"] = (f"ExifTool could not read {len(unreadable)} of {len(values)} files "
                              f"(encrypted, corrupt or unsupported){': ' + names if names else ''}")
        return [artifact(self.name, "metadata", relative_source(row.pop("SourceFile", ""), ctx.evidence), row,
                         severity="warning" if row in unreadable else "info",
                         provenance={"output": step["stdout_log"], "record": i + 1})
                for i, row in enumerate(values[:ctx.max_findings])]


class AleappAdapter(Adapter):
    name = "aleapp"

    def applicable(self, ctx):
        return None if ctx.evidence.is_dir() else "ALEAPP adapter uses an extracted filesystem directory"

    def run(self, ctx):
        directory = ctx.directory(self.name)
        command = command_for(self.name, ctx.config) + ["-t", "fs", "-i", str(ctx.evidence), "-o", str(directory)]
        step = ctx.run(self.name, command)
        # ALEAPP puts whole JSON documents and web-storage values into single cells; csv's default
        # 128 KB cell limit made one such report abort the parse and lose every other report.
        csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
        results, unreadable, counts = [], [], {}
        reports = {path.relative_to(ctx.output).as_posix(): path for path in sorted(directory.rglob("*.tsv"))}

        def rows(report):
            with reports[report].open(encoding="utf-8-sig", errors="replace", newline="") as stream:
                yield from csv.DictReader(stream, delimiter="\t")

        # First pass: count each report's rows, so the finding limit can be shared instead of first come, first served.
        for report, path in reports.items():
            key = (categorize({"source": self.name, "provenance": {"output": report}}), report)
            counts[key] = 0
            try:
                for _ in rows(report):
                    counts[key] += 1
            except (csv.Error, OSError) as exc:
                # Keep the rows before the problem and every other report; record what could not be read.
                unreadable.append(path.stem)
                results.append(artifact(self.name, "analysis_error", f"tool-output:{report}",
                                        {"error": f"{type(exc).__name__}: {exc}"}, severity="warning",
                                        provenance={"output": report}))
        quotas = plan(counts, max(0, ctx.max_findings - len(results)))
        for (_, report), quota in quotas.items():
            if not quota:
                continue
            for index, row in enumerate(itertools.islice(rows(report), quota)):
                stamp, basis = timestamp_from(row)
                source = next((v for k, v in row.items() if k and k.lower() in ("source", "source file", "source_file", "source path")), "")
                results.append(artifact(self.name, "android_artifact",
                                        relative_source(source, ctx.evidence) if source else f"tool-output:{report}",
                                        dict(row), stamp, basis,
                                        provenance={"output": report, "row": index + 2}))
        note = describe(counts, quotas, lambda report: Path(report).stem)
        if note:
            ctx.limit_notes[self.name] = note
        if unreadable and step["status"] == "success":
            step["status"] = "partial"
            step["reason"] = (f"Could not read {len(unreadable)} of {len(reports)} ALEAPP reports: "
                              f"{', '.join(unreadable[:3])}; see analysis_error findings")
        return results


class MVTAdapter(Adapter):
    name = "mvt"

    def mode(self, ctx):
        if ctx.mvt_mode != "auto":
            return ctx.mvt_mode
        # AndroidQF writes acquisition.json beside the files it collected.
        if (ctx.evidence / "acquisition.json").is_file() and any(
                (ctx.evidence / name).is_file() for name in ("getprop.txt", "packages.json")):
            return "androidqf"
        if ctx.evidence.suffix.lower() == ".ab" or (ctx.evidence / "apps").is_dir():
            return "backup"
        # adb bugreport names its main file bugreport-*.txt on most phones and dumpstate-*.txt on Samsung;
        # main_entry.txt (which names that file) is present in both.
        if ctx.evidence.is_dir() and any(next(ctx.evidence.glob(pattern), None)
                                         for pattern in ("bugreport*.txt", "main_entry.txt", "dumpstate-*.txt")):
            return "bugreport"
        return None

    def applicable(self, ctx):
        if not self.mode(ctx):
            return "Requires an Android backup or apps directory, a bug report, or an AndroidQF acquisition"
        return None

    def run(self, ctx):
        directory = ctx.directory(self.name)
        command = command_for(self.name, ctx.config) + ["check-" + self.mode(ctx), "--output", str(directory)]
        if ctx.iocs:
            command += ["--iocs", str(ctx.iocs)]
        command += [str(ctx.evidence)]
        private = str(ctx.directory("mvt-settings"))
        env = {"MVT_NETWORK_ACCESS_ALLOWED": "false", "MVT_STIX2": "",
               "MOBILE_DF_MVT_SETTINGS": private, "XDG_CONFIG_HOME": private, "XDG_DATA_HOME": private}
        ctx.run(self.name, command, env)
        results = []
        for path in sorted(directory.rglob("*.json")):
            # info.json is run metadata, not recovered device activity. alerts.json
            # duplicates the module *_detected files in recent MVT versions.
            if path.name == "info.json" or (path.stem.endswith("_detected") and (directory / "alerts.json").exists()):
                continue
            values = json.loads(path.read_text(encoding="utf-8-sig"))
            values = values if isinstance(values, list) else [values]
            for index, row in enumerate(values):
                if not isinstance(row, dict):
                    row = {"value": row}
                stamp, basis = timestamp_from(row)
                if not stamp and isinstance(row.get("event"), dict):
                    stamp, basis = timestamp_from(row["event"])
                if not stamp and path.stem == "urls" and row.get("timestamp"):
                    stamp, basis = timestamp_from({"timestamp": str(row["timestamp"]) + "+00:00"})
                    basis = "MVT URL export timestamp is UTC; raw value retained" if stamp else None
                detected = "detected" in path.stem or path.stem == "alerts"
                results.append(artifact(self.name, "indicator" if detected else "mobile_artifact",
                                       f"tool-output:{path.relative_to(ctx.output).as_posix()}", row, stamp, basis,
                                       "warning" if detected else "info",
                                       {"output": path.relative_to(ctx.output).as_posix(), "record": index + 1}))
                if len(results) >= ctx.max_findings:
                    return results
        return results


# fls "body file" columns: MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime (UTC epoch seconds).
BODY_TIMES = (("modified", 8, "m"), ("accessed", 7, "a"), ("changed", 9, "c"), ("created", 10, "b"))
FILE_NAME_SUFFIX = " ($FILE_NAME)"
DELETED_SUFFIXES = (" (deleted-realloc)", " (deleted)")


def _epoch(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    try:
        return datetime.fromtimestamp(number, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def parse_bodyfile(lines, mount="/"):
    """Group fls -m output into one entry per file, keeping NTFS $FILE_NAME times beside the main times."""
    entries, order = {}, []
    for number, line in enumerate(lines, 1):
        fields = line.rstrip("\r\n").split("|")
        if len(fields) < 11:
            continue
        name = "|".join(fields[1:-9])          # file names may themselves contain "|"
        inode, mode, size = fields[-9], fields[-8], fields[-5]
        file_name_attribute = name.endswith(FILE_NAME_SUFFIX)
        if file_name_attribute:
            name = name[:-len(FILE_NAME_SUFFIX)]
        deleted = False
        for suffix in DELETED_SUFFIXES:
            if name.endswith(suffix):
                name, deleted = name[:-len(suffix)], True
                break
        path = name[len(mount):] if mount and name.startswith(mount) else name
        times = {label: _epoch(fields[index - 11]) for label, index, _ in BODY_TIMES}
        key = (path, inode.split("-")[0], deleted)
        entry = entries.get(key)
        if entry is None:
            entry = entries[key] = {"path": path, "metadata_address": inode, "mode": mode, "deleted": deleted,
                                    "times": {}, "line": number}
            order.append(key)
        if file_name_attribute:
            entry["file_name_times"] = times
        else:
            entry.update(metadata_address=inode, mode=mode, times=times, line=number)
            entry["size"] = int(size) if size.isdigit() else size
    return [entries[key] for key in order]


def timestamp_anomaly(entry):
    """NTFS lead: $STANDARD_INFORMATION created earlier than $FILE_NAME created suggests the time was set back."""
    standard = entry["times"].get("created")
    file_name = (entry.get("file_name_times") or {}).get("created")
    if standard and file_name and standard < file_name:
        return {"standard_information_created": standard, "file_name_created": file_name}
    return None


def parse_partitions(text):
    """Partitions listed by mmls: [{start_sector, sectors, description}], without metadata and unallocated rows."""
    found = []
    for line in text.splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and re.fullmatch(r"\d+:", fields[0]) and re.fullmatch(r"\d+(:\d+)?", fields[1]):
            found.append({"start_sector": int(fields[2]), "sectors": int(fields[4]), "description": fields[5].strip()})
    return found


def mmls_command(config):
    """mmls from the configuration, or the copy that ships beside fls."""
    configured, fls = command_for("mmls", config), command_for("sleuthkit", config)
    if configured or not fls:
        return configured
    beside = Path(fls[0]).with_name("mmls" + Path(fls[0]).suffix)
    return [str(beside)] if beside.is_file() else None


class SleuthKitAdapter(Adapter):
    name = "sleuthkit"

    def applicable(self, ctx):
        return None if ctx.kind == "image" and ctx.evidence.is_file() else "Filesystem tools require a raw filesystem/disk image"

    def image_arguments(self, ctx):
        # libewf finds .E02 onwards from the .E01 name; raw splits must be listed in order.
        segments = ctx.segments or [ctx.evidence]
        return [str(path) for path in segments] if segments[0].suffix == ".001" else [str(ctx.evidence)]

    @staticmethod
    def find_partition(ctx, failed, images, listing):
        """List the largest partition whose file system can be read; returns (step, partitions)."""
        command = mmls_command(ctx.config)
        if not command:
            return failed, []
        table = ctx.run("sleuthkit-partitions", command + images)
        partitions = parse_partitions((ctx.output / table["stdout_log"]).read_text(encoding="utf-8", errors="replace"))
        if table["status"] != "success" or not partitions:
            table["probe"] = True          # no partition table either: the first error is the one that matters
            return failed, []
        for item in sorted(partitions, key=lambda item: -item["sectors"])[:8]:
            step = listing(f"sleuthkit-sector-{item['start_sector']}", item["start_sector"])
            if step["status"] != "failed":
                failed["probe"] = True
                ctx.image_offset, item["analysed"] = item["start_sector"], True
                others = [f"sector {p['start_sector']} ({p['description']})" for p in partitions if p is not item]
                if others:
                    ctx.warnings.append(f"Only the partition at sector {item['start_sector']} ({item['description']}) was "
                                        f"analysed. Also on this disk: {', '.join(others[:6])}. To analyse another one, "
                                        "set its sector as the image offset in Settings and run the case again")
                return step, partitions
            step["probe"] = True
        failed["reason"] = f"None of the {len(partitions)} partitions has a file system The Sleuth Kit can read (possibly encrypted)"
        return failed, partitions

    def run(self, ctx):
        images = self.image_arguments(ctx)

        def listing(name, offset):
            return ctx.run(name, command_for(self.name, ctx.config) + ["-r", "-m", "/", "-z", "UTC", "-o", str(offset)] + images)

        step, partitions = listing(self.name, ctx.image_offset), []
        if step["status"] == "failed" and not ctx.image_offset and not ctx.segment_problem:
            # No file system at sector 0: usually a whole disk, which starts with a partition table.
            step, partitions = self.find_partition(ctx, step, images, listing)
        if step["status"] != "success" and ctx.segment_problem:
            step["reason"] = ctx.segment_problem
        with (ctx.output / step["stdout_log"]).open(encoding="utf-8", errors="replace") as stream:
            entries = parse_bodyfile(stream)
        results = [artifact(self.name, "partition", f"sector {item['start_sector']}", item) for item in partitions]
        provenance = lambda entry: {"output": step["stdout_log"], "line": entry["line"]}
        for entry in entries:
            detail = {key: entry[key] for key in ("metadata_address", "mode", "size", "deleted", "times", "file_name_times") if key in entry}
            results.append(artifact(self.name, "filesystem_entry", entry["path"], detail,
                                   severity="warning" if entry["deleted"] else "info", provenance=provenance(entry)))
            # One timeline event per distinct time, labelled with mactime-style MACB flags.
            labels = {}
            for label, _, flag in BODY_TIMES:
                stamp = entry["times"].get(label)
                if stamp:
                    labels.setdefault(stamp, []).append((label, flag))
            for stamp, hits in sorted(labels.items()):
                flags = "".join(flag if any(f == flag for _, f in hits) else "." for flag in "macb")
                results.append(artifact(self.name, "file_time", entry["path"],
                                       {"macb": flags, "times": [label for label, _ in hits], "deleted": entry["deleted"],
                                        "metadata_address": entry["metadata_address"]},
                                       stamp, f"fls body file {flags} time (epoch seconds, -z UTC); filesystems that store local time "
                                       "without a zone (FAT/exFAT) are read as UTC",
                                       provenance=provenance(entry)))
            anomaly = timestamp_anomaly(entry)
            if anomaly:
                results.append(artifact(self.name, "timestamp_anomaly", entry["path"],
                                       dict(anomaly, note="$STANDARD_INFORMATION creation predates $FILE_NAME creation; "
                                                          "a possible sign of timestamp manipulation that needs review"),
                                       severity="warning", provenance=provenance(entry)))
            if len(results) >= ctx.max_findings:
                results = results[:ctx.max_findings]
                break
        recover = command_for("tsk_recover", ctx.config)
        if recover and step["status"] == "success":
            directory = ctx.directory("recovered")
            recovery = ctx.run("sleuthkit-recover", recover + ["-a", "-o", str(ctx.image_offset)] + images + [str(directory)])
            if recovery["status"] == "success":
                ctx.evidence = directory
        return results


CONTAINER_EVIDENCE, CONTAINER_OUTPUT = "/evidence", "/output"


def container_relative(value, evidence_name):
    """Map a path seen inside the Plaso container back to a path relative to the evidence."""
    text = str(value or "")
    root = f"{CONTAINER_EVIDENCE}/{evidence_name}"
    if text == root:
        return evidence_name
    if text.startswith(root + "/"):
        return text[len(root) + 1:]
    # Plaso shows paths inside an image or archive as "<source>:/inner/path" or just "/inner/path".
    return text.split(":", 1)[1].lstrip("/") if text.startswith(root + ":") else text.lstrip("/")


# Plaso's own Android preset plus every SQLite plugin (browsers and chat apps); trying all parsers on each of a
# phone's files made Plaso run past a one-hour limit on the public Android 11 image.
PLASO_ANDROID_PARSERS = "android,text/android_logcat,sqlite"


def looks_like_android(root):
    """True for a phone extraction: app data at data/data, possibly inside a folder or two."""
    return root.is_dir() and any(path.is_dir() for pattern in ("data/data", "*/data/data", "*/*/data/data")
                                 for path in root.glob(pattern))


def plaso_date_filter(first, last):
    """psort filter for whole UTC days from first to last (ISO dates, either may be empty)."""
    parts = [f"date >= datetime('{first}T00:00:00')"] if first else []
    if last:
        parts.append(f"date < datetime('{date.fromisoformat(last) + timedelta(days=1)}T00:00:00')")
    return [" AND ".join(parts)] if parts else []


def docker_stopped(message):
    """Whether docker's own error says its engine cannot be reached, in the wordings of recent versions."""
    return bool(re.search(r"failed to connect to the docker API|cannot connect to the docker daemon|error during connect", message, re.I))


class PlasoAdapter(Adapter):
    name = "plaso"

    def _docker(self, ctx, image, mounts, arguments, name):
        command = command_for("docker", ctx.config) + ["run", "--rm", "--network", "none", "--name", name]
        for host, container, mode in mounts:
            command += ["-v", f"{host}:{container}:{mode}"]
        return command + [image] + arguments

    @staticmethod
    def _remove_container(ctx, step, name):
        """Stopping `docker run` on a timeout or cancel does not stop its container, which kept using CPU and
        writing into the finished case; remove the container by name and record the outcome in the step."""
        if step["status"] not in ("timeout", "cancelled"):
            return
        try:
            done = subprocess.run(command_for("docker", ctx.config) + ["rm", "--force", name],
                                  capture_output=True, text=True, timeout=60,
                                  creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            step["container_cleanup"] = {"container": name, "removed": done.returncode == 0,
                                         "output": (done.stdout + done.stderr).strip()[:300]}
        except (OSError, subprocess.SubprocessError) as exc:
            step["container_cleanup"] = {"container": name, "removed": False, "output": str(exc)}

    def run(self, ctx):
        directory = ctx.directory(self.name)
        storage, events = directory / "timeline.plaso", directory / "events.jsonl"
        image = None if command_for(self.name, ctx.config) and command_for("psort", ctx.config) else plaso_docker_image(ctx.config)
        names = {}
        # Evidence files are already hashed by the app, so Plaso does not need to hash them again.
        extract_options = ["--hashers", "none"]
        if ctx.plaso_parsers == "auto" and looks_like_android(ctx.evidence):
            extract_options += ["--parsers", PLASO_ANDROID_PARSERS]
        date_filter = plaso_date_filter(ctx.plaso_from, ctx.plaso_to)
        if image:
            # Evidence is mounted read-only and the container has no network access.
            prefix = f"mobile-df-plaso-{uuid.uuid4().hex[:12]}"
            names = {"extract": prefix + "-extract", "export": prefix + "-export"}
            evidence_mount = (str(ctx.evidence.parent), CONTAINER_EVIDENCE, "ro")
            output_mount = (str(directory), CONTAINER_OUTPUT, "rw")
            source = f"{CONTAINER_EVIDENCE}/{ctx.evidence.name}"
            extract = self._docker(ctx, image, [evidence_mount, output_mount],
                                   ["log2timeline.py", "--status_view", "none", "--unattended", *extract_options,
                                    "--storage-file", f"{CONTAINER_OUTPUT}/{storage.name}", source], names["extract"])
            export_command = self._docker(ctx, image, [output_mount],
                                          ["psort.py", "--status_view", "none", "-o", "json_line", "-w",
                                           f"{CONTAINER_OUTPUT}/{events.name}", f"{CONTAINER_OUTPUT}/{storage.name}", *date_filter],
                                          names["export"])
            to_path = lambda value: container_relative(value, ctx.evidence.name)
        else:
            extract = command_for(self.name, ctx.config) + extract_options + ["--storage-file", str(storage), str(ctx.evidence)]
            export_command = command_for("psort", ctx.config) + ["-o", "json_line", "-w", str(events), str(storage)] + date_filter
            to_path = lambda value: relative_source(value, ctx.evidence)
        step = ctx.run(self.name, extract)
        if names:
            self._remove_container(ctx, step, names["extract"])
            if step["status"] == "failed" and docker_stopped((ctx.output / step["stderr_log"]).read_text(encoding="utf-8", errors="replace")):
                step["reason"] = "Docker is not running. Start Docker Desktop, wait until it is ready, then run the case again"
        if step["status"] != "success":
            return []
        export = ctx.run("plaso-export", export_command)
        if names:
            self._remove_container(ctx, export, names["export"])
        if export["status"] != "success" or not events.is_file():
            return []
        # Shared between categories and event types: file times alone used to fill the limit on a whole disk.
        def group(row):
            kind = str(row.get("data_type") or row.get("parser") or "")
            return categorize({"source": self.name, "detail": {"data_type": kind}}), kind

        rows, note = fair_json_lines(events, ctx.max_findings, group, str)
        if note:
            ctx.limit_notes[self.name] = note + ("" if date_filter else ". Set a date range for Plaso in Settings to see everything in a period")
        results = []
        for number, row in rows:
            stamp, basis = timestamp_from(row)
            results.append(artifact(self.name, "timeline_event", to_path(row.get("filename", row.get("display_name", ""))),
                                   row, stamp, basis, provenance={"output": events.relative_to(ctx.output).as_posix(), "line": number}))
        return results


# Image recovery runs first so all subsequent file-based adapters can use its output.
ADAPTERS = [SleuthKitAdapter(), SQLiteAdapter(), YaraAdapter(), ExifToolAdapter(), AleappAdapter(), MVTAdapter(), PlasoAdapter()]

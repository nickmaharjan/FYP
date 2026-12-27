"""Measure speed and memory on a generated phone extraction of a chosen size.

The extraction has app databases, cache files and photos, with the app data present twice as on a real phone
(data/data and data/user/0). All content is synthetic. The numbers describe this computer and this data; a real
phone has more varied files.

    python -m mobile_df.scale --output scale-300 --apps 300
"""
import argparse
import json
import platform
import random
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from .config import doctor, load_config
from .core import write_json
from .pipeline import analyze

START_MS = 1_760_000_000_000
RULE = 'rule Scale_Marker { strings: $a = "SCALE_MARKER" condition: $a }\n'


def generate(root, apps, rows=300, cache_files=20, seed=7):
    """Create the extraction and return what it contains."""
    rng, data = random.Random(seed), Path(root) / "data/data"
    for number in range(apps):
        app = data / f"com.example.app{number:04d}"
        (app / "databases").mkdir(parents=True)
        (app / "cache").mkdir()
        with closing(sqlite3.connect(app / "databases/main.db")) as db:
            db.execute("CREATE TABLE messages (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER, body TEXT)")
            db.execute("CREATE TABLE events (_id INTEGER PRIMARY KEY, name TEXT, event_time INTEGER, value REAL)")
            db.executemany("INSERT INTO messages (address, date, body) VALUES (?, ?, ?)",
                           [(f"+1555{rng.randrange(10**7):07d}", START_MS + rng.randrange(10**10), f"message {number}-{i} " + "x" * 60)
                            for i in range(rows)])
            db.executemany("INSERT INTO events (name, event_time, value) VALUES (?, ?, ?)",
                           [(f"event{i % 9}", START_MS + rng.randrange(10**10), rng.random()) for i in range(rows)])
            db.commit()
        for index in range(cache_files):
            (app / f"cache/{index}.bin").write_bytes((b"SCALE_MARKER" if index == number % 200 else b"") + rng.randbytes(8192))
    photos = 0
    try:
        from PIL import Image
        (Path(root) / "data/media/0/DCIM").mkdir(parents=True)
        for photos in range(1, apps // 2 + 1):
            exif = Image.Exif()
            exif[0x0110] = "Synthetic Phone"
            Image.effect_noise((320, 240), 60).convert("RGB").save(Path(root) / f"data/media/0/DCIM/IMG_{photos:05d}.jpg", exif=exif)
    except ImportError:
        pass
    (Path(root) / "data/user").mkdir()
    shutil.copytree(data, Path(root) / "data/user/0")
    files = [path for path in Path(root).rglob("*") if path.is_file()]
    return {"apps": apps, "files": len(files), "megabytes": round(sum(p.stat().st_size for p in files) / 1e6, 1),
            "databases": apps * 2, "rows": apps * 2 * rows * 2, "photos": photos}


def measure(output, apps, config=None, tools=None):
    output = Path(output).resolve()
    if output.exists():
        raise ValueError("Output already exists; choose a new folder")
    config = load_config(config) if not isinstance(config, dict) else config
    (output / "phone").mkdir(parents=True)
    content = generate(output / "phone", apps)
    (output / "marker.yar").write_text(RULE, encoding="utf-8")
    ready = [name for name, state in doctor(config).items() if state["available"]]
    tools = tools or [name for name in ("sqlite", "yara", "exiftool", "aleapp") if name in ready]
    result = analyze(output / "phone", output / "case", "SCALE-TEST", tools=tools, config=config, timeout=1800,
                     yara_rules=output / "marker.yar")
    runs = [{key: run.get(key) for key in ("tool", "status", "findings_count", "duration_seconds", "cpu_seconds", "peak_memory_mb")}
            for run in result["tool_runs"] if run["tool"] in tools]
    in_tools = sum(run["duration_seconds"] or 0 for run in runs)
    report = {"machine": platform.platform(), "content": content, "tools": runs, "total_seconds": result["duration_seconds"],
              "seconds_outside_tools": round(result["duration_seconds"] - in_tools, 1), "findings": result["metrics"]["findings"],
              "report_mb": round((output / "case/report.html").stat().st_size / 1e6, 1), "integrity": result["integrity"]["status"]}
    write_json(output / "scale.json", report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m mobile_df.scale", description="Speed and memory on generated phone data")
    parser.add_argument("--output", type=Path, required=True, help="New folder for the data, the case and scale.json")
    parser.add_argument("--apps", type=int, default=300, help="Number of generated apps (300 gives about 13,000 files)")
    parser.add_argument("--config", type=Path)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(measure(args.output, args.apps, args.config), indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

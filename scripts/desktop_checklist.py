"""Work through the manual desktop checklist (docs/test-plan.md, section 6) in the real application window.

    .venv\\Scripts\\python.exe scripts\\desktop_checklist.py --output NEW-FOLDER [--steps 1,2,3]

The script presses the app's own buttons and answers its dialogs. Cases, settings and tool installations go to the
output folder; your cases, settings and .tools folder are only read. It does not judge how the app looks or feels:
a person still has to do that.
"""
import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import tkinter as tk
import traceback
from pathlib import Path
from tkinter import ttk
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mobile_df import desktop, handoff, installer, registry  # noqa: E402
from mobile_df.config import doctor, load_config  # noqa: E402
from mobile_df.core import write_json  # noqa: E402
from mobile_df.demo import create_demo  # noqa: E402

FORMULA = "=HYPERLINK(\"https://training-ioc.example\")"


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(folder):
    total = hashlib.sha256()
    for path in sorted(Path(folder).rglob("*")):
        if path.is_file():
            total.update(path.relative_to(folder).as_posix().encode() + path.read_bytes())
    return total.hexdigest()


class Session:
    """One application window with its own case folder, and answers for the dialogs it opens."""

    def __init__(self, folder, config=None, settings=None):
        self.folder = Path(folder)
        self.dialogs, self.save_as, self.answer = [], None, True
        self.root = tk.Tk()
        self.patches = [mock.patch.object(desktop.messagebox, name, side_effect=self._dialog(name))
                        for name in ("showinfo", "showwarning", "showerror", "askyesno")]
        self.patches += [mock.patch.object(desktop.filedialog, name, side_effect=lambda **_: str(self.save_as))
                         for name in ("asksaveasfilename", "askdirectory", "askopenfilename")]
        self.patches.append(mock.patch.object(desktop.webbrowser, "open", side_effect=lambda url: self.dialogs.append(("browser", url))))
        for patch in self.patches:
            patch.start()
        self.app = desktop.DesktopApp(self.root, data_dir=self.folder / "cases", config_path=config or ROOT / "tools.local.json",
                                      settings_path=settings or self.folder / "settings.json")
        self.root.update()

    def _dialog(self, name):
        def show(title, message="", **_):
            self.dialogs.append((title, str(message)))
            return self.answer
        return show

    def close(self):
        for patch in self.patches:
            patch.stop()
        self.root.destroy()

    def widgets(self, kind=tk.Misc, parent=None):
        found, waiting = [], [parent or self.root]
        while waiting:
            widget = waiting.pop(0)
            if isinstance(widget, kind):
                found.append(widget)
            waiting += widget.winfo_children()
        return found

    def texts(self, parent=None):
        return [str(w.cget("text")) for w in self.widgets((tk.Label, tk.Button, ttk.Checkbutton), parent)]

    def press(self, label, parent=None):
        buttons = [b for b in self.widgets(tk.Button, parent) if str(b.cget("text")) == label]
        need(buttons, f"No button '{label}'")
        buttons[-1].invoke()
        self.root.update()

    def wait(self, done, seconds=100):
        """Run the window's own event loop until done() is true."""
        end, state = time.monotonic() + seconds, {"ok": False}

        def poll():
            state["ok"] = bool(done())
            if state["ok"] or time.monotonic() > end:
                self.root.quit()
            else:
                self.root.after(20, poll)

        self.root.after(0, poll)
        self.root.mainloop()
        need(state["ok"], f"Timed out after {seconds} s: {self.app.progress_text.get() if hasattr(self.app, 'progress_text') else ''}")

    def analyse(self, evidence, case_id, tools, until=None):
        self.app.show_cases()
        self.press("Choose evidence")
        self.app.evidence_path.set(str(evidence))
        self.app.case_id.set(case_id)
        for name, variable in self.app.tool_vars.items():
            variable.set(name in tools)
        self.press("Start local analysis")
        self.wait(until or (lambda: not self.app.busy))

    def select(self, case_id):
        rows = [row for row, record in self.app.case_rows.items() if record["case_id"] == case_id]
        need(rows, f"{case_id} is not in the list")
        self.app.case_table.selection_set(rows[0])
        return self.app.case_rows[rows[0]]

    def tab(self, name):
        book = self.widgets(ttk.Notebook)[0]
        for item in book.tabs():
            if book.tab(item, "text") == name:
                book.select(item)
                self.root.update()
                return book.nametowidget(item)
        raise AssertionError(f"No tab {name}")


class Checklist:
    def __init__(self, output):
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True)
        self.fixture = create_demo(self.output / "fixture")
        note = self.fixture["evidence"] / "data/data/com.example.notes/databases"
        note.mkdir(parents=True)
        import sqlite3
        db = sqlite3.connect(note / "notes.db")
        db.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        db.execute("INSERT INTO notes VALUES (1, ?)", (FORMULA,))
        db.commit()
        db.close()
        self.evidence_digest = digest(self.fixture["evidence"])
        self.config = load_config(ROOT / "tools.local.json")
        self.ready = [name for name, info in doctor(self.config).items() if info["available"]]
        self.settings = self.output / "settings.json"
        self.session = Session(self.output, settings=self.settings)
        self.main_case = None

    # Each step returns one sentence about what was seen.
    def step_1(self):
        """App opens; home and Tool readiness match the registry"""
        app = self.session
        home = app.texts()
        need(f"{len(self.ready)} OF {len(app.app.availability)} READY" in home, "Home shows another number of ready tools")
        need(any(text.startswith("SETUP CHECKLIST") for text in home), "No setup checklist although YARA rules are not set")
        app.press("Review tool setup")
        shown = app.texts()
        for row in registry.tool_inventory(self.config):
            for value in (row["title"], row["version"], row["license"]):
                need(not value or value in shown, f"{row['name']}: '{value}' is not on the Tool readiness screen")
        app.app.show_cases()
        return f"{len(self.ready)} of {len(app.app.availability)} tools ready; versions and licences match the registry"

    def step_7(self):
        """Settings refuse invalid values and accept a valid YARA file"""
        app = self.session
        app.app.show_settings()
        entries = [e for e in app.widgets(tk.Entry) if not isinstance(e, ttk.Combobox)]
        rules, timeout = entries[1], entries[3]         # data folder, YARA rules, indicators, then the number fields
        need(timeout.get() == str(app.app.settings["timeout"]), "The Settings screen has another layout; update this script")

        def put(entry, value):
            entry.delete(0, "end")
            entry.insert(0, value)

        good = timeout.get()
        put(timeout, "abc")
        app.press("Save settings")
        need(app.dialogs[-1][0] == "Settings not saved" and not self.settings.exists(), "An invalid timeout was saved")
        put(timeout, good)
        put(rules, str(self.output / "missing.yar"))
        app.press("Save settings")
        need(app.dialogs[-1][0] == "Settings not saved" and not self.settings.exists(), "A missing YARA file was saved")
        put(rules, str(self.fixture["yara_rules"]))
        app.press("Save settings")
        need(json.loads(self.settings.read_text(encoding="utf-8"))["yara_rules"], "The valid YARA file was not saved")
        app.app.show_cases()
        return "Invalid timeout and missing YARA file refused, nothing written; valid YARA file saved"

    def step_2(self):
        """Demo analysed with every installed tool; progress and tool states update"""
        app, bars, states = self.session, [], set()

        def watch():
            bars.append(float(app.app.progress_bar["value"]))
            states.update(str(label.cget("text")).split()[0] for label in app.app.progress_labels.values())
            return not app.app.busy

        app.analyse(self.fixture["evidence"], "CHECK-MAIN", self.ready, watch)
        folder = next((self.output / "cases").iterdir())
        result = json.loads((folder / "results.json").read_text(encoding="utf-8"))
        need(result["status"] in ("completed", "completed_with_warnings"), f"Case is {result['status']}")
        runs = {run["tool"]: run for run in result["tool_runs"]}
        bad = [f"{name}: {run.get('reason')}" for name, run in runs.items() if run["status"] in ("failed", "timeout", "partial")]
        need(all(run.get("reason") for run in runs.values() if run["status"] in ("failed", "timeout")), "A failed tool gives no reason")
        need(result["status"] == "completed" or bad or result["warnings"], "Warnings status without a reason")
        need(bars == sorted(bars) and len(set(bars)) > 5, "The progress bar did not move steadily forward")
        need({"RUNNING", "SUCCESS", "WAITING"} <= states, f"Tool states seen: {sorted(states)}")
        need(runs["yara"]["status"] == "success" and runs["yara"]["findings_count"], "YARA did not use the saved rules")
        self.main_case = folder
        ok = [name for name, run in runs.items() if run["status"] == "success"]
        app.press("Return to investigations")
        return f"{result['status']}; succeeded: {', '.join(ok)}" + (f"; reported: {'; '.join(bad)}" if bad else "")

    def step_3(self):
        """Tools that are not installed cannot be ticked"""
        config = dict(self.config, commands=dict(self.config["commands"], exiftool=[str(self.output / "no-such-exiftool.exe")]))
        write_json(self.output / "without-exiftool.json", config)
        other = Session(self.output / "other", config=self.output / "without-exiftool.json")
        try:
            other.press("Choose evidence")
            boxes = {str(box.cget("text")): box.instate(["disabled"]) for box in other.widgets(ttk.Checkbutton)}
            need(boxes.get("exiftool (not installed)") is True, f"Check boxes: {boxes}")
            need(boxes.get("sqlite") is False, "An installed tool is disabled")
        finally:
            other.close()
        return "With ExifTool's path broken, its box says 'not installed' and is disabled; the others stay usable"

    def step_4(self):
        """Cancel during a long tool"""
        app = self.session
        tools = [name for name in ("sqlite", "exiftool", "aleapp", "mvt") if name in self.ready]
        pressed = {}

        def cancel_when_running():
            if "at" not in pressed and str(app.app.progress_labels["aleapp"].cget("text")) == "RUNNING":
                pressed["at"] = time.monotonic()
                app.press("Cancel analysis")
            return not app.app.busy

        app.analyse(self.fixture["evidence"], "CHECK-CANCEL", tools, cancel_when_running)
        seconds = time.monotonic() - pressed["at"]
        app.press("Return to investigations")
        record = app.select("CHECK-CANCEL")
        folder = Path(record["folder"])
        result = json.loads((folder / "results.json").read_text(encoding="utf-8"))
        runs = {run["tool"]: run["status"] for run in result["tool_runs"]}
        need(result["status"] == "cancelled" and (folder / "report.html").is_file(), f"Case is {result['status']}")
        need(runs["aleapp"] == "cancelled" and runs["mvt"] == "cancelled", f"Tool states: {runs}")
        need(result["integrity"]["status"] == "verified", "Integrity was not checked after the cancel")
        return f"ALEAPP stopped and the case was saved {seconds:.1f} s after Cancel; MVT did not run; report saved, integrity verified"

    def step_5(self):
        """App closed during analysis, then re-run"""
        area = self.output / "closed"
        child = subprocess.run([sys.executable, __file__, "--output", str(area), "--interrupt", str(self.fixture["evidence"])],
                               capture_output=True, text=True, timeout=100)
        need(child.returncode == 7, f"The helper window did not stop as planned: {child.stderr[-400:]}")
        app = Session(area)
        try:
            record = app.select("CHECK-CLOSED")
            need(record["status"] == "incomplete", f"Shown as {record['status']}")
            old = Path(record["folder"])
            app.press("Review case")
            need(app.dialogs[-1][0] == "Re-run interrupted case", f"Dialog: {app.dialogs[-1:]}")
            app.wait(lambda: not app.app.busy)
            folders = [path for path in (area / "cases").iterdir() if path != old and path.is_dir()]
            need(old.is_dir() and len(folders) == 1, "The re-run did not make one new case folder")
            result = json.loads((folders[0] / "results.json").read_text(encoding="utf-8"))
            before = json.loads((old / "status.json").read_text(encoding="utf-8"))["rerun"]
            after = json.loads((folders[0] / "status.json").read_text(encoding="utf-8"))["rerun"]
            need(before == after, "The re-run used other options")
            need(result["status"].startswith("completed"), f"Re-run is {result['status']}")
        finally:
            app.close()
        return f"Shown as incomplete; re-run with the same options {result['status']}; the interrupted folder was kept"

    def step_6(self):
        """Findings and timeline filters, CSV export without formulas"""
        app = self.session
        app.app.show_cases()
        app.select("CHECK-MAIN")
        app.press("Review case")
        tab = app.tab("FINDINGS")
        table = app.widgets(ttk.Treeview, tab)[0]
        boxes = app.widgets(ttk.Combobox, tab)
        everything = len(table.get_children())

        def rows():
            app.root.update()
            return [table.item(row, "values") for row in table.get_children()]

        boxes[1].set("yara")
        need(rows() and all("yara" in row[2] for row in rows()), "Source filter shows other tools")
        boxes[1].set("")
        boxes[2].set("warning")
        need(0 < len(rows()) < everything, "Severity filter changed nothing")
        boxes[2].set("")
        search = [e for e in app.widgets(tk.Entry, tab) if not isinstance(e, ttk.Combobox)][0]
        search.insert(0, "HYPERLINK")
        need(len(rows()) >= 1, "Text search did not find the note")
        app.save_as = self.output / "findings.csv"
        app.press("Export CSV", tab)
        search.delete(0, "end")
        with app.save_as.open(encoding="utf-8-sig", newline="") as stream:
            cells = [cell for row in csv.reader(stream) for cell in row]
        need(any("HYPERLINK" in cell for cell in cells), "The note is not in the CSV")
        need(not any(re.match(r"[=+@\t\r]|-(?!\d)", cell) for cell in cells), "A CSV cell starts like a formula")
        timeline = app.tab("TIMELINE")
        table = app.widgets(ttk.Treeview, timeline)[0]
        whole, first = len(table.get_children()), app.widgets(tk.Entry, timeline)[0]
        first.insert(0, "2026-09-20")
        app.widgets(tk.Entry, timeline)[1].insert(0, "2026-09-20")
        need(0 < len(rows()) <= whole and all(row[0].startswith("2026-09-20") for row in rows()), "Date filter failed")
        return f"Filters by source, severity, text and date work ({everything} findings, {whole} events); CSV has no formula cells"

    def step_11(self):
        """View logs, including those of a failed tool"""
        app = self.session
        tab = app.tab("TOOL RUNS")
        table = app.widgets(ttk.Treeview, tab)[0]
        row = next(row for row in table.get_children() if table.item(row, "values")[0] == "exiftool")
        table.selection_set(row)
        app.press("View logs", tab)
        window = next(w for w in app.root.winfo_children() if isinstance(w, tk.Toplevel))
        text = app.widgets(tk.Text, window)[0].get("1.0", "end")
        window.destroy()
        need("--- stdout ---" in text and "exit code 0" in text and "Command:" in text, "ExifTool's log is empty")
        broken = self.output / "broken.img"
        broken.write_bytes(b"\7" * 100000)
        app.app.show_cases()
        app.analyse(broken, "CHECK-FAILED", ["sleuthkit"])
        app.press("Review case")
        tab = app.tab("TOOL RUNS")
        table = app.widgets(ttk.Treeview, tab)[0]
        table.selection_set(next(row for row in table.get_children() if table.item(row, "values")[0] == "sleuthkit"))
        app.press("View logs", tab)
        window = next(w for w in app.root.winfo_children() if isinstance(w, tk.Toplevel))
        text = app.widgets(tk.Text, window)[0].get("1.0", "end")
        window.destroy()
        need("Cannot determine file system type" in text, "The failed tool's log does not say why")
        app.app.show_cases()
        return "ExifTool's output shown; for a damaged image, Sleuth Kit's log says 'Cannot determine file system type'"

    def step_9(self):
        """Handoff ZIP verifies; one changed byte is noticed"""
        app = self.session
        app.app.show_cases()
        app.select("CHECK-MAIN")
        app.press("Review case")
        app.save_as, app.answer = self.output / "handoff.zip", False
        app.press("Export handoff ZIP")
        app.answer = True
        need(handoff.main(["verify", str(app.save_as)]) == 0, "A fresh package does not verify")
        data = bytearray(app.save_as.read_bytes())
        data[len(data) // 2] ^= 1
        copy = self.output / "handoff-changed.zip"
        copy.write_bytes(data)
        try:
            code = handoff.main(["verify", str(copy)])
        except SystemExit as exc:
            code = exc.code
        need(code, "A changed package still verifies")
        return "The package verifies; a copy with one changed byte is refused"

    def step_10(self):
        """Report opens without script errors"""
        app = self.session
        app.press("Open full report")
        need(app.dialogs[-1][0] == "browser" and app.dialogs[-1][1].endswith("report.html"), "The report was not opened")
        edge = next((path for path in (Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"),
                                       Path("C:/Program Files/Microsoft/Edge/Application/msedge.exe")) if path.is_file()), None)
        need(edge, "Microsoft Edge is needed for this step")
        run = subprocess.run([str(edge), "--headless", "--disable-gpu", f"--user-data-dir={self.output / 'edge'}",
                              "--enable-logging=stderr", "--virtual-time-budget=5000", "--dump-dom", app.dialogs[-1][1]],
                             capture_output=True, timeout=60)
        page, log = run.stdout.decode("utf-8", "replace"), run.stderr.decode("utf-8", "replace")
        errors = [line for line in log.splitlines() if "CONSOLE" in line and re.search("error|refused|uncaught", line, re.I)]
        need("CHECK-MAIN" in page and not errors, f"Console: {errors[:3]}")
        return "Rendered in headless Edge with the case shown and no console errors"

    def step_12(self):
        """Verify tool packs, and a changed pack"""
        app = self.session
        app.app.show_tools()
        app.press("Verify tool packs")
        title, message = app.dialogs[-1]
        for name, item in registry.verify_packs().items():
            need(f"{name}  {item['version']}:  {item['status']}" in message, f"{name} is shown differently")
            need(item["status"] == "verified", f"{name}: {item['status']}")
        scratch = self.output / "changed-pack"
        scratch.mkdir()
        pack = bytearray((registry.TOOLS_DIR / "exiftool.zip").read_bytes())
        pack[1000] ^= 1
        (scratch / "exiftool.zip").write_bytes(pack)
        real = registry.verify_packs
        with mock.patch.object(registry, "verify_packs", lambda: real(tools_dir=scratch)):
            app.press("Verify tool packs")
        need("exiftool" in app.dialogs[-1][1] and "MISMATCH" in app.dialogs[-1][1], "A changed pack was not reported")
        return "All three packs match their SHA-256; a changed copy is reported as MISMATCH"

    def step_13(self):
        """Licence notices"""
        app = self.session
        app.app.show_tools()
        app.press("Licence notices")
        window = next(w for w in app.root.winfo_children() if isinstance(w, tk.Toplevel))
        text = app.widgets(tk.Text, window)[0].get("1.0", "end").strip()
        window.destroy()
        need(text == registry.notices().strip(), "Not the same as mobile_df.registry --notices")
        need(all(registry.TOOLS[name]["license"] in text for name in self.ready), "An installed tool is missing")
        return "Lists every installed tool with its licence, the same text as the command line"

    def step_14(self):
        """Install from an offline kit into a separate folder; cancel keeps the previous install"""
        area = self.output / "tools"
        kit = self.output / "kit"
        kit.mkdir()
        shutil.copyfile(registry.TOOLS_DIR / "exiftool.zip", kit / "exiftool.zip")
        config = self.output / "scratch-tools.json"
        write_json(config, {})
        app = Session(self.output / "install", config=config)
        real, slow = installer.install_pack, {"cancel": False}

        def scratch_install(name, progress=None, cancel=None, **options):
            def report(stage, *rest):
                progress(stage, *rest)
                if slow["cancel"] and stage == "unpack":
                    time.sleep(0.05)
            return real(name, tools_dir=area, progress=report, cancel=cancel, **options)

        try:
            app.save_as = kit
            with mock.patch.object(installer, "install_pack", scratch_install), \
                    mock.patch.object(registry, "load_packs", lambda *_: {"exiftool": installer.load_packs()["exiftool"]}):
                app.app.show_tools()
                app.press("Install from offline kit")
                app.wait(lambda: not app.app.busy)
                need("Installed: exiftool" in app.dialogs[-1][1], app.dialogs[-1][1])
                program = Path(load_config(config)["commands"]["exiftool"][0])
                need(area in program.resolve().parents, f"Installed outside the test folder: {program}")
                version = subprocess.run([str(program), "-ver"], capture_output=True, text=True, timeout=30).stdout.strip()
                slow["cancel"] = True
                app.press("Install from offline kit")
                app.root.after(400, lambda: app.press("Cancel", next(
                    w for w in app.root.winfo_children() if isinstance(w, tk.Toplevel))))
                app.wait(lambda: not app.app.busy)
                need("ancel" in app.dialogs[-1][1], f"Not cancelled: {app.dialogs[-1]}")
            after = subprocess.run([str(program), "-ver"], capture_output=True, text=True, timeout=30).stdout.strip()
            need(version and version == after, "The previous installation no longer works")
        finally:
            app.close()
        return f"ExifTool {version} installed from the kit; after a cancelled reinstall the previous copy still runs"

    def step_8(self):
        """Archive, restore and delete; the evidence is untouched"""
        app = self.session
        app.app.show_cases()
        folder = Path(app.select("CHECK-FAILED")["folder"])
        app.press("Archive")
        need("CHECK-FAILED" not in [r["case_id"] for r in app.app.case_rows.values()], "Still listed after archiving")
        app.app.show_archive()
        app.select("CHECK-FAILED")
        app.press("Restore to investigations")
        app.app.show_cases()
        app.select("CHECK-FAILED")
        app.answer = False
        app.press("Delete")
        need(folder.is_dir(), "Deleted although the answer was No")
        app.answer = True
        app.press("Delete")
        need(not folder.exists() and (self.output / "broken.img").is_file(), "The case remains, or its evidence is gone")
        need(digest(self.fixture["evidence"]) == self.evidence_digest, "The demo evidence changed")
        return "Archived, restored, kept on No, deleted on Yes; hashes of the original evidence are unchanged"


ORDER = (1, 7, 2, 3, 6, 11, 9, 10, 8, 12, 13, 4, 5, 14)       # 7 saves the YARA rules that 2 uses


def interrupt(output, evidence):
    """Start an analysis in a window and end the whole process while ALEAPP runs, as closing the app does."""
    import os
    app = Session(output)

    def stop():
        if str(app.app.progress_labels["aleapp"].cget("text")) == "RUNNING":
            os._exit(7)
        return not app.app.busy

    app.analyse(evidence, "CHECK-CLOSED", ["sqlite", "aleapp"], stop)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True, help="New folder for the cases and results")
    parser.add_argument("--steps", help="Only these steps, e.g. 4,5 (6, 8, 9, 10 and 11 need 2 in the same run; 8 needs 11)")
    parser.add_argument("--interrupt", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.interrupt:
        return interrupt(args.output, args.interrupt)
    if args.output.exists():
        parser.error("The output folder already exists; choose a new one")
    wanted = {int(step) for step in args.steps.split(",")} if args.steps else set(ORDER)
    checklist, results = Checklist(args.output), []
    for number in ORDER:
        if number not in wanted:
            continue
        step = getattr(checklist, f"step_{number}")
        started = time.monotonic()
        try:
            outcome, seen = "pass", step()
        except Exception as exc:
            outcome, seen = "FAIL", f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        results.append({"step": number, "check": step.__doc__, "result": outcome, "seen": seen,
                        "seconds": round(time.monotonic() - started, 1)})
        print(f"{number:>2}  {outcome}  {step.__doc__}: {seen}", flush=True)
    checklist.session.close()
    write_json(args.output / "checklist.json", sorted(results, key=lambda item: item["step"]))
    return 1 if any(item["result"] == "FAIL" for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())

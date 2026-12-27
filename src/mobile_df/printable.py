"""A printable case report: a few A4 pages an investigator can sign, instead of the interactive report.

The page is plain HTML without scripts, so it prints from any browser. Microsoft Edge, part of Windows,
turns it into a PDF. It shows a selection of findings and always says how many there are in total.
"""
import html
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .core import sha256, utc_now
from .items import merge, sources
from .summary import CATEGORIES, LABELS, case_overview, describe, group_findings

HTML_NAME, PDF_NAME = "printable-report.html", "printable-report.pdf"
DETAILED = ("messages", "calls", "contacts", "web", "locations", "media", "accounts", "leads", "problems")
MAX_EVIDENCE_ROWS = 20

CSS = """
@page { size: A4; margin: 18mm 16mm; }
body { font: 10pt/1.45 "Segoe UI", Arial, sans-serif; color: #111; max-width: 178mm; margin: 0 auto; }
h1 { font-size: 19pt; margin: 0 0 2mm; } h2 { font-size: 13pt; margin: 8mm 0 2mm; border-bottom: 1px solid #999; }
h3 { font-size: 10.5pt; margin: 5mm 0 1mm; } h2, h3 { break-after: avoid; } p { margin: 0 0 2mm; }
table { width: 100%; border-collapse: collapse; font-size: 8.5pt; table-layout: fixed; }
thead { display: table-header-group; } tr { break-inside: avoid; }
th, td { border: 1px solid #bbb; padding: 1mm 1.6mm; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #eee; } .key { width: 38mm; } .time { width: 34mm; } .tool { width: 21mm; } .num { width: 20mm; }
.muted { color: #555; font-size: 8.5pt; } .hash { font-family: Consolas, monospace; font-size: 8pt; }
.sign td { height: 11mm; } ul { margin: 0; padding-left: 5mm; }
"""


def _text(value):
    return html.escape(str(value if value not in (None, "") else "—"))


def _stamp(value):
    return _text(str(value)[:19].replace("T", " ") if value else "")


def _table(head, rows, classes=()):
    classes = list(classes) + [""] * (len(head) - len(classes))
    top = "".join(f'<th class="{c}">{_text(h)}</th>' for h, c in zip(head, classes))
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{top}</tr></thead><tbody>{body}</tbody></table>"


def select(findings, limit):
    """Up to limit distinct findings worth printing, as (finding, sentence), oldest first.

    Dated records and readable sentences come before bookkeeping rows ("file.db › table: ..."), and the most
    recent are kept. The same sentence at the same time, reported by two tools or from two copies, prints once.
    """
    dated = sorted((f for f in findings if f.get("timestamp")), key=lambda f: str(f["timestamp"]), reverse=True)
    undated = [f for f in findings if not f.get("timestamp")]
    chosen, plain, seen = [], [], set()
    for finding in dated + undated:
        sentence = describe(finding)
        key = (str(finding.get("timestamp"))[:19], sentence)
        if key in seen:
            continue
        seen.add(key)
        (plain if finding.get("source") == "sqlite" and " › " in sentence else chosen).append((finding, sentence))
        if len(chosen) >= limit:
            break
    chosen = (chosen + plain)[:limit]
    return sorted(chosen, key=lambda pair: str(pair[0].get("timestamp") or "9999"))


def render(result, examiner="", per_category=25, manifest_hash=None):
    overview, groups = case_overview(result), group_findings(result.get("findings"))
    inventory = result.get("inventory") or []
    parts = [f"<h1>Forensic analysis report</h1><p class=muted>Case {_text(result.get('case_id'))} · "
             f"prepared {_stamp(utc_now())} UTC with Mobile DF Automation</p>"]

    parts.append("<h2>1. Case details</h2>" + _table(("Item", "Value"), [
        ("Case ID", _text(result.get("case_id"))), ("Examiner", _text(examiner)),
        ("Evidence", _text(result.get("evidence"))), ("Evidence type", _text(result.get("evidence_kind"))),
        ("Files / size", f"{len(inventory):,} / {sum(i.get('size', 0) for i in inventory):,} bytes"),
        ("Analysis started", _stamp(result.get("started_utc")) + " UTC"),
        ("Analysis finished", _stamp(result.get("completed_utc")) + " UTC"),
        ("Case status", _text(str(result.get("status", "")).replace("_", " ")))], ("key",)))

    integrity = result.get("integrity") or {}
    verified = integrity.get("status") == "verified"
    parts.append("<h2>2. Evidence integrity</h2><p><b>" + ("Verified." if verified else f"{_text(integrity.get('status'))}: check before relying on this report.")
                 + "</b> " + ("The SHA-256 of every evidence file was the same before and after the analysis, and the tools "
                              "worked on a verified copy." if verified else "") + "</p>")
    parts.append(_table(("Evidence file", "Bytes", "SHA-256"), [
        (_text(i.get("path")), f"{i.get('size', 0):,}", f'<span class=hash>{_text(i.get("sha256"))}</span>')
        for i in inventory[:MAX_EVIDENCE_ROWS]], ("", "num")))
    if len(inventory) > MAX_EVIDENCE_ROWS:
        parts.append(f"<p class=muted>First {MAX_EVIDENCE_ROWS} of {len(inventory):,} files. manifest.json lists every file"
                     + (f'; its SHA-256 is <span class=hash>{manifest_hash}</span>' if manifest_hash else "") + ".</p>")

    parts.append(f"<h2>3. Summary</h2><p>{_text(overview['headline'])}</p>")
    if overview["activity_range"]:
        first, last = overview["activity_range"]
        parts.append(f"<p>User activity records run from {first} to {last} (UTC).</p>")
    parts.append(_table(("Category", "Records", "What it contains"), [
        (_text(c["label"]), f"{c['count']:,}", _text(c["explanation"])) for c in overview["categories"]], ("key", "num")))
    if overview["attention"]:
        parts.append("<h3>Needs attention</h3><ul>" + "".join(f"<li>{_text(a)}</li>" for a in overview["attention"]) + "</ul>")

    parts.append("<h2>4. Findings</h2><p>A selection from each category, most recent first when there are more than fit. "
                 "Leads are matches to review, not proof. Times are UTC.</p>")
    for key, _, _ in CATEGORIES:
        if key not in DETAILED or not groups.get(key):
            continue
        distinct, others = merge(groups[key])
        rows = select(distinct, per_category)
        repeated = len(groups[key]) - len(distinct)
        parts.append(f"<h3>{_text(LABELS[key])}: {len(rows):,} of {len(distinct):,} shown"
                     + (f" ({repeated:,} repeats of the same items merged)" if repeated else "") + "</h3>" + _table(
            ("Time (UTC)", "Reported by", "Finding", "Finding ID"),
            [(_stamp(f.get("timestamp")), _text(sources(f, others)), _text(sentence),
              f'<span class=hash>{_text(str(f.get("id"))[:12])}</span>') for f, sentence in rows],
            ("time", "tool", "", "tool")))

    parts.append("<h2>5. Tools used</h2>" + _table(("Tool", "Version", "Result"), [
        (_text(run.get("tool")), _text(run.get("tool_version")), _text(tool["plain"]) + f" ({tool['findings']:,} records)")
        for run, tool in zip(result.get("tool_runs") or [], overview["tools"])], ("tool", "tool")))
    parts.append("<h2>6. Limitations</h2><ul>" + "".join(f"<li>{_text(i)}</li>" for i in result.get("limitations") or [])
                 + "<li>This report shows a selection. results.json and the tools' raw output hold every record.</li></ul>")
    parts.append("<h2>7. Sign-off</h2><table class=sign><tbody>" + "".join(
        f"<tr><td class=key>{label}</td><td></td></tr>" for label in ("Examiner", "Signature", "Date", "Reviewed by")) + "</tbody></table>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{_text(result.get("case_id"))} report</title>'
            f"<style>{CSS}</style></head><body>{''.join(parts)}</body></html>")


def edge():
    """Microsoft Edge, which can print a page to PDF without showing a window."""
    found = shutil.which("msedge")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        path = Path(base or "") / "Microsoft/Edge/Application/msedge.exe"
        if base and path.is_file():
            return str(path)
    return None


def to_pdf(page, pdf, browser=None, timeout=90):
    """Print page to pdf with Edge. Returns None on success, otherwise why there is no PDF."""
    browser = browser or edge()
    if not browser:
        return "Microsoft Edge was not found; open the page in a browser and print it to PDF."
    # A private profile keeps this apart from the user's own Edge windows, and stops it when one is open.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        made = Path(folder) / "report.pdf"
        try:
            subprocess.run([browser, "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions",
                            f"--user-data-dir={Path(folder) / 'profile'}", "--no-pdf-header-footer",
                            f"--print-to-pdf={made}", Path(page).resolve().as_uri()], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                           creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        except (OSError, subprocess.SubprocessError) as exc:
            return f"Microsoft Edge could not make the PDF: {exc}"
        if not made.is_file() or not made.stat().st_size:
            return "Microsoft Edge did not make a PDF; open the page in a browser and print it to PDF."
        try:
            shutil.copyfile(made, pdf)
        except OSError as exc:
            return f"The PDF could not be saved ({exc}). Close it if it is open, then try again."
    return None


def create(folder, examiner="", per_category=25, pdf=True):
    """Write the printable report into a finished case; returns {"html", "pdf", "problem"}."""
    from .case_library import load_case
    folder = Path(folder)
    result, manifest = load_case(folder), folder / "manifest.json"
    page = folder / HTML_NAME
    page.write_text(render(result, examiner, per_category, sha256(manifest) if manifest.is_file() else None), encoding="utf-8")
    problem = to_pdf(page, folder / PDF_NAME) if pdf else None
    made = pdf and not problem
    return {"html": str(page), "pdf": str(folder / PDF_NAME) if made else None, "problem": problem}

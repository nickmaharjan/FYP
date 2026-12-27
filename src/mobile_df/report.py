import html
import json
from pathlib import Path

from .items import merge, sources
from .summary import LABELS, categorize, enrich

# A phone case reaches hundreds of MB, which browsers cannot open comfortably, so the page embeds each record once
# and only part of the largest categories. The app and results.json always have everything.
PER_CATEGORY = 3000
MAX_INVENTORY = 2000
MAX_CORRELATIONS = 2000
MAX_CELL = 2000


def _shorten(value):
    """Cut very long values (whole web pages, JSON documents) for display."""
    if isinstance(value, str) and len(value) > MAX_CELL:
        return value[:MAX_CELL] + f" [shortened in this report; {len(value):,} characters in results.json]"
    if isinstance(value, dict):
        return {key: _shorten(item) for key, item in value.items()}
    return [_shorten(item) for item in value] if isinstance(value, list) else value


def compact(result):
    """The part of a case that the interactive report embeds. result itself is not changed."""
    findings = [f for f in result.get("findings") or [] if f.get("source") != "inventory"]  # the Evidence tab lists files
    distinct, others = merge(findings)
    # Dated records first, newest first, so a trimmed category keeps its most recent activity.
    order = sorted(range(len(distinct)), key=lambda i: str(distinct[i].get("timestamp") or ""), reverse=True)
    kept, seen, total = set(), {}, {}
    for index in order:
        key = categorize(distinct[index])
        total[key] = total.get(key, 0) + 1
        if seen.get(key, 0) < PER_CATEGORY:
            seen[key] = seen.get(key, 0) + 1
            kept.add(index)
    chosen = []
    for index in sorted(kept):
        finding = distinct[index]
        extra = {"reported_by": sources(finding, others)} if id(finding) in others else {}
        chosen.append({**_shorten(finding), **extra})
    inventory, links = result.get("inventory") or [], result.get("correlations") or []
    notes = [f"{LABELS[key]}: {seen[key]:,} of {total[key]:,}" for key in total if seen[key] < total[key]]
    if len(inventory) > MAX_INVENTORY:
        notes.append(f"Evidence files: {MAX_INVENTORY:,} of {len(inventory):,}")
    if len(links) > MAX_CORRELATIONS:
        notes.append(f"Correlations: {MAX_CORRELATIONS:,} of {len(links):,}")
    page = {**result, "findings": chosen, "inventory": inventory[:MAX_INVENTORY],
            "correlations": [{**c, "finding_ids": c["finding_ids"][:50], "count": len(c["finding_ids"])} for c in links[:MAX_CORRELATIONS]]}
    page.pop("timeline", None)          # the page builds it from the findings it has
    if notes:
        page["report_note"] = ("To keep this page fast it shows the most recent records of the largest groups. "
                               + "; ".join(notes) + ". The desktop app and results.json have every record.")
    return page


def render_report(result):
    static = Path(__file__).parent / "static"
    template = (static / "index.html").read_text(encoding="utf-8")
    template = template.replace('<link rel="stylesheet" href="/static/style.css">',
                                '<style>' + (static / "style.css").read_text(encoding="utf-8") + '</style>')
    # The report shows a plain-language summary, categories and readable text; results.json keeps the raw data.
    data = json.dumps(enrich(result, compact(result)), ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    script = '<script>window.CASE_DATA=' + data + ';</script><script>' + (static / "app.js").read_text(encoding="utf-8") + '</script>'
    template = template.replace('<script src="/static/app.js"></script>', script)
    return template.replace('Mobile DF | Investigation workspace', 'Mobile DF | ' + html.escape(result["case_id"]))

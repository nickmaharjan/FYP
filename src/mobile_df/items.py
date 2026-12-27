"""Recognise the same real-world item (a message, call or web visit) when several tools report it.

One SMS can appear as an SQLite row, in three ALEAPP reports, in MVT and in Plaso. Nothing is removed from the
case: the records are linked, so the review and the printable report can show the item once with every source.
Records are the same item only when their time (to the second) and their content agree exactly.
"""
import collections
import re
from pathlib import PurePosixPath

LABELS = {"message": "text messages", "call": "calls", "visit": "web visits"}
_BODY = ("body", "message", "text")
_NUMBER = ("raw number", "number", "partner", "phone number", "phone_number")
_SPACE = re.compile(r"\s+")
_PREFER = {"sqlite": 0, "aleapp": 1, "mvt": 2, "plaso": 3}


def _values(finding):
    detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
    values = detail.get("values") if isinstance(detail.get("values"), dict) else detail
    return detail, {str(key).lower().strip(): value for key, value in values.items() if key}


def _first(values, names):
    return next((str(values[name]) for name in names if values.get(name) not in (None, "")), "")


def identify(finding):
    """(kind, time to the second, content) for a message, call or web visit, otherwise None."""
    stamp, source = finding.get("timestamp"), finding.get("source")
    if not stamp or source not in _PREFER:
        return None
    detail, values = _values(finding)
    table = str(detail.get("table") or "").lower()
    report = PurePosixPath(str((finding.get("provenance") or {}).get("output") or "").replace("\\", "/")).stem.lower().strip()
    event = str(detail.get("data_type") or "")
    second = str(stamp)[:19]
    if (table in ("sms", "parts") or event == "android:messaging:sms" or (source == "mvt" and "sms" in report)
            or (source == "aleapp" and report in ("sms messages", "sms and mms messages", "mms messages", "googlemessages"))):
        body = _SPACE.sub(" ", _first(values, _BODY)).strip()
        return ("message", second, body) if body else None
    if (table == "calls" and "duration" in values) or event == "android:event:call" or (
            source == "aleapp" and report in ("call logs", "google dialer annotated call log")):
        return "call", second, re.sub(r"\D", "", _first(values, _NUMBER))[-9:]
    if table == "urls" or event.startswith(("chrome:history:page", "firefox:places:page")) or (
            source == "aleapp" and re.search(r"web (history|visits)$", report)):
        url = _first(values, ("url",))
        return ("visit", second, url) if url else None
    return None


def group(findings):
    """[[record, ...]] for every distinct message, call and visit, best record first.

    Two different rows of the same table or report with equal time and content are two items (a message really
    sent twice); rows that are equal in every value are copies of one.
    """
    items, places = collections.OrderedDict(), collections.defaultdict(list)
    for finding in findings:
        key = identify(finding)
        if not key:
            continue
        detail = finding["detail"]
        output = "" if detail.get("table") else (finding.get("provenance") or {}).get("output", "")
        row = repr(sorted((str(k), str(v)) for k, v in detail.items()))
        seen = places[key, finding["source"], finding.get("path"), detail.get("table"), output]
        if row not in seen:
            seen.append(row)
        items.setdefault((key, seen.index(row)), []).append(finding)
    # A tool that stores the item again elsewhere may list it once where another lists it twice; ordinals line up.
    rank = lambda f: (_PREFER[f["source"]], str((f.get("detail") or {}).get("table") or "") == "parts")
    return [sorted(members, key=rank) for members in items.values()]


def merge(findings):
    """(findings with each item once, {id(record kept): [other records]}), keeping the original order."""
    others, hidden = {}, set()
    for members in group(findings):
        if len(members) > 1:
            others[id(members[0])] = members[1:]
            hidden.update(id(member) for member in members[1:])
    return [finding for finding in findings if id(finding) not in hidden], others


def sources(finding, others):
    """'sqlite, aleapp, mvt': every tool that reported this item."""
    return ", ".join(dict.fromkeys([finding.get("source", "")] + [f["source"] for f in others.get(id(finding), [])]))


def count(findings):
    """{kind: (distinct items, records)} for the summary."""
    totals = collections.OrderedDict((kind, [0, 0]) for kind in LABELS)
    for members in group(findings):
        total = totals[identify(members[0])[0]]
        total[0] += 1
        total[1] += len(members)
    return {kind: tuple(total) for kind, total in totals.items() if total[0]}


def correlations(findings):
    """Correlation records for items that at least two tools reported."""
    result = []
    for members in group(findings):
        tools = sorted({member["source"] for member in members})
        if len(tools) > 1:
            kind, second, content = identify(members[0])
            result.append({"type": kind, "value": f"{second.replace('T', ' ')} UTC: {content or 'unknown number'}"[:300],
                           "sources": tools, "finding_ids": [member["id"] for member in members],
                           "interpretation": "Same time and content reported by several tools; one item, not several."})
    return result

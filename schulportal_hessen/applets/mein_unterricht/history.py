"""Normalize SPH attendance without inferring an absence from a missing mark."""

from collections import Counter
from datetime import datetime
import re

PRESENT = {
    "anwesend",
    "ohne arbeitsmittel anwesend",
    "ohne sportsachen teilnehmend",
    "verletzt anwesend",
    "verletzt anwesend mit attest",
    "ohne sportsachen anwesend",
    "verletzt anwesend mit entschuldigung",
}
IGNORED = PRESENT | {"nicht erfasst", "unbekannt"}
TIMED = {"verspätet", "schuldlos verspätet", "früher gehend"}
NEUTRAL = TIMED | {
    "andere schulische veranstaltung",
    "tlw. andere schulische veranstaltung",
    "anwesenheitspflicht ausgesetzt",
}
STATUSES = {
    "entschuldigt durch attest": "certified",
    "unentschuldbar": "unexcusable",
    "schuldlos verspätet": "excused_late",
    "früher gehend": "early",
    "andere schulische veranstaltung": "event",
    "tlw. andere schulische veranstaltung": "partial_event",
    "anwesenheitspflicht ausgesetzt": "suspended",
    "entschuldigt": "excused",
    "unentschuldigt": "unexcused",
    "fehlend": "absent",
    "beurlaubt": "leave",
    "verspätet": "late",
}


def needs_history(summary):
    return not summary or any(
        key not in IGNORED and count != 0 for key, count in summary.items()
    )


def _mark_parts(mark):
    """Return only the label, minutes and signed missed periods (+first, -last)."""
    timed = re.fullmatch(
        r"(verspätet|schuldlos verspätet|früher gehend)\s*\(\s*(\d*)\s*min\.?\)", mark
    )
    if timed:
        return timed[1], int(timed[2]) if timed[2] else None, None
    first = re.fullmatch(
        r"(entschuldigt|fehlend)\s*\((\d+)\s*h\),\s*dann anwesend", mark
    )
    if first:
        return first[1], None, int(first[2])
    last = re.fullmatch(
        r"anwesend,\s*dann (entschuldigt|fehlend)\s*\((\d+)\s*h\)", mark
    )
    if last:
        return last[1], None, -int(last[2])
    # Never return the free-text reason attached to a portal status.
    base, _, _ = mark.partition("(")
    if mark.endswith(")") and base.strip() in (NEUTRAL - TIMED) | {
        "beurlaubt",
        "unentschuldbar",
    }:
        mark = base.strip()
    return mark, None, None


def parse_history(course_id, course, summary):
    entries = []
    seen = set()
    covered = Counter()
    incomplete = not course.get("success") or not course.get("entries")
    for row in course.get("entries", []):
        mark = " ".join(row.get("attendance", "").casefold().split())
        label, minutes, partial = _mark_parts(mark)
        if label in IGNORED:
            continue
        status = STATUSES.get(label)
        if not status:
            incomplete = True
            continue
        try:
            day = datetime.strptime(row["date"], "%d.%m.%Y").date().isoformat()
        except (ValueError, KeyError, TypeError):
            incomplete = True
            continue
        periods = re.fullmatch(
            r"(\d{1,2})\.?(?:\s*[-–—]\s*(\d{1,2})\.?)?\s*(?:Stunden?|Std\.?)?",
            row.get("hours", "").strip(),
            re.I,
        )
        start = end = None
        if periods:
            start = int(periods[1])
            end = int(periods[2] or start)
        if not start or end < start:
            incomplete = True
            start = end = None
        if partial is not None:
            if not start or not partial or abs(partial) >= end - start + 1:
                incomplete = True
                continue
            if partial > 0:
                end = start + partial - 1
            else:
                start = end + partial + 1
        key = row.get("entry_id") or (day, start, end, status)
        if key in seen:
            continue
        seen.add(key)
        duration = end - start + 1 if start else None
        # SPH's leading count is affected periods, even for timed marks.
        # A double lesson can show "2 (1x, insg. 5 min)" for one arrival.
        covered[label] += duration or 0
        entries.append(
            {
                "entry_id": row.get("entry_id"),
                "course_id": course_id,
                "course_name": course.get("course_name") or course_id,
                "date": day,
                "period_start": start,
                "period_end": end,
                "status": status,
                "minutes": minutes,
                "hours": 0 if label in NEUTRAL else duration,
            }
        )
    # The portal can expose a shorter lesson history than the summary covers.
    for label, count in summary.items():
        if label not in IGNORED and covered[label] != count:
            incomplete = True
    return entries, incomplete

"""Normalize SPH attendance without inferring an absence from a missing mark."""

from datetime import datetime
import re

PRESENT = {
    "anwesend",
    "ohne sportsachen anwesend",
    "verletzt anwesend mit entschuldigung",
}
STATUSES = {
    "entschuldigt": "excused",
    "unentschuldigt": "unexcused",
    "fehlend": "absent",
    "beurlaubt": "leave",
    "verspätet": "late",
}


def needs_history(summary):
    return not summary or any(
        key not in PRESENT and count != 0 for key, count in summary.items()
    )


def parse_history(course_id, course, summary):
    entries = []
    seen = set()
    incomplete = not course.get("success") or not course.get("entries")
    for row in course.get("entries", []):
        mark = " ".join(row.get("attendance", "").casefold().split())
        if mark in PRESENT or mark == "nicht erfasst":
            continue
        late = re.fullmatch(r"verspätet\s*\((\d+)\s*min\.?\)", mark)
        status = "late" if late else STATUSES.get(mark)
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
        key = row.get("entry_id") or (day, start, end, status)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            {
                "entry_id": row.get("entry_id"),
                "course_id": course_id,
                "course_name": course.get("course_name") or course_id,
                "date": day,
                "period_start": start,
                "period_end": end,
                "status": status,
                "minutes": int(late[1]) if late else None,
                "hours": 0 if status == "late" else end - start + 1 if start else None,
            }
        )
    # The portal can expose a shorter lesson history than the summary covers.
    for label, count in summary.items():
        if label in PRESENT or not count:
            continue
        matching = [e for e in entries if e["status"] == STATUSES.get(label)]
        if not matching or (
            label != "verspätet" and sum(e["hours"] or 0 for e in matching) != count
        ):
            incomplete = True
    return entries, incomplete

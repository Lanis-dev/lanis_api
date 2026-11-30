"""Calendar and personal exam data shared with MCP clients."""

from bs4 import BeautifulSoup


def _fields(record, *keys):
    if not isinstance(record, dict):
        return {}
    return {
        key: record[key]
        for key in keys
        if key in record and type(record[key]) in (str, int, bool)
    }


def _event(record, *, detail=False):
    event = _fields(record, "id", "title", "category", "category_name", "all_day")
    event.update(_fields(record, "Id", "Category", "allDay"))
    for portal_key, key in (
        ("Id", "id"),
        ("Category", "category"),
        ("allDay", "all_day"),
    ):
        if portal_key in event:
            event.setdefault(key, event.pop(portal_key))

    if type(event.get("id")) is int:
        event["id"] = str(event["id"])

    for key in ("start", "end"):
        value = record.get(key)
        if isinstance(value, dict):
            value = value.get("date")
        if isinstance(value, str):
            event[key] = value

    # Keep structured scheduling facts and omit the portal's teacher/owner
    # fields and arbitrary metadata, including nested values.
    properties = _fields(
        record.get("properties"), "Fach", "Klasse", "Raum", "Ort", "Dauer"
    )
    location_keys = ("location", "room", "ort", "raum")
    # The list normalizer stores these scheduling fields in the raw record.
    properties.update(_fields(record.get("raw"), *location_keys))
    properties.update(_fields(record, *location_keys))
    if properties:
        event["properties"] = properties

    description = record.get("description")
    if detail and isinstance(description, str):
        event["description"] = BeautifulSoup(description, "html.parser").get_text(
            " ", strip=True
        )
    return event


def calendar_events(result):
    if not result.get("success"):
        return _failure(result)
    events = result.get("events")
    if not isinstance(events, list):
        return _failure(result)

    projected = [_event(event) for event in events if isinstance(event, dict)]
    projected = [
        event
        for event in projected
        if event.get("id") or event.get("title") or event.get("start")
    ]
    return {
        "success": True,
        "events": projected,
        "count": len(projected),
        "filters": _fields(result.get("filters"), "year", "view_id"),
    }


def calendar_event(result):
    if not result.get("success"):
        return _failure(result)
    record = result.get("event")
    if not isinstance(record, dict):
        return _failure(result)
    event = _event(record, detail=True)
    if not event:
        return _failure(result)
    return {"success": True, "event": event}


def calendar_views(result):
    if not result.get("success"):
        return _failure(result)
    categories = result.get("categories", [])
    if not isinstance(categories, list):
        return _failure(result)
    return {
        "success": True,
        "calendar": _fields(result.get("calendar"), "first_id"),
        "categories": [
            _fields(category, "id", "name")
            for category in categories
            if isinstance(category, dict)
        ],
    }


def exam_schedule(result):
    if not result.get("success"):
        return _failure(result)
    records = result.get("exams")
    if not isinstance(records, list):
        return _failure(result)
    exams = []
    for record in records:
        if not isinstance(record, dict):
            continue
        exam = _fields(record, "course_name", "type", "duration_label", "hours")
        exam["date"] = (
            record.get("date") if isinstance(record.get("date"), str) else None
        )
        exams.append(exam)
    return {
        "success": True,
        "source": "lerngruppen",
        "exams": sorted(exams, key=lambda exam: exam["date"] or "9999"),
    }


def _failure(result):
    # Preserve actionable LANIS errors. Portal errors can contain request data.
    error = result.get("error")
    if error not in (
        "RATE_LIMITED",
        "MODULE_UNAVAILABLE",
        "SCHOOL_SESSION_EXPIRED",
        "INVALID_REQUEST",
        "SAMPLE_NOT_FOUND",
        "SAMPLE_NOT_AVAILABLE",
    ):
        error = "SCHOOL_UNAVAILABLE"
    return {"success": False, "error": error}

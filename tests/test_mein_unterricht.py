from schulportal_hessen.applets.mein_unterricht import api as mein_unterricht_api
from schulportal_hessen.applets.mein_unterricht.api import (
    meinunterricht_get_attendance_overview,
    meinunterricht_get_course,
    meinunterricht_get_overview,
)


class FakeResponse:
    text = """
    <html><body>
      <h1 data-book="42">
        Mathematik 10a
        <small><span class="label-info">2. Halbjahr</span></small>
      </h1>
    </body></html>
    """

    def raise_for_status(self) -> None:
        return None


class FakeSession:
    def get(self, *_args, **_kwargs) -> FakeResponse:
        return FakeResponse()


class FakeCryptor:
    authenticated = True


class FakeClient:
    logged_in = True
    cryptor = FakeCryptor()
    session = FakeSession()
    BASE_START_URL = "https://example.invalid"


def test_course_heading_uses_first_visible_text() -> None:
    result = meinunterricht_get_course(FakeClient(), "42")

    assert result["success"] is True
    assert result["course_name"] == "Mathematik 10a"
    assert result["semester"] == "2. Halbjahr"


def test_course_homework_is_not_taken_from_content_markup() -> None:
    class HomeworkResponse:
        text = """
        <html><body>
          <table class="table-hover"><tbody>
            <tr data-entry="9">
              <td><a id="eintrag20260908"></a>08.09.2026<br/><small>5. - 6. Stunde</small></td>
              <td>
                <b>Übungen zu Kräften</b><br/>
                <span class="markup"><i class="far fa-comment-alt" title="Ausführlicher Inhalt"></i> Übungen zur Einheitenumrechnung</span>
                <br/><br/>
                <i class="fas fa-home" title="Hausaufgaben"></i>
                <span class="homework">
                  <span class="done hidden"><span class="label label-success">Hausaufgabe erledigt</span></span>
                  <span class="undone "><span class="label label-danger">Hausaufgabe unerledigt</span></span>
                </span>
                <br/>
                <span class="markup">AB Einheitenumrechnung/ 2, 5; AB. S.2/4, 5</span>
              </td>
            </tr>
            <tr data-entry="8">
              <td><a id="eintrag20260907"></a>07.09.2026<br/><small>1. Stunde</small></td>
              <td>
                <b>Nur Hausaufgabe</b><br/>
                <i class="fas fa-home" title="Hausaufgaben"></i>
                <span class="homework">
                  <span class="done hidden"><span class="label label-success">Hausaufgabe erledigt</span></span>
                  <span class="undone "><span class="label label-danger">Hausaufgabe unerledigt</span></span>
                </span>
                <br/>
                <span class="markup">S. 16</span>
              </td>
            </tr>
            <tr data-entry="7">
              <td><a id="eintrag20260906"></a>06.09.2026<br/><small>3. Stunde</small></td>
              <td>
                <b>Nur Inhalt</b><br/>
                <span class="markup"><i class="far fa-comment-alt" title="Ausführlicher Inhalt"></i> Besprechung der Hausaufgaben</span>
              </td>
            </tr>
          </tbody></table>
        </body></html>
        """

        def raise_for_status(self) -> None:
            return None

    class HomeworkSession:
        def get(self, *_args, **_kwargs) -> HomeworkResponse:
            return HomeworkResponse()

    class HomeworkClient:
        logged_in = True
        cryptor = FakeCryptor()
        session = HomeworkSession()
        BASE_START_URL = "https://example.invalid"

    result = meinunterricht_get_course(HomeworkClient(), "42")

    assert result["success"] is True
    entries = result["entries"]
    assert len(entries) == 3

    assert entries[0]["homework"].strip() == "AB Einheitenumrechnung/ 2, 5; AB. S.2/4, 5"
    assert "Übungen zur Einheitenumrechnung" in entries[0]["content"]
    assert entries[0]["homework_done"] is False

    assert entries[1]["homework"].strip() == "S. 16"

    assert entries[2]["homework"] == ""
    assert "Besprechung der Hausaufgaben" in entries[2]["content"]


def test_course_summary_can_skip_entry_decryption() -> None:
    class SummaryResponse:
        text = """
        <html><body>
          <h1 data-book="42">Mathematik 10a</h1>
          <div id="attendanceTable">
            <table><tr><td>Anwesend</td><td>12 Stunden</td></tr></table>
          </div>
        </body></html>
        """

        def raise_for_status(self) -> None:
            return None

    class SummarySession:
        def get(self, *_args, **_kwargs):
            return SummaryResponse()

    class SummaryClient:
        logged_in = True
        cryptor = FakeCryptor()
        session = SummarySession()
        BASE_START_URL = "https://example.invalid"

    result = meinunterricht_get_course(
        SummaryClient(), "42", decrypt_attendance=False
    )

    assert result["success"] is True
    assert result["attendance_summary"] == {"Anwesend": "12 Stunden"}


def test_overview_includes_course_folders_without_activity_rows() -> None:
    class OverviewResponse:
        text = """
        <html><body>
          <table><tbody>
            <tr data-book="1">
              <td><a href="meinunterricht.php?a=sus_view&amp;id=1"><span class="name">Mathe</span></a></td>
            </tr>
          </tbody></table>
          <div class="course-folder">
            <a href="meinunterricht.php?a=sus_view&amp;id=2"><span class="name">Informatik</span></a>
          </div>
        </body></html>
        """

        def raise_for_status(self) -> None:
            return None

    class OverviewSession:
        def get(self, *_args, **_kwargs):
            return OverviewResponse()

    class OverviewClient:
        logged_in = True
        session = OverviewSession()
        BASE_START_URL = "https://example.invalid"

    result = meinunterricht_get_overview(OverviewClient())

    assert result["success"] is True
    assert result["course_count"] == 2
    assert {course["book_id"] for course in result["courses"]} == {"1", "2"}


def test_attendance_overview_combines_course_summaries(monkeypatch) -> None:
    class AttendanceClient:
        logged_in = True

    monkeypatch.setattr(
        mein_unterricht_api,
        "meinunterricht_get_overview",
        lambda _client, **_kwargs: {
            "success": True,
            "entries": [
                {"book_id": "1", "name": "Mathe", "teacher_short": "MW"},
                {"book_id": "1", "name": "Mathe"},
                {"book_id": "2", "name": "Deutsch"},
                {"book_id": "3", "name": "Physik"},
            ],
        },
    )

    details = {
        "1": {
            "success": True,
            "course_name": "Mathematik",
            "teacher_short": "MW",
            "attendance_summary": {"Anwesend": "12 Stunden", "Entschuldigt": "1"},
        },
        "2": {
            "success": True,
            "course_name": "Deutsch",
            "attendance_summary": {"anwesend": "8", "unentschuldigt": "2,5"},
        },
        "3": {"success": False, "error": "temporary failure"},
    }
    monkeypatch.setattr(
        mein_unterricht_api,
        "meinunterricht_get_course",
        lambda _client, course_id, decrypt_attendance=True: details[course_id],
    )

    result = meinunterricht_get_attendance_overview(AttendanceClient())

    assert result["success"] is True
    assert result["source"] == "schulportal"
    assert result["available"] is True
    assert result["totals"] == {
        "anwesend": 20,
        "entschuldigt": 1,
        "unentschuldigt": 2.5,
    }
    assert result["course_count"] == 3
    assert result["attendance_course_count"] == 2
    assert result["failed_course_count"] == 1
    assert result["courses"][0]["attendance_summary"] == {
        "anwesend": 12,
        "entschuldigt": 1,
    }


def test_attendance_overview_enumerates_course_folders_without_recent_entries(monkeypatch) -> None:
    class AttendanceClient:
        logged_in = True

    monkeypatch.setattr(
        mein_unterricht_api,
        "meinunterricht_get_overview",
        lambda _client, **_kwargs: {
            "success": True,
            "entries": [{"book_id": "1", "name": "Mathe"}],
            "courses": [
                {"book_id": "1", "name": "Mathe"},
                {"book_id": "2", "name": "Informatik"},
            ],
        },
    )
    monkeypatch.setattr(
        mein_unterricht_api,
        "meinunterricht_get_course",
        lambda _client, course_id, decrypt_attendance=True: {
            "success": True,
            "course_name": course_id,
            "attendance_summary": {"Anwesend": "1"},
        },
    )

    result = meinunterricht_get_attendance_overview(AttendanceClient())

    assert result["course_count"] == 2
    assert {course["course_id"] for course in result["courses"]} == {"1", "2"}


def test_attendance_overview_marks_unparseable_summaries_as_failed(monkeypatch) -> None:
    class AttendanceClient:
        logged_in = True

    monkeypatch.setattr(
        mein_unterricht_api,
        "meinunterricht_get_overview",
        lambda _client, **_kwargs: {
            "success": True,
            "courses": [{"book_id": "1", "name": "Mathe"}],
            "entries": [],
        },
    )
    monkeypatch.setattr(
        mein_unterricht_api,
        "meinunterricht_get_course",
        lambda _client, _course_id, decrypt_attendance=True: {
            "success": True,
            "attendance_summary": {"Anwesend": "nicht verfügbar"},
        },
    )

    result = meinunterricht_get_attendance_overview(AttendanceClient())

    assert result["success"] is True
    assert result["totals"] == {}
    assert result["courses"] == []
    assert result["failed_course_count"] == 1


def test_course_decrypts_summary_even_when_entry_decryption_is_disabled(monkeypatch):
    class SummaryCryptor:
        authenticated = False

        def __init__(self, session):
            pass

        def authenticate(self):
            self.authenticated = True
            return True

        def decrypt(self, value):
            assert self.authenticated
            return {
                'U2FsdGVkX1label': '<span>Anwesend</span><span class="hidden">ignored</span>',
                'U2FsdGVkX1count': '<strong>12</strong> Stunden',
            }[value]

    class SummarySession:
        def get(self, *_args, **_kwargs):
            # The key must be established before requesting encrypted cells.
            assert client.cryptor.authenticated
            response = FakeResponse()
            response.text = '''<div id="attendanceTable"><table><tr>
                <td><encoded>U2FsdGVkX1label</encoded></td>
                <td><encoded>U2FsdGVkX1count</encoded></td>
                </tr></table></div>'''
            return response

    monkeypatch.setattr(mein_unterricht_api, 'Cryptor', SummaryCryptor)
    client = FakeClient()
    client.cryptor = None
    client.session = SummarySession()
    result = meinunterricht_get_course(client, '42', decrypt_attendance=False)
    assert result['success'] is True
    assert result['attendance_summary'] == {'Anwesend': '12 Stunden'}


def test_attendance_counts_reject_ciphertext_and_preserve_zero():
    parse = mein_unterricht_api._parse_attendance_count
    assert parse('U2FsdGVkX1encrypted123') is None
    assert parse('error 2') is None
    assert parse('-1') is None
    assert parse(0) == 0
    assert parse('2,5 Stunden') == 2.5


def test_course_does_not_return_ciphertext_when_summary_decryption_fails():
    class BrokenCryptor:
        authenticated = True

        def decrypt(self, value):
            raise ValueError('Invalid encrypted data')

    class SummarySession:
        def get(self, *_args, **_kwargs):
            response = FakeResponse()
            response.text = '''<div id="attendanceTable"><table><tr>
                <td><encoded>U2FsdGVkX1label</encoded></td><td>2</td>
                </tr></table></div>'''
            return response

    client = FakeClient()
    client.cryptor = BrokenCryptor()
    client.session = SummarySession()
    result = meinunterricht_get_course(client, '42', decrypt_attendance=False)
    assert result['success'] is False
    assert 'attendance_summary' not in result


def test_attendance_overview_does_not_report_empty_course_as_failed(monkeypatch):
    monkeypatch.setattr(
        mein_unterricht_api, "meinunterricht_get_overview",
        lambda _client, **_kwargs: {"success": True, "courses": [{"book_id": "42"}]},
    )
    monkeypatch.setattr(
        mein_unterricht_api, "meinunterricht_get_course",
        lambda *_args, **_kwargs: {"success": True, "attendance_summary": {}},
    )
    result = meinunterricht_get_attendance_overview(FakeClient())
    assert result["success"] is True
    assert result["available"] is False
    assert result["course_count"] == 1
    assert result["failed_course_count"] == 0
    assert result["totals"] == {}


def _overview_client(pages):
    from types import SimpleNamespace

    calls = []

    def get(*args, **kwargs):
        calls.append(args)
        page = pages[min(len(calls) - 1, len(pages) - 1)]
        return SimpleNamespace(
            text=page,
            raise_for_status=lambda: None,
            url="https://start.schulportal.hessen.de/meinunterricht.php",
        )

    return SimpleNamespace(
        logged_in=True, session=SimpleNamespace(get=get),
        BASE_START_URL="https://start.schulportal.hessen.de",
    ), calls


def test_overview_recovers_from_transient_empty_page():
    client, calls = _overview_client([
        "<html><h1>Bitte warten</h1></html>",
        '<html><tr data-book="42"><td><span class="name">Mathe</span></td></tr></html>',
    ])
    result = meinunterricht_get_overview(client)
    assert len(calls) == 2
    assert result["success"] is True
    assert result["course_count"] == result["entry_count"] == 1


def test_overview_rejects_unrecognized_http_200_instead_of_empty_success():
    client, calls = _overview_client(["<html><h1>Service temporarily unavailable</h1></html>"])
    result = meinunterricht_get_overview(client)
    assert len(calls) == 2
    assert result["success"] is False
    assert "courses" not in result


def test_overview_accepts_confirmed_empty_course_table():
    client, calls = _overview_client([
        '<html><h1>mein Unterricht</h1><table id="aktuellTable"><tbody></tbody></table></html>',
    ])
    result = meinunterricht_get_overview(client)
    assert len(calls) == 2
    assert result["success"] is True
    assert result["courses"] == result["entries"] == []


def test_overview_retries_even_recognized_transient_empty_table():
    client, calls = _overview_client([
        '<html><h1>mein Unterricht</h1><table id="aktuellTable"></table></html>',
        '<html><a href="meinunterricht.php?a=sus_view&amp;id=42">Mathe</a></html>',
    ])
    result = meinunterricht_get_overview(client)
    assert len(calls) == 2
    assert result["course_count"] == 1


def test_overview_login_page_is_not_an_empty_course_list():
    client, calls = _overview_client([
        '<html><form><input name="user"><input type="password"></form></html>',
    ])
    result = meinunterricht_get_overview(client)
    assert len(calls) == 1
    assert result["success"] is False
    assert result["status_code"] == 401


def test_attendance_reads_overview_without_course_requests():
    class OverviewSession:
        calls = 0

        def get(self, url):
            self.calls += 1
            response = FakeResponse()
            response.text = """
            <div id="anwesend"><table>
              <thead><th>Kurs</th><th>Lehrkraft</th><th>Anwesend</th><th>Verspätet</th></thead>
              <tbody>
                <tr><td><a href="?a=sus_view&id=12">Mathe</a></td>
                  <td><span title="Frau Test">FT</span></td>
                  <td><encoded>example</encoded></td><td>1 (1x, insg. 5 min)</td></tr>
                <tr><td><a href="?a=sus_view&id=2">Sport</a></td>
                  <td></td><td>0</td><td></td></tr>
              </tbody>
            </table></div>"""
            return response

    class OverviewCryptor:
        def decrypt(self, value):
            assert value == "example"
            return '12<div class="hidden hidden_encoded">999</div>'

    client = FakeClient()
    client.session = OverviewSession()
    client.cryptor = OverviewCryptor()
    result = meinunterricht_get_attendance_overview(client)
    assert client.session.calls == 1
    assert result["totals"] == {"anwesend": 12, "verspätet": 1}
    assert result["courses"][0]["teacher_full"] == "Frau Test"
    assert result["courses"][1]["attendance_summary"] == {"anwesend": 0}
    assert "attendance_by_id" not in meinunterricht_get_overview(client)


def test_attendance_only_fetches_missing_or_unreadable_courses():
    calls = []

    class PartialSession:
        def get(self, url, params=None):
            response = FakeResponse()
            if params:
                calls.append(params["id"])
                response.text = """<div id="attendanceTable"><table>
                    <tr><td>Anwesend</td><td>3</td></tr></table></div>"""
            else:
                response.text = """
                <a href="?a=sus_view&id=3">Chemie</a>
                <div id="anwesend"><table>
                  <thead><tr><th>Kurs</th><th>Lehrkraft</th><th>Anwesend</th></tr></thead>
                  <tbody>
                    <tr><td><a href="?a=sus_view&id=1">Mathe</a></td><td></td><td>2</td></tr>
                    <tr><td><a href="?a=sus_view&id=2">Sport</a></td><td></td><td>?</td></tr>
                  </tbody>
                </table></div>"""
            return response

    client = FakeClient()
    client.session = PartialSession()
    result = meinunterricht_get_attendance_overview(client)
    assert sorted(calls) == ["2", "3"]
    assert result["totals"] == {"anwesend": 8}
    assert result["failed_course_count"] == 0


def test_history_parses_padded_portal_dates_and_periods():
    class Session:
        def get(self, *args, **kwargs):
            response = FakeResponse()
            response.text = """
            <table class="table-hover"><tr data-entry="12">
              <td> <a id="eintrag20261102"></a>02.11.2026
                <br/> <small> 1. - 2. Stunde </small></td>
              <td>Test</td>
            </tr></table>"""
            return response

    client = FakeClient()
    client.session = Session()
    row = meinunterricht_get_course(client, "42")["entries"][0]
    assert (row["date"], row["hours"]) == ("02.11.2026", "1. - 2. Stunde")


def test_history_distinguishes_lateness_and_missing_marks():
    from schulportal_hessen.applets.mein_unterricht.history import parse_history

    marks = ["nicht erfasst", "verspätet (7 min)", "Entschuldigt",
             "verletzt anwesend mit Entschuldigung", "ohne Sportsachen anwesend"]
    rows = [{"entry_id": str(i), "date": "02.11.2026", "hours": "3.–4. Stunde",
             "attendance": mark} for i, mark in enumerate(marks)]
    course = {"success": True, "entries": rows + rows}
    entries, partial = parse_history("42", course, {"entschuldigt": 2})
    assert not partial
    assert [(e["status"], e["hours"], e["minutes"]) for e in entries] == [
        ("late", 0, 7), ("excused", 2, None)
    ]
    assert entries[1]["date"] == "2026-11-02"
    assert parse_history("42", course, {"entschuldigt": 4})[1]
    rows[2]["hours"] = "?"
    entries, partial = parse_history("42", course, {})
    assert partial and entries[1]["hours"] is None
    rows[2]["attendance"] = "unknown"
    entries, partial = parse_history("42", course, {})
    assert partial and len(entries) == 1


def test_observed_attendance_variants_and_coverage():
    from schulportal_hessen.applets.mein_unterricht.history import needs_history, parse_history

    def parse(mark, summary):
        course = {"success": True, "entries": [
            {"date": "01.12.2026", "hours": "3. - 4. Stunde", "attendance": mark}
        ]}
        return parse_history("42", course, summary)

    for label in ["ohne arbeitsmittel anwesend", "ohne sportsachen teilnehmend",
                  "verletzt anwesend", "verletzt anwesend mit attest", "unbekannt"]:
        assert not needs_history({label: 2})
        assert parse(label, {label: 2}) == ([], False)

    for mark, label, status, missed in [
        ("Entschuldigt durch Attest", "entschuldigt durch attest", "certified", 2),
        ("Unentschuldbar (private)", "unentschuldbar", "unexcusable", 2),
        ("Beurlaubt (private)", "beurlaubt", "leave", 2),
        ("Andere schulische Veranstaltung (private (note))", "andere schulische veranstaltung", "event", 0),
        ("tlw. andere schulische Veranstaltung", "tlw. andere schulische veranstaltung", "partial_event", 0),
        ("Anwesenheitspflicht ausgesetzt (private)", "anwesenheitspflicht ausgesetzt", "suspended", 0),
    ]:
        entries, incomplete = parse(mark, {label: 2})
        assert not incomplete and "private" not in str(entries)
        assert (entries[0]["status"], entries[0]["hours"]) == (status, missed)

    for label, status in [("verspätet", "late"), ("schuldlos verspätet", "excused_late"), ("früher gehend", "early")]:
        mark = label + " (7 min)"
        entries, incomplete = parse(mark, {label: 2})
        assert not incomplete
        assert (entries[0]["status"], entries[0]["hours"], entries[0]["minutes"]) == (status, 0, 7)
        assert parse(mark, {label: 5})[1]
    assert parse("Verspätet ( min)", {"verspätet": 2})[0][0]["minutes"] is None

    for label, status in [("fehlend", "absent"), ("entschuldigt", "excused")]:
        for mark, period in [(f"{label} (1 h), dann anwesend", 3), (f"anwesend, dann {label} (1 h)", 4)]:
            entries, incomplete = parse(mark, {label: 1})
            assert not incomplete
            entry = entries[0]
            assert entry["period_start"] == entry["period_end"] == period
            assert entry["status"] == status and entry["hours"] == 1
        assert parse(f"{label} (3 h), dann anwesend", {}) == ([], True)


def test_one_late_arrival_in_a_double_lesson_covers_two_periods():
    from schulportal_hessen.applets.mein_unterricht.history import parse_history

    summary = mein_unterricht_api.normalize_attendance_summary(
        {"Verspätet": "2 (1x, insg. 5 min)"}
    )
    course = {"success": True, "entries": [{
        "date": "02.11.2026", "hours": "3. - 4. Stunde", "attendance": "Verspätet (5 min)"
    }]}
    entries, incomplete = parse_history("42", course, summary)
    assert not incomplete
    assert len(entries) == 1
    assert entries[0]["hours"] == 0
    assert entries[0]["minutes"] == 5
    course["entries"][0]["hours"] = "3. Stunde"
    assert parse_history("42", course, summary)[1]

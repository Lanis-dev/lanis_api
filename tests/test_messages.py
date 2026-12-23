from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from schulportal_hessen.applets.nachrichten.api import (
    _extract_users,
    _normalize_recipient,
    nachrichten_reply_message,
    nachrichten_send_message,
)


def test_extract_users_supports_sph_recipient_items_payload() -> None:
    users = [{"id": "l-123", "text": "Mustermann, Erika", "type": "usr"}]

    assert _extract_users({"items": users, "total_count": 1}) == users


def test_normalize_recipient_matches_public_api_contract() -> None:
    assert _normalize_recipient(
        {"id": "l-123", "text": "Mustermann, Erika", "type": "usr"}
    ) == {
        "id": "l-123",
        "name": "Mustermann, Erika",
        "username": "",
        "type": "usr",
    }


def test_header_recipient_labels_are_structured_and_bounded():
    from schulportal_hessen.applets.nachrichten.api import _structured_recipients

    conversation = {
        'Empfaenger': ''.join(f'<span class="label label-info"><i></i>User {i}</span>' for i in range(1300)),
        'WeitereEmpfaenger': '<span class="label">Alle Lernenden (SuS)</span>',
    }
    _structured_recipients(conversation, limit=100)
    assert len(conversation['Empfaenger']) == 100
    assert conversation['EmpfaengerTotal'] == 1300
    assert conversation['WeitereEmpfaenger'] == [{'name': 'Alle Lernenden (SuS)'}]


def _send(payload, *, reply=False, status_code=200):
    response = Mock(status_code=status_code)
    response.json.return_value = payload
    client = SimpleNamespace(
        logged_in=True,
        cryptor=Mock(),
        session=Mock(),
        BASE_START_URL="https://example.test",
    )
    client.session.post.return_value = response
    if reply:
        result = nachrichten_reply_message(client, "thread-id", "Reply")
    else:
        result = nachrichten_send_message(
            client, {"recipients": ["l-123"], "subject": "Test", "body": "Hello"}
        )
    client.session.post.assert_called_once()
    return result


@pytest.mark.parametrize(
    "payload",
    [
        {"status": 200, "data": "thread-id"},
        {"back": True, "id": "thread-id"},
    ],
)
def test_new_message_returns_conversation_id(payload):
    assert _send(payload) == {"success": True, "message_id": "thread-id"}


@pytest.mark.parametrize("payload", [{"status": 200, "data": None}, {"back": True}])
def test_reply_accepts_acknowledgement_without_id(payload):
    assert _send(payload, reply=True) == {"success": True, "details": payload}


@pytest.mark.parametrize("reply", [False, True])
@pytest.mark.parametrize(
    "status_code,payload",
    [
        (422, {"status": 422, "detail": "Invalid message"}),
        (500, {"status": 200, "data": "thread-id"}),
        (200, {"status": 422, "data": "thread-id"}),
        (200, {"back": False}),
        (200, {}),
        (200, None),
    ],
)
def test_message_failures_are_not_acknowledged(reply, status_code, payload):
    result = _send(payload, reply=reply, status_code=status_code)
    assert result["success"] is False
    assert result["details"] == payload


def test_new_message_requires_id_in_current_response():
    assert _send({"status": 200, "data": None})["success"] is False

"""Daytime message and Vertretungsplan polling with Web Push delivery."""

from __future__ import annotations

from api.observability import observe

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import threading
import time as wall_time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from datetime import datetime, time, timedelta
from html import unescape
from typing import Any, Awaitable, Callable, Dict, List, Tuple
from urllib.parse import quote, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

import aiosqlite
import requests
from fastapi.concurrency import run_in_threadpool

from . import mcp_events
from .android_push import (
    AndroidPushError,
    android_push_configured,
    is_android_subscription,
    send_android_push,
)
from .auth_db import (
    delete_push_subscription,
    get_enabled_notification_users,
    get_message_notification_state,
    get_push_subscriptions,
    get_vertretungsplan_notification_state,
    save_message_notification_state,
    save_vertretungsplan_notification_state,
)

from .dashboard_notifications import dsb_plan_items
from .timetable_substitutions import class_tokens
from .message_read_state import overlay_headers

logger = logging.getLogger("message_notifications")

MAX_PUSH_SUBSCRIPTIONS = 10
_PUSH_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="webpush")
_PUSH_SLOTS = threading.BoundedSemaphore(4)
_PUSH_USERS: set[str] = set()
_PUSH_ADMISSION_LOCK = threading.Lock()

SCHEDULER_TICK_SECONDS = 60
MAX_CONCURRENT_USER_POLLS = 4
DSB_POLL_INTERVAL_MINUTES = 5
NOTIFICATION_POLL_TIMEZONE = ZoneInfo("Europe/Berlin")
NOTIFICATION_POLL_START = time(7)
NOTIFICATION_POLL_END = time(21)
NOTIFICATION_POLL_INTERVAL_MINUTES = 15

DSB_POLL_START = time(7)
DSB_POLL_END = time(16)
DsbPlanObservation = Tuple[float, Dict[str, Any] | None]
DsbPlanLoader = Callable[[str], Awaitable[DsbPlanObservation]]
PERMANENT_PUSH_STATUS_CODES = frozenset({404, 410})
MESSAGE_PUSH_TTL_SECONDS = 24 * 60 * 60
PLAN_PUSH_TTL_SECONDS = 60 * 60
TEST_PUSH_TTL_SECONDS = 10 * 60
TRUSTED_PUSH_ENDPOINT_HOSTS = frozenset(
    {
        "fcm.googleapis.com",
        "android.googleapis.com",
        "notify.windows.com",
        "push.services.mozilla.com",
        "updates.push.services.mozilla.com",
        "web.push.apple.com",
    }
)
TRUSTED_PUSH_ENDPOINT_SUFFIXES = (".notify.windows.com",)


def _plain_text(value: Any) -> str:
    text = "" if value is None else str(value)
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]*>", " ", text))).strip()


def _message_id(message: Dict[str, Any]) -> str:
    for key in ("id", "Uniquid", "uniqid", "Id"):
        value = message.get(key)
        if value is not None and str(value).strip():
            return str(value)
    return ""


def _message_signature(message: Dict[str, Any]) -> str:
    activity = {
        "date": message.get("date") or message.get("Datum"),
        "last_message_id": message.get("last_message_id") or message.get("lastMessageId"),
        "message_id": message.get("Id") or message.get("message_id"),
        "sender": message.get("sender") or message.get("Sender"),
        "subject": message.get("subject") or message.get("Betreff"),
        "unread": _is_unread_conversation(message),
    }
    return json.dumps(activity, ensure_ascii=False, sort_keys=True, default=str)


def build_message_snapshot(
    conversations: List[Dict[str, Any]],
) -> Tuple[Dict[str, str], Dict[str, Dict[str, str]]]:
    """Build stable change markers and display details from header data."""
    snapshot: Dict[str, str] = {}
    details: Dict[str, Dict[str, str]] = {}
    for conversation in conversations:
        conversation_id = _message_id(conversation)
        if not conversation_id:
            continue
        snapshot[conversation_id] = _message_signature(conversation)
        details[conversation_id] = {
            "subject": _plain_text(
                conversation.get("subject") or conversation.get("Betreff") or "Neue Nachricht"
            ),
            "sender": _plain_text(
                conversation.get("sender")
                or conversation.get("SenderName")
                or conversation.get("Sender")
                or "Unbekannter Absender"
            ),
        }
    return snapshot, details


def _observe_fetch(fetch, *args):
    return wall_time.time(), fetch(*args)


def _normalized_class(value: Any) -> str:
    return re.sub(r"\s+", "", _plain_text(value)).casefold()


def _class_values(value: Any) -> List[str]:
    text = _plain_text(value)
    if not text:
        return []
    text = re.sub(r"\b([EeQq])\s+(?=\d)", r"\1", text)
    text = re.sub(r"\b(\d{1,2})\s+([A-Za-z])\b", r"\1\2", text)
    return [part.strip() for part in re.split(r"[,;/|\s]+", text) if part.strip()]


def _entry_classes(entry: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for key in ("klasse", "klasse_alt", "Klasse", "Klasse_alt"):
        for class_name in _class_values(entry.get(key)):
            if class_name not in values:
                values.append(class_name)
    return values


def _entry_matches_classes(entry: Dict[str, Any], selected_classes: List[str]) -> bool:
    selected = class_tokens(",".join(_plain_text(value) for value in selected_classes))
    return bool(selected & class_tokens(",".join(_entry_classes(entry))))


def _vertretungsplan_entry_signature(entry: Dict[str, Any], day: Dict[str, Any]) -> str:
    values = {
        "date": entry.get("tag_en") or entry.get("tag") or day.get("date"),
        "period": entry.get("stunde"),
        "class": entry.get("klasse"),
        "previous_class": entry.get("klasse_alt"),
        "subject": entry.get("fach"),
        "previous_subject": entry.get("fach_alt"),
        "kind": entry.get("art"),
        "teacher": entry.get("lehrer"),
        "substitute": entry.get("vertreter"),
        "room": entry.get("raum"),
        "previous_room": entry.get("raum_alt"),
        "note": entry.get("hinweis"),
        "note_2": entry.get("hinweis2"),
        "group": entry.get("lerngruppe"),
    }
    return json.dumps(values, ensure_ascii=False, sort_keys=True, default=str)


def build_vertretungsplan_snapshot(
    result: Dict[str, Any], preferences: Dict[str, Any], own_class: str = ""
) -> Tuple[Dict[str, str], Dict[str, Dict[str, str]]]:
    """Build stable markers for the entries selected by the user's class scope."""
    mode = str(preferences.get("vertretungsplan_class_mode") or "own")
    if mode == "own":
        selected_classes = [own_class] if own_class else []
    else:
        raw_classes = preferences.get("vertretungsplan_classes") or []
        selected_classes = raw_classes if isinstance(raw_classes, list) else []

    snapshot: Dict[str, str] = {}
    details: Dict[str, Dict[str, str]] = {}
    for day in result.get("days") or []:
        if not isinstance(day, dict):
            continue
        for entry in day.get("substitutions") or []:
            if not isinstance(entry, dict):
                continue
            if mode != "all" and not _entry_matches_classes(entry, selected_classes):
                continue
            signature = _vertretungsplan_entry_signature(entry, day)
            entry_id = hashlib.sha256(signature.encode("utf-8")).hexdigest()
            snapshot[entry_id] = signature
            details[entry_id] = {
                "date": _plain_text(
                    entry.get("tag") or entry.get("tag_en") or day.get("date") or ""
                ),
                "period": _plain_text(entry.get("stunde") or ""),
                "class": _plain_text(entry.get("klasse") or entry.get("klasse_alt") or ""),
                "subject": _plain_text(entry.get("fach") or entry.get("fach_alt") or ""),
                "kind": _plain_text(entry.get("art") or entry.get("hinweis") or "Änderung"),
            }
    return snapshot, details


def _vertretungsplan_scope(
    preferences: Dict[str, Any], own_class: str = ""
) -> Dict[str, Any]:
    """Return the normalized effective class scope used for a poll."""
    mode = str(preferences.get("vertretungsplan_class_mode") or "own")
    if mode == "own":
        classes = [own_class] if own_class else []
    elif mode == "selected":
        raw_classes = preferences.get("vertretungsplan_classes") or []
        classes = raw_classes if isinstance(raw_classes, list) else []
    else:
        mode = "all"
        classes = []
    return {
        "mode": mode,
        "classes": sorted(
            {_normalized_class(value) for value in classes if _plain_text(value)}
        ),
    }


def vertretungsplan_notification_options(
    profile_result: Dict[str, Any], plan_result: Dict[str, Any]
) -> Dict[str, Any]:
    """Return the user's class and every class currently visible in the plan."""
    profile = profile_result.get("data") if profile_result.get("success") else {}
    profile = profile if isinstance(profile, dict) else {}
    own_class = _plain_text(
        profile.get("klasse") or profile.get("class") or profile.get("Klasse") or ""
    )
    classes: set[str] = set()
    for day in plan_result.get("days") or []:
        if not isinstance(day, dict):
            continue
        for entry in day.get("substitutions") or []:
            if isinstance(entry, dict):
                classes.update(_entry_classes(entry))
    if own_class:
        classes.add(own_class)
    return {
        "own_class": own_class,
        "available_classes": sorted(classes, key=lambda value: value.casefold()),
    }


def _decode_push_key(value: Any, expected_length: int) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        padding = "=" * (-len(value) % 4)
        decoded = base64.b64decode(
            value + padding,
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, TypeError, ValueError):
        return None
    return decoded if len(decoded) == expected_length else None


def is_valid_push_subscription(subscription: Dict[str, Any]) -> bool:
    """Validate the key sizes emitted by the browser Push API."""
    keys = subscription.get("keys") if isinstance(subscription, dict) else None
    if not isinstance(keys, dict):
        return False
    return bool(
        _decode_push_key(keys.get("p256dh"), 65)
        and _decode_push_key(keys.get("auth"), 16)
    )


def validate_notification_preferences(preferences: Dict[str, Any]) -> None:
    """Validate notification categories and class filters."""
    if (
        preferences.get("enabled")
        and not preferences.get("messages_enabled")
        and not preferences.get("vertretungsplan_enabled")
    ):
        raise ValueError("At least one notification category must be enabled")

    class_mode = str(preferences.get("vertretungsplan_class_mode", "own"))
    if class_mode not in {"own", "selected", "all"}:
        raise ValueError("vertretungsplan_class_mode must be own, selected, or all")
    classes = preferences.get("vertretungsplan_classes", [])
    if not isinstance(classes, list) or any(not isinstance(value, str) for value in classes):
        raise ValueError("vertretungsplan_classes must be a list of class names")
    if len(classes) > 200 or any(len(value.strip()) > 100 for value in classes):
        raise ValueError("vertretungsplan_classes contains too many or overly long values")
    if (
        preferences.get("vertretungsplan_enabled")
        and class_mode == "selected"
        and not any(value.strip() for value in classes)
    ):
        raise ValueError("At least one class is required for selected class mode")


def _notification_local_time(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(NOTIFICATION_POLL_TIMEZONE)
    return now.astimezone(NOTIFICATION_POLL_TIMEZONE)


def is_notification_window_open(now: datetime | None = None) -> bool:
    """Return whether the server-wide Schulportal polling window is open."""
    return NOTIFICATION_POLL_START <= _notification_local_time(now).time() < NOTIFICATION_POLL_END


def _dsb_poll_slot(now: datetime | None = None) -> datetime | None:
    berlin = ZoneInfo("Europe/Berlin")
    local_now = datetime.now(berlin) if now is None else now.astimezone(berlin)
    if not DSB_POLL_START <= local_now.time() < DSB_POLL_END:
        return None
    return local_now.replace(
        minute=local_now.minute - local_now.minute % DSB_POLL_INTERVAL_MINUTES,
        second=0,
        microsecond=0,
    )


def _is_due(state: Dict[str, Any] | None, interval_minutes: int, now: datetime, *, mcp_only=False) -> bool:
    state = state or {}
    timestamp = state.get("mcp_checked_at") if mcp_only else None
    timestamp = timestamp or state.get("checked_at")
    if not timestamp:
        return True
    try:
        checked_at = datetime.fromisoformat(str(timestamp))
    except ValueError:
        return True
    if checked_at.tzinfo is None:
        checked_at = checked_at.astimezone()
    return now - checked_at.astimezone(now.tzinfo) >= timedelta(minutes=interval_minutes)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "ja"}
    return bool(value)


def _is_unread_conversation(conversation: Dict[str, Any]) -> bool:
    for key in ("unread", "is_unread", "isUnread"):
        if key in conversation:
            return _as_bool(conversation[key])
    for key in ("read", "is_read", "isRead"):
        if key in conversation:
            return not _as_bool(conversation[key])
    return False


def _get_pending_deliveries(
    state: Dict[str, Any] | None, endpoints: set[str]
) -> Dict[str, List[Dict[str, Any]]]:
    raw_pending = state.get("pending_deliveries") if isinstance(state, dict) else None
    if not isinstance(raw_pending, dict):
        return {}

    pending: Dict[str, List[Dict[str, Any]]] = {}
    # Subscriptions stored before endpoint canonicalization can still have a
    # queued retry under their former spelling. Keep that retry deliverable.
    normalized_pending = {}
    for endpoint, queued in raw_pending.items():
        try:
            canonical = endpoint if endpoint in endpoints else normalize_push_endpoint(endpoint)
        except ValueError:
            continue
        normalized_pending[canonical] = queued
    for endpoint in endpoints:
        queued = normalized_pending.get(endpoint)
        if isinstance(queued, dict):
            queued = [queued]
        if not isinstance(queued, list):
            continue
        valid_payloads = [payload.copy() for payload in queued if isinstance(payload, dict)]
        if valid_payloads:
            # A notification is a hint; retain only the newest retry so an old
            # failing push cannot block newer activity for that device.
            pending[endpoint] = valid_payloads[-1:]
    return pending


def _set_poll_time(state: Dict[str, Any], timestamp: str, *, mcp_only: bool) -> None:
    # Older workers read checked_at as the last push poll, including after rollback.
    if mcp_only:
        state["mcp_checked_at"] = timestamp
    else:
        state["checked_at"] = timestamp
        state.pop("mcp_checked_at", None)


async def _record_poll_attempt(
    user_id: str, previous_state: Dict[str, Any] | None, checked_at: datetime, *, mcp_only=False
) -> None:
    state = dict(previous_state) if isinstance(previous_state, dict) else {}
    _set_poll_time(state, checked_at.isoformat(), mcp_only=mcp_only)
    try:
        await save_message_notification_state(user_id, state)
    except Exception as error:
        logger.warning("Failed to record notification poll attempt for %s: %s", user_id, error)


def _is_permanent_push_failure(error: Exception) -> bool:
    response = getattr(error, "response", None)
    status_code = getattr(response, "status_code", None)
    if status_code in PERMANENT_PUSH_STATUS_CODES:
        return True
    # Local signing/configuration errors are not evidence that a browser's
    # subscription expired. In particular a bad VAPID key must not erase devices.
    return False


def _apply_preview_preference(
    pending_deliveries: Dict[str, List[Dict[str, Any]]], show_preview: bool
) -> None:
    if show_preview:
        return
    for queued in pending_deliveries.values():
        for payload in queued:
            payload["body"] = "Du hast neue Nachrichten."


def push_configured() -> bool:
    return all(
        os.getenv(name, "").strip()
        for name in ("VAPID_PUBLIC_KEY", "VAPID_PRIVATE_KEY", "VAPID_SUBJECT")
    )


def is_trusted_push_endpoint(endpoint: str) -> bool:
    """Allow only HTTPS endpoints exposed by known browser push services."""
    try:
        if not isinstance(endpoint, str) or len(endpoint) > 4096 or "#" in endpoint or "\\" in endpoint or any(ord(c) <= 32 for c in endpoint):
            return False
        parsed = urlsplit(endpoint)
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError):
        return False

    if (
        parsed.scheme.lower() != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
    ):
        return False

    normalized_hostname = hostname.rstrip(".").lower()
    return normalized_hostname in TRUSTED_PUSH_ENDPOINT_HOSTS or any(
        normalized_hostname.endswith(suffix)
        for suffix in TRUSTED_PUSH_ENDPOINT_SUFFIXES
    )


def normalize_push_endpoint(endpoint: str) -> str:
    if not is_trusted_push_endpoint(endpoint):
        raise ValueError("Invalid Web Push endpoint")
    parsed = urlsplit(endpoint)
    canonical = urlunsplit(("https", parsed.hostname.rstrip(".").lower(), parsed.path or "/", parsed.query, ""))
    # Requests removes literal dot segments before decoding unreserved escapes.
    # Reach a fixed point so encoded dots and their wire form share one key.
    for _ in range(3):
        prepared = requests.Request("GET", canonical).prepare().url
        if prepared == canonical:
            return canonical
        canonical = prepared
    raise ValueError("Push endpoint has no stable canonical form")


def _release_push_slot(user_id):
    with _PUSH_ADMISSION_LOCK:
        _PUSH_USERS.remove(user_id)
        _PUSH_SLOTS.release()


def _send_push_reserved(subscription, payload, user_id):
    try:
        sender = send_android_push if is_android_subscription(subscription) else _send_push_sync
        return sender(subscription, payload)
    finally:
        _release_push_slot(user_id)


async def _dispatch_push(subscription, payload, *, user_id):
    # Admit at most four deliveries across all users/requests. Excess work is
    # retried by the scheduler instead of queueing on the API's worker pool.
    with _PUSH_ADMISSION_LOCK:
        if user_id in _PUSH_USERS or not _PUSH_SLOTS.acquire(blocking=False):
            raise RuntimeError("Push delivery capacity reached")
        _PUSH_USERS.add(user_id)
    try:
        future = asyncio.get_running_loop().run_in_executor(
            _PUSH_EXECUTOR, _send_push_reserved, subscription, payload, user_id
        )
    except BaseException:
        _release_push_slot(user_id)
        raise
    return await asyncio.shield(future)


@observe("api.message_notifications._send_push_sync")
def _send_push_sync(subscription: Dict[str, Any], payload: Dict[str, Any]) -> None:
    try:
        from pywebpush import webpush
    except ImportError as error:
        raise RuntimeError(
            "pywebpush is not installed; install the API requirements to enable push notifications"
        ) from error

    tag = str(payload.get("tag", ""))
    # A push service accepting a message does not mean the device is online.
    # pywebpush defaults to TTL=0, which silently discards offline deliveries.
    ttl = MESSAGE_PUSH_TTL_SECONDS
    if tag.startswith("lanis-vertretungsplan-"):
        ttl = PLAN_PUSH_TTL_SECONDS
    elif tag == "lanis-notification-test":
        ttl = TEST_PUSH_TTL_SECONDS
    webpush(
        subscription_info=subscription,
        data=json.dumps(payload, ensure_ascii=False),
        vapid_private_key=os.environ["VAPID_PRIVATE_KEY"],
        vapid_claims={"sub": os.environ["VAPID_SUBJECT"]},
        timeout=10,
        ttl=ttl,
    )


@observe("api.message_notifications._send_push_payloads")
async def _send_push_payloads(
    user_id: str,
    deliveries: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]],
    *, state: Dict[str, Any] | None = None,
) -> Dict[str, str]:
    """Send one queued payload per device and report each device's outcome."""
    if not deliveries:
        return {}

    statuses: Dict[str, str] = {}
    trusted_deliveries: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]] = {}
    canonical_endpoints = set()
    for endpoint, delivery in deliveries.items():
        if not is_android_subscription(delivery[0]) and not is_trusted_push_endpoint(endpoint):
            logger.warning("Dropping untrusted stored push endpoint for %s: %s", user_id, endpoint)
            await _remove_push_subscription(user_id, endpoint)
            statuses[endpoint] = "gone"
            continue
        normalized = endpoint if is_android_subscription(delivery[0]) else normalize_push_endpoint(endpoint)
        if normalized in canonical_endpoints:
            statuses[endpoint] = "retry"
            continue
        canonical_endpoints.add(normalized)
        trusted_deliveries[endpoint] = delivery

    if not trusted_deliveries:
        return statuses
    # Grandfather existing devices above the registration limit. Rotate the
    # bounded batch on every poll, including polls with newly changed content.
    endpoints = list(trusted_deliveries)
    state = state if state is not None else {}
    try:
        offset = int(state.get("push_cursor", 0)) % len(endpoints)
    except (TypeError, ValueError):
        offset = 0
    state["push_cursor"] = offset + 1
    ordered = endpoints[offset:] + endpoints[:offset]
    selected = set(ordered[:MAX_PUSH_SUBSCRIPTIONS])
    statuses.update({endpoint: "retry" for endpoint in endpoints if endpoint not in selected})
    trusted_deliveries = {endpoint: trusted_deliveries[endpoint] for endpoint in ordered if endpoint in selected}
    ready = {}
    for endpoint, delivery in trusted_deliveries.items():
        configured = android_push_configured() if is_android_subscription(delivery[0]) else push_configured()
        if configured:
            ready[endpoint] = delivery
        else:
            statuses[endpoint] = "retry"
    trusted_deliveries = ready

    # Attempt a user's bounded batch sequentially so its own device deliveries
    # do not compete for the single per-user slot. Other users retain capacity.
    results = []
    for subscription, payload in trusted_deliveries.values():
        try:
            results.append(await _dispatch_push(subscription, payload, user_id=user_id))
        except Exception as error:
            results.append(error)
    for (endpoint, (_subscription, _payload)), result in zip(trusted_deliveries.items(), results):
        if isinstance(result, asyncio.CancelledError):
            raise result
        if not isinstance(result, Exception):
            statuses[endpoint] = "delivered"
            continue

        if ((isinstance(result, AndroidPushError) and result.permanent)
                or (not is_android_subscription(_subscription) and _is_permanent_push_failure(result))):
            await _remove_push_subscription(user_id, endpoint)
            statuses[endpoint] = "gone"
            continue

        statuses[endpoint] = "retry"
        logger.warning("Push notification failed for %s: %s", user_id, result)
    return statuses


async def _remove_push_subscription(user_id: str, endpoint: str) -> None:
    try:
        await delete_push_subscription(user_id, endpoint)
    except Exception as error:
        logger.warning(
            "Failed to remove stale push subscription %s for %s: %s",
            endpoint,
            user_id,
            error,
        )


async def _send_push_to_subscriptions(
    user_id: str,
    subscriptions: List[Dict[str, Any]],
    payload: Dict[str, Any],
) -> Dict[str, str]:
    """Send the same payload to each device and report per-device outcomes."""
    deliveries = {
        subscription["endpoint"]: (subscription, payload)
        for subscription in subscriptions
    }
    return await _send_push_payloads(user_id, deliveries)


async def send_test_push_notification(user_id: str) -> bool:
    """Send a user-triggered test notification to all registered devices."""
    subscriptions = await get_push_subscriptions(user_id)
    if not subscriptions:
        return False
    statuses = await _send_push_to_subscriptions(
        user_id,
        subscriptions,
        {
            "title": "Lanis-Benachrichtigungen funktionieren",
            "body": "Dies ist eine Testbenachrichtigung.",
            "url": "/settings",
            "tag": "lanis-notification-test",
        },
    )
    return any(status == "delivered" for status in statuses.values())


async def _invalidate_poll_cache(invalidate_cache, user_id, *endpoints):
    """Leave MCP checkpoints untouched on failure so a later poll can retry."""
    if invalidate_cache is None:
        return True
    success = True
    for endpoint in endpoints:
        try:
            await invalidate_cache(user_id, endpoint)
        except Exception as error:
            logger.warning("Notification cache invalidation failed for %s (%s): %s", user_id, endpoint, error)
            success = False
    return success


@observe("api.message_notifications.check_user_messages")
async def check_user_messages(
    user: Dict[str, Any],
    get_client: Callable[[str], Awaitable[Any]],
    now: datetime | None = None,
    invalidate_cache: Callable[[str, str], Awaitable[None]] | None = None,
    get_preferences: Callable[[str], Awaitable[Dict[str, Any]]] | None = None,
) -> bool:
    """Poll one configured user and notify on new or changed conversations."""
    user_id = str(user["user_id"])
    if (
        not user.get("enabled")
        or not user.get("messages_enabled", True)
        or not is_notification_window_open(now)
    ):
        return False

    local_now = _notification_local_time(now)
    previous_state = await get_message_notification_state(user_id)
    if not _is_due(previous_state, NOTIFICATION_POLL_INTERVAL_MINUTES, local_now, mcp_only=user.get("mcp_only")):
        return False

    subscriptions = await get_push_subscriptions(user_id)
    if not subscriptions and previous_state and previous_state.get("pending_deliveries"):
        previous_state.pop("pending_deliveries")
        await save_message_notification_state(user_id, previous_state)
    if not subscriptions and (
        mcp_events.MESSAGE not in user.get("mcp_events", ())
        or not await mcp_events.poll_allowed(user_id, mcp_events.MESSAGE)
    ):
        return False

    try:
        session_data = await get_client(user_id)
        client = getattr(session_data, "client", session_data)
        if not subscriptions:
            from .agent_mcp import TOOL_MODULES, native_modules

            if TOOL_MODULES["lanis_messages"] not in await native_modules(user_id, client):
                await _record_poll_attempt(user_id, previous_state, local_now, mcp_only=True)
                return False
        started_at, result = await run_in_threadpool(_observe_fetch, client.nachrichten_get_headers, "All", 0)
        # Only the existing push path may advance account-wide read overrides.
        result = await overlay_headers(user_id, result, persist=bool(subscriptions))
    except Exception as error:
        logger.warning("Message notification poll failed for %s: %s", user_id, error)
        await _record_poll_attempt(user_id, previous_state, local_now, mcp_only=not subscriptions)
        return False

    if not result.get("success"):
        logger.warning(
            "Message notification poll returned an error for %s: %s",
            user_id,
            result.get("error"),
        )
        await _record_poll_attempt(user_id, previous_state, local_now, mcp_only=not subscriptions)
        return False

    current_user = user
    if get_preferences:
        try:
            current_user = {**user, **(await get_preferences(user_id))}
        except Exception as error:
            logger.warning("Message notification preferences read failed for %s: %s", user_id, error)
            await _record_poll_attempt(user_id, previous_state, local_now, mcp_only=not subscriptions)
            return False
        if (
            not current_user.get("enabled")
            or not current_user.get("messages_enabled", True)
            or not is_notification_window_open(now)
        ):
            return False
        previous_state = await get_message_notification_state(user_id)

    conversations = result.get("conversations") or []
    current_snapshot, details = build_message_snapshot(conversations)
    has_baseline = isinstance(previous_state, dict) and "conversations" in previous_state
    previous_snapshot = (previous_state or {}).get("conversations") or {}
    if not isinstance(previous_snapshot, dict):
        previous_snapshot = {}
    unread_ids = {
        conversation_id
        for conversation in conversations
        if isinstance(conversation, dict)
        and _is_unread_conversation(conversation)
        and (conversation_id := _message_id(conversation))
    }
    changed_ids = [
        conversation_id
        for conversation_id, signature in current_snapshot.items()
        if (
            has_baseline
            and conversation_id in unread_ids
            and previous_snapshot.get(conversation_id) != signature
        )
    ]

    async def invalidate_headers():
        # MCP announces header activity. Read-only clients can still use the
        # last opened bodies without acknowledging a new message.
        return await _invalidate_poll_cache(invalidate_cache, user_id, "/nachrichten/headers")

    push_changed = subscriptions and changed_ids
    cache_ready = not push_changed or await _invalidate_poll_cache(
        invalidate_cache, user_id, "/nachrichten/headers", "/nachrichten/conversation"
    )
    if cache_ready and mcp_events.enabled():
        try:
            await mcp_events.record_poll(
                user_id, mcp_events.MESSAGE, "messages",
                {item: hashlib.sha256(revision.encode()).hexdigest()
                 for item, revision in current_snapshot.items()},
                started_at=started_at, eligible=unread_ids,
                before_enqueue=None if push_changed else invalidate_headers,
            )
        except aiosqlite.Error:
            logger.error("MCP message event recording failed")

    if not subscriptions:
        # Keep the shared polling cadence without consuming the push baseline.
        await _record_poll_attempt(user_id, previous_state, local_now, mcp_only=not subscriptions)
        return False

    subscriptions_by_endpoint = {
        subscription["endpoint"]: subscription
        for subscription in subscriptions
        if subscription.get("endpoint")
    }
    pending_deliveries = _get_pending_deliveries(
        previous_state, set(subscriptions_by_endpoint)
    )
    _apply_preview_preference(
        pending_deliveries, bool(current_user.get("show_preview", True))
    )

    if changed_ids:
        first = details[changed_ids[0]]
        if current_user.get("show_preview", True):
            body = f"{first['sender']}: {first['subject']}"
        else:
            body = "Du hast neue Nachrichten."
        if len(changed_ids) > 1:
            body = f"{len(changed_ids)} neue Nachrichten"
        payload = {
            "title": "Neue Nachricht in Lanis" if len(changed_ids) == 1 else "Neue Nachrichten in Lanis",
            "body": body,
            "url": f"/messages?conversation={quote(changed_ids[0])}",
            "tag": f"lanis-messages-{changed_ids[0]}",
        }
        for endpoint in subscriptions_by_endpoint:
            pending_deliveries[endpoint] = [payload]

    deliveries = {
        endpoint: (subscriptions_by_endpoint[endpoint], queued[-1])
        for endpoint, queued in pending_deliveries.items()
        if queued
    }
    dispatch_state = dict(previous_state or {})
    statuses = await _send_push_payloads(user_id, deliveries, state=dispatch_state) if deliveries else {}
    for endpoint, status in statuses.items():
        if status in {"delivered", "gone"} and endpoint in pending_deliveries:
            pending_deliveries.pop(endpoint)

    next_state: Dict[str, Any] = {
        "checked_at": local_now.isoformat(),
        "conversations": current_snapshot,
        "push_cursor": dispatch_state.get("push_cursor", 0),
    }
    if pending_deliveries:
        next_state["pending_deliveries"] = pending_deliveries
    await save_message_notification_state(
        user_id,
        next_state,
    )
    return bool(changed_ids)


async def _deliver_plan_updates(
    user_id: str,
    previous_state: Dict[str, Any],
    scope: Dict[str, Any],
    snapshot: Dict[str, str],
    summaries: Dict[str, str],
    subscriptions: List[Dict[str, Any]],
    *,
    dsb: bool = False,
    event_poll_started: float | None = None,
    invalidate_cache: Callable[[str, str], Awaitable[None]] | None = None,
) -> Tuple[Dict[str, Any], bool]:
    previous_entries = previous_state.get("entries")
    scope_matches = previous_state.get("scope") == scope
    new_ids = []
    if scope_matches and isinstance(previous_entries, dict):
        new_ids = [entry_id for entry_id in snapshot if entry_id not in previous_entries]

    # The DSB loader refreshes its school-wide cache during the fetch.
    async def invalidate_plan():
        return await _invalidate_poll_cache(invalidate_cache, user_id, "/vertretungsplan")

    push_changed = not dsb and subscriptions and new_ids
    cache_ready = not push_changed or await invalidate_plan()
    if cache_ready and event_poll_started is not None and mcp_events.enabled():
        source = "dsb" if dsb else "native"
        try:
            await mcp_events.record_poll(
                user_id, mcp_events.TIMETABLE, source,
                {hashlib.sha256(f"{source}:{item}".encode()).hexdigest(): item
                 for item in snapshot},
                started_at=event_poll_started,
                before_enqueue=None if dsb or push_changed else invalidate_plan,
                scope=hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest(),
            )
        except aiosqlite.Error:
            logger.error("MCP substitution event recording failed")

    if not subscriptions:
        return previous_state, False

    subscriptions_by_endpoint = {
        subscription["endpoint"]: subscription
        for subscription in subscriptions
        if subscription.get("endpoint")
    }
    pending_deliveries = _get_pending_deliveries(
        previous_state if scope_matches else None,
        set(subscriptions_by_endpoint),
    )

    if new_ids:
        body = summaries[new_ids[0]] or "Der Vertretungsplan wurde ergänzt."
        if len(new_ids) > 1:
            body = f"{len(new_ids)} neue Einträge für deine Auswahl"
        plan_name = "DSBmobile" if dsb else "Vertretungsplan"
        title = "Neuer Eintrag" if len(new_ids) == 1 else "Neue Einträge"
        payload = {
            "title": f"{title} im {plan_name}",
            "body": body,
            "url": "/dsb",
            "tag": f"lanis-vertretungsplan-{new_ids[0]}",
        }
        for endpoint in subscriptions_by_endpoint:
            pending_deliveries[endpoint] = [payload]

    deliveries = {
        endpoint: (subscriptions_by_endpoint[endpoint], queued[-1])
        for endpoint, queued in pending_deliveries.items()
        if queued
    }
    dispatch_state = dict(previous_state or {})
    statuses = await _send_push_payloads(user_id, deliveries, state=dispatch_state) if deliveries else {}
    for endpoint, status in statuses.items():
        if status in {"delivered", "gone"}:
            pending_deliveries.pop(endpoint, None)

    next_state: Dict[str, Any] = {
        "entries": snapshot,
        "scope": scope,
        "push_cursor": dispatch_state.get("push_cursor", 0),
    }
    if pending_deliveries:
        next_state["pending_deliveries"] = pending_deliveries
    return next_state, bool(new_ids)


@observe("api.message_notifications.check_user_vertretungsplan")
async def check_user_vertretungsplan(
    user: Dict[str, Any],
    get_client: Callable[[str], Awaitable[Any]],
    now: datetime | None = None,
    invalidate_cache: Callable[[str, str], Awaitable[None]] | None = None,
    get_preferences: Callable[[str], Awaitable[Dict[str, Any]]] | None = None,
    *,
    get_dsb_plan: DsbPlanLoader | None = None,
) -> bool:
    """Check the native and school-wide DSBmobile plans for matching updates."""
    user_id = str(user["user_id"])
    if not user.get("enabled") or not user.get("vertretungsplan_enabled", False):
        return False

    dsb_due = get_dsb_plan is not None and _dsb_poll_slot(now) is not None
    native_window_open = is_notification_window_open(now)
    if not (native_window_open or dsb_due):
        return False

    previous_state = await get_vertretungsplan_notification_state(user_id) or {}
    native_checked_at = None
    if native_window_open:
        local_now = _notification_local_time(now)
        if _is_due(previous_state, NOTIFICATION_POLL_INTERVAL_MINUTES, local_now, mcp_only=user.get("mcp_only")):
            native_checked_at = local_now.isoformat()
    dsb_state = previous_state.get("dsb") or {}
    pending = previous_state.get("pending_deliveries") or dsb_state.get("pending_deliveries")
    if native_checked_at is None and not dsb_due and not pending:
        return False

    subscriptions = await get_push_subscriptions(user_id)
    if pending and not subscriptions:
        # Purge retries for removed endpoints even if a fetch fails or is not due.
        previous_state.pop("pending_deliveries", None)
        dsb_state.pop("pending_deliveries", None)
        await save_vertretungsplan_notification_state(user_id, previous_state)
    if native_checked_at is None and not dsb_due:
        return False
    has_events = (
        str(user.get("vertretungsplan_class_mode") or "own") == "own"
        and mcp_events.TIMETABLE in user.get("mcp_events", ())
    )
    if not subscriptions and (
        not has_events or not await mcp_events.poll_allowed(user_id, mcp_events.TIMETABLE)
    ):
        return False
    dsb_started_at = None

    dsb_result = None
    if get_dsb_plan is not None and dsb_due and _dsb_poll_slot(now) is not None:
        try:
            dsb_started_at, dsb_result = await get_dsb_plan(user.get("school_id", ""))
        except Exception as error:
            logger.warning("DSBmobile notification poll failed for %s: %s", user_id, error)
    if dsb_result and not dsb_result.get("success"):
        logger.warning("DSBmobile notification poll returned an error for %s", user_id)

    dsb_available = bool(dsb_result and dsb_result.get("success"))
    if native_checked_at is None and not dsb_available:
        return False

    client = None
    plan_result = {}
    native_started_at = None
    try:
        session_data = await get_client(user_id)
        client = getattr(session_data, "client", session_data)
        if native_checked_at is not None:
            from .agent_mcp import TOOL_MODULES, native_modules

            if subscriptions or TOOL_MODULES["lanis_substitutions"] in await native_modules(user_id, client):
                native_started_at, plan_result = await run_in_threadpool(
                    _observe_fetch, client.vertretungsplan_get_plan, False
                )
    except Exception as error:
        logger.warning("Vertretungsplan notification poll failed for %s: %s", user_id, error)
    if plan_result and not plan_result.get("success"):
        logger.warning(
            "Vertretungsplan notification poll returned an error for %s: %s",
            user_id,
            plan_result.get("error"),
        )

    current_user = user
    if get_preferences:
        try:
            current_user = {**user, **(await get_preferences(user_id))}
        except Exception as error:
            logger.warning("Vertretungsplan preferences read failed for %s: %s", user_id, error)
            if native_checked_at is not None:
                next_state = dict(previous_state)
                _set_poll_time(next_state, native_checked_at, mcp_only=not subscriptions)
                await save_vertretungsplan_notification_state(user_id, next_state)
            return False
        if not current_user.get("enabled") or not current_user.get("vertretungsplan_enabled", False):
            return False
        if not is_notification_window_open(now):
            native_checked_at = None
        previous_state = await get_vertretungsplan_notification_state(user_id) or {}

    next_state = dict(previous_state)
    if native_checked_at is not None:
        _set_poll_time(next_state, native_checked_at, mcp_only=not subscriptions)
    native_available = (
        native_checked_at is not None
        and plan_result.get("success")
        and plan_result.get("available", True)
    )
    retry_native = (
        native_checked_at is not None and plan_result.get("success")
        and not native_available and previous_state.get("pending_deliveries")
    )
    if not (native_available or retry_native or dsb_available):
        if native_checked_at is not None:
            await save_vertretungsplan_notification_state(user_id, next_state)
        return False

    own_class = ""
    if str(current_user.get("vertretungsplan_class_mode") or "own") == "own":
        if client is not None:
            try:
                profile = await run_in_threadpool(client.benutzer_get_data)
                own_class = vertretungsplan_notification_options(profile, {})["own_class"]
            except Exception as error:
                logger.warning("Vertretungsplan profile fetch failed for %s: %s", user_id, error)
        if not own_class:
            logger.warning(
                "Vertretungsplan notification poll skipped for %s: own class is unavailable",
                user_id,
            )
            await save_vertretungsplan_notification_state(user_id, next_state)
            return False

    scope = _vertretungsplan_scope(current_user, own_class)
    emit_mcp_events = scope["mode"] == "own"
    native_changed = dsb_changed = False
    if native_available:
        snapshot, details = build_vertretungsplan_snapshot(plan_result, current_user, own_class)
        summaries = {
            entry_id: " · ".join(
                detail[key] for key in ("date", "class", "period", "subject", "kind") if detail[key]
            )
            for entry_id, detail in details.items()
        }
        native_state, native_changed = await _deliver_plan_updates(
            user_id, previous_state, scope, snapshot, summaries, subscriptions,
            event_poll_started=native_started_at if emit_mcp_events else None,
            invalidate_cache=invalidate_cache,
        )
        if subscriptions:
            next_state.pop("pending_deliveries", None)
            next_state.update(native_state)

    elif subscriptions and retry_native and previous_state.get("scope") == scope:
        # Retry existing pushes without treating an unavailable plan as an empty one.
        native_state, _ = await _deliver_plan_updates(
            user_id, previous_state, scope, previous_state.get("entries", {}), {}, subscriptions,
        )
        next_state.pop("pending_deliveries", None)
        next_state.update(native_state)

    if dsb_available:
        target_class = None if scope["mode"] == "all" else ",".join(scope["classes"])
        items = dsb_plan_items(dsb_result, target_class)
        snapshot = {item["id"]: "" for item in items}
        summaries = {
            item["id"]: " · ".join(filter(None, (item["meta"], item["detail"], item["title"])))
            for item in items
        }
        dsb_state, dsb_changed = await _deliver_plan_updates(
            user_id, previous_state.get("dsb") or {}, scope, snapshot, summaries,
            subscriptions, dsb=True,
            event_poll_started=dsb_started_at if emit_mcp_events else None,
        )
        if subscriptions:
            next_state["dsb"] = dsb_state

    await save_vertretungsplan_notification_state(user_id, next_state)
    return native_changed or dsb_changed


class _PollState:
    """Share capacity and outstanding MCP-only work across scheduler ticks."""

    def __init__(self):
        self.slots = asyncio.Semaphore(MAX_CONCURRENT_USER_POLLS)
        self.event_slots = asyncio.Semaphore(max(1, MAX_CONCURRENT_USER_POLLS // 2))
        self.pending: dict[str, asyncio.Task] = {}
        self.running: set[str] = set()
        self.followup: dict[str, tuple[dict, DsbPlanLoader | None]] = {}
        self.dsb_slot: datetime | None = None
        self.dsb_plans: dict[str, asyncio.Future[DsbPlanObservation]] = {}

    def select_dsb_slot(self, slot: datetime | None) -> None:
        if slot != self.dsb_slot:
            self.dsb_slot = slot
            self.dsb_plans.clear()

    async def close(self):
        tasks = list(self.pending.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@observe("api.message_notifications.run_message_notification_cycle")
async def run_message_notification_cycle(
    get_client: Callable[[str], Awaitable[Any]],
    invalidate_cache: Callable[[str, str], Awaitable[None]] | None = None,
    get_preferences: Callable[[str], Awaitable[Dict[str, Any]]] | None = None,
    *,
    get_dsb_plan: DsbPlanLoader | None = None,
    now: datetime | None = None,
    scheduler: _PollState | None = None,
) -> None:
    """Standalone cycles drain all work. Scheduled cycles await push users only."""
    users = await get_enabled_notification_users()
    state = scheduler or _PollState()

    async def load_dsb_plan(school_id: str) -> DsbPlanObservation:
        if not get_dsb_plan or not school_id:
            return wall_time.time(), None
        # A queued check may reach the loader several ticks after dispatch.
        state.select_dsb_slot(_dsb_poll_slot(now))
        if school_id not in state.dsb_plans:
            state.dsb_plans[school_id] = asyncio.ensure_future(get_dsb_plan(school_id))
        return await state.dsb_plans[school_id]

    async def check_with_limit(user: Dict[str, Any], loader: DsbPlanLoader | None) -> None:
        user_id = str(user.get("user_id") or "")
        if not user_id:
            return
        async with (state.event_slots if user.get("mcp_only") else nullcontext()), state.slots:
            if user.get("mcp_only"):
                state.running.add(user_id)
            try:
                # Keep polling inside the account deletion barrier. The user list is a
                # snapshot, so re-check the persisted account after acquiring
                # the lock before doing any fetch, write, or push delivery.
                from .account_data import account_lifecycle_lock
                from .auth_db import get_refresh_token_by_user_id

                lock = await account_lifecycle_lock(user_id)
                async with lock.shared():
                    session = await get_refresh_token_by_user_id(user_id)
                    if not session:
                        return
                    if invalidate_cache is None and get_preferences is None:
                        await check_user_messages(user, get_client)
                    else:
                        await check_user_messages(
                            user,
                            get_client,
                            invalidate_cache=invalidate_cache,
                            get_preferences=get_preferences,
                        )

                    async def current_plan(school_id):
                        # A delayed load already covers a newer MCP-only slot.
                        queued = state.followup.get(user_id)
                        if queued and queued[0].get("mcp_only") and queued[1]:
                            state.followup.pop(user_id)
                            return await queued[1](school_id)
                        return await loader(school_id)

                    await check_user_vertretungsplan(
                        {**user, "school_id": session.get("school_id", "")},
                        get_client,
                        now=now,
                        invalidate_cache=invalidate_cache,
                        get_preferences=get_preferences,
                        get_dsb_plan=current_plan if loader else None,
                    )
            except asyncio.CancelledError:
                raise
            except Exception as error:
                logger.warning("Message notification poll crashed: %s", error)

    async def background(user, loader):
        uid = user["user_id"]
        try:
            await check_with_limit(user, loader)
            # Drain one coalesced request at a time without joining the
            # old MCP poll to the scheduler's foreground gather.
            while followup := state.followup.pop(uid, None):
                await check_with_limit(*followup)
        finally:
            state.running.discard(uid)
            state.followup.pop(uid, None)
            state.pending.pop(uid, None)

    foreground = []
    for user in users:
        user_id = user["user_id"]
        loader = load_dsb_plan if get_dsb_plan else None
        if pending := state.pending.get(user_id):
            queued = state.followup.get(user_id)
            if not loader and queued:
                loader = queued[1]
            if user.get("mcp_only") or user_id in state.running:
                # Carry DSB work across non-DSB ticks without stacking tasks.
                if loader or not user.get("mcp_only"):
                    state.followup[user_id] = (user, loader)
                continue
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
            # Cancellation before the coroutine starts skips its finally.
            state.pending.pop(user_id, None)
            state.followup.pop(user_id, None)
        if scheduler and user.get("mcp_only"):
            state.pending[user_id] = asyncio.create_task(background(user, loader))
        else:
            foreground.append(check_with_limit(user, loader))
    await asyncio.gather(*foreground, return_exceptions=True)


async def run_message_notification_scheduler(
    get_client: Callable[[str], Awaitable[Any]],
    invalidate_cache: Callable[[str, str], Awaitable[None]] | None = None,
    get_preferences: Callable[[str], Awaitable[Dict[str, Any]]] | None = None,
    *,
    get_dsb_plan: DsbPlanLoader | None = None,
) -> asyncio.Task:
    """Start the long-running daytime message polling task."""
    async def _loop() -> None:
        state = _PollState()
        try:
            await _ticks(state)
        finally:
            await state.close()

    async def _ticks(state: _PollState) -> None:
        logger.info("Message notification scheduler started")
        last_dsb_slot = None
        while True:
            try:
                dsb_slot = _dsb_poll_slot() if get_dsb_plan is not None else None
                state.select_dsb_slot(dsb_slot)
                poll_dsb = dsb_slot is not None and dsb_slot != last_dsb_slot
                if poll_dsb:
                    last_dsb_slot = dsb_slot
                await run_message_notification_cycle(
                    get_client, invalidate_cache, get_preferences,
                    get_dsb_plan=get_dsb_plan if poll_dsb else None, scheduler=state,
                )
            except asyncio.CancelledError:
                raise
            except Exception as error:
                logger.error("Message notification scheduler error: %s", error)
            await asyncio.sleep(SCHEDULER_TICK_SECONDS)

    return asyncio.create_task(_loop())

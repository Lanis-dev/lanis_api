"""Opt-in MCP Events lifecycle and persistent event outbox."""

import asyncio
import hmac
import json
import logging
import os
import secrets
import time
from datetime import datetime, timezone
from weakref import WeakValueDictionary

from . import agent_store as store
from . import auth_db
from . import event_webhooks as webhooks
from .account_data import AccountLifecycleLock, account_lifecycle_lock
from .demo.agents import is_demo_user

logger = logging.getLogger(__name__)
METHODS = {"events/list", "events/subscribe", "events/unsubscribe"}
TTL_MS = 24 * 60 * 60 * 1000
ROTATION_SECONDS = 300
VERIFICATION_SECONDS = 600
MAX_ATTEMPTS = 5
MAX_PENDING = 256
_callback_gates = WeakValueDictionary()
# Pending requests keep their shared cancellation signal alive only while in flight.
_subscription_cancellations = WeakValueDictionary()


def callback_gate(user_id):
    """Only callbacks must drain for logout. Account deletion still drains all work."""
    return _callback_gates.setdefault(user_id, AccountLifecycleLock())


def definition(name, description, id_field, *, filterable=False):
    properties = {id_field: {"type": "string", "minLength": 1, "maxLength": 100}}
    return {
        "name": name,
        "description": description,
        "delivery": ["webhook"],
        "inputSchema": {
            "type": "object",
            "properties": properties if filterable else {},
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": properties,
            "required": [id_field],
            "additionalProperties": False,
        },
    }


MESSAGE = "message.received"
TIMETABLE = "timetable.substitution_added"
EVENTS = {
    MESSAGE: (
        "messages:read",
        definition(
            MESSAGE,
            "New unread activity in a LANIS message conversation. Requires LANIS message polling.",
            "conversation_id",
            filterable=True,
        ),
    ),
    TIMETABLE: (
        "timetable:read",
        definition(
            TIMETABLE,
            "A new substitution entry for your own class. Requires LANIS substitution polling.",
            "change_id",
        ),
    ),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, grant_id TEXT NOT NULL,
    name TEXT NOT NULL, filter_id TEXT, url_hash TEXT NOT NULL, callback TEXT NOT NULL,
    verified REAL NOT NULL, expires REAL NOT NULL, created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_event_subscriptions_user ON mcp_event_subscriptions(user_id);
CREATE INDEX IF NOT EXISTS mcp_event_subscriptions_grant ON mcp_event_subscriptions(grant_id);
CREATE INDEX IF NOT EXISTS mcp_event_expiry ON mcp_event_subscriptions(expires);
CREATE TABLE IF NOT EXISTS mcp_event_checkpoints (
    subscription_id TEXT NOT NULL, source TEXT NOT NULL,
    observed REAL NOT NULL, scope TEXT NOT NULL, revisions TEXT NOT NULL,
    PRIMARY KEY (subscription_id, source)
);
CREATE TABLE IF NOT EXISTS mcp_event_outbox (
    subscription_id TEXT NOT NULL, event_id TEXT NOT NULL,
    payload TEXT, attempts INTEGER NOT NULL DEFAULT 0, due REAL,
    PRIMARY KEY (subscription_id, event_id)
);
CREATE INDEX IF NOT EXISTS mcp_event_outbox_due ON mcp_event_outbox(due);
CREATE TRIGGER IF NOT EXISTS mcp_event_subscription_cleanup_checkpoint AFTER DELETE ON mcp_event_subscriptions
BEGIN
    DELETE FROM mcp_event_checkpoints WHERE subscription_id=OLD.id;
    DELETE FROM mcp_event_outbox WHERE subscription_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS mcp_event_last_session_epoch AFTER DELETE ON refresh_tokens
WHEN NOT EXISTS (SELECT 1 FROM refresh_tokens WHERE user_id=OLD.user_id AND expires_at>CURRENT_TIMESTAMP)
BEGIN
    UPDATE agent_grants SET session_epoch=session_epoch+1 WHERE user_id=OLD.user_id;
    DELETE FROM mcp_event_subscriptions WHERE user_id=OLD.user_id;
END;
CREATE TRIGGER IF NOT EXISTS mcp_event_pause AFTER UPDATE ON notification_preferences
BEGIN
    DELETE FROM mcp_event_checkpoints WHERE subscription_id IN (
        SELECT id FROM mcp_event_subscriptions WHERE user_id=NEW.user_id AND
        (NOT NEW.enabled OR (name='message.received' AND NOT NEW.messages_enabled)
         OR (name='timetable.substitution_added' AND
             (NOT NEW.vertretungsplan_enabled OR NEW.vertretungsplan_class_mode!='own')))
    );
END;
CREATE TRIGGER IF NOT EXISTS mcp_event_grant_delete AFTER DELETE ON agent_grants
BEGIN
    DELETE FROM mcp_event_subscriptions WHERE grant_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS mcp_event_grant_revoke AFTER UPDATE OF revoked ON agent_grants
WHEN NEW.revoked
BEGIN
    DELETE FROM mcp_event_subscriptions WHERE grant_id=NEW.id;
END;
"""


class RPCError(Exception):
    def __init__(self, code, message, data=None):
        self.error = {"code": code, "message": message}
        if data is not None:
            self.error["data"] = data


def enabled():
    return os.getenv("LANIS_MCP_EVENTS_ENABLED") == "1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def utc_timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def identifier(value):
    return isinstance(value, str) and 1 <= len(value) <= 100 and value.isprintable()


async def prune(db, now):
    await db.execute("DELETE FROM mcp_event_subscriptions WHERE expires <= ?", (now,))


def callback_data(row):
    return json.loads(auth_db._decrypt_password(row["callback"]))


def permitted(name, scopes):
    return "events:subscribe" in scopes and EVENTS[name][0] in scopes


async def grant_allows(db, user_id, grant_id, name):
    row = await store.one(
        db,
        "SELECT data FROM agent_grants WHERE id=? AND user_id=? AND revoked=0",
        (grant_id, user_id),
    )
    return row and permitted(name, json.loads(row["data"])["scopes"])


async def verify(url, secret, subscription_id):
    challenge = secrets.token_urlsafe(32)
    body, headers = webhooks.signed_post(
        "msg_" + secrets.token_hex(16),
        subscription_id,
        {"type": "verification", "challenge": challenge},
        [secret],
    )
    status, raw = await webhooks.post(url, body, headers, verification=True)
    try:
        reply = json.loads(raw)
        echoed = reply.get("challenge") if isinstance(reply, dict) else None
        if (
            200 <= status < 300
            and isinstance(echoed, str)
            and hmac.compare_digest(echoed.encode(), challenge.encode())
        ):
            return
    except (ValueError, UnicodeError, RecursionError):
        pass
    raise webhooks.CallbackError("challenge_failed")


async def change_subscription(grant, method, params):
    subscribing = method == "events/subscribe"
    name = params.get("name")
    arguments = params.get("arguments", {})
    delivery = params.get("delivery")
    if (
        not isinstance(name, str)
        or name not in EVENTS
        or not isinstance(arguments, dict)
        or set(arguments) - EVENTS[name][1]["inputSchema"]["properties"].keys()
        or (
            "conversation_id" in arguments
            and not identifier(arguments["conversation_id"])
        )
        or not isinstance(delivery, dict)
        or delivery.get("mode") != "webhook"
    ):
        raise RPCError(-32602, "Invalid event, arguments, or delivery mode")
    if subscribing and (not permitted(name, grant["scopes"]) or is_demo_user(grant["user_id"])):
        raise RPCError(-32001, "Event permission required")
    raw_url = delivery.get("url")
    try:
        webhooks.target_url(raw_url)
    except webhooks.CallbackError as error:
        raise RPCError(
            -32015, "CallbackEndpointError", {"reason": str(error)}
        ) from None
    user_id, grant_id = grant["user_id"], grant["id"]
    url_hash = store.digest(raw_url)
    subscription_id = "sub_" + store.digest(
        canonical([user_id, grant_id, raw_url, name, arguments])
    )
    if not subscribing:
        lock = await account_lifecycle_lock(user_id)
        async with lock, store.database(True) as db:
            await db.execute(
                "DELETE FROM mcp_event_subscriptions WHERE id=?", (subscription_id,)
            )
            pending = _subscription_cancellations.pop(subscription_id, None)
            if pending is not None:
                pending.set()
        return {}

    ttl = params.get("ttlMs")
    if ttl is not None and (type(ttl) is not int or ttl <= 0):
        raise RPCError(-32602, "Invalid ttlMs")
    ttl = TTL_MS if ttl is None else min(ttl, TTL_MS)
    secret = delivery.get("secret")
    try:
        webhooks.signing_key(secret)
    except ValueError:
        raise RPCError(-32602, "Invalid signing secret") from None
    # Register before yielding. Never hold the account lock during verification.
    cancelled = _subscription_cancellations.setdefault(subscription_id, asyncio.Event())
    if not await store.rate_limit("mcp-events:" + grant_id, 30, 60):
        raise RPCError(-32000, "Subscription rate limit exceeded")

    now = time.time()
    async with (
        store.database() as db,
        db.execute(
            """SELECT id, callback, verified FROM mcp_event_subscriptions
               WHERE grant_id=? AND url_hash=? AND expires>?""",
            (grant_id, url_hash, now),
        ) as cursor,
    ):
        active = await cursor.fetchall()
    # Read the callback generation and verification credit in one snapshot.
    observed = next((row["callback"] for row in active if row["id"] == subscription_id), None)
    verified = next(
        (row["verified"] for row in active
         if row["verified"] > now - VERIFICATION_SECONDS
         and (observed is None or row["id"] == subscription_id)
         and callback_data(row)["secret"] == secret),
        None,
    )
    if cancelled.is_set():
        raise RPCError(-32000, "Subscription cancelled")
    if verified is None:
        try:
            await verify(raw_url, secret, subscription_id)
        except webhooks.CallbackError as error:
            raise RPCError(
                -32015, "CallbackEndpointError", {"reason": str(error)}
            ) from None
        verified = time.time()

    lock = await account_lifecycle_lock(user_id)
    async with lock.shared(), store.database(True) as db:
        now = time.time()
        if cancelled.is_set():
            raise RPCError(-32000, "Subscription cancelled")
        expires = now + ttl / 1000
        row = await store.one(
            db,
            """SELECT g.data FROM refresh_tokens r JOIN agent_grants g ON g.user_id=r.user_id
               WHERE r.user_id=? AND g.id=? AND g.revoked=0 AND g.session_epoch=?
                 AND r.expires_at>? LIMIT 1""",
            (user_id, grant_id, grant["session_epoch"], datetime.now(timezone.utc).replace(tzinfo=None)),
        )
        if not row:
            raise RPCError(-32001, "Connection revoked")
        current = json.loads(row["data"])
        # Restoring a removed scope must not revive an earlier verification.
        if current.get("revision") != grant.get("revision"):
            raise RPCError(-32001, "Connection changed")
        if not permitted(name, current["scopes"]):
            raise RPCError(-32001, "Event permission required")
        await prune(db, now)
        existing = await store.one(
            db,
            "SELECT callback FROM mcp_event_subscriptions WHERE id=?",
            (subscription_id,),
        )
        # Each write encrypts with a fresh nonce. A concurrent refresh, deletion
        # or recreation invalidates the callback we verified outside the lock.
        if (existing["callback"] if existing else None) != observed:
            raise RPCError(-32000, "Subscription changed during verification")
        callback = {"url": raw_url, "secret": secret}
        if existing:
            previous = callback_data(existing)
            if previous["secret"] != secret:
                callback.update(
                    old_secret=previous["secret"], rotation_until=now + ROTATION_SECONDS
                )
            elif previous.get("rotation_until", 0) > now:
                callback.update(
                    old_secret=previous["old_secret"],
                    rotation_until=previous["rotation_until"],
                )
        else:
            count = await store.one(
                db,
                "SELECT count(*) AS total FROM mcp_event_subscriptions WHERE grant_id=?",
                (grant_id,),
            )
            if count["total"] >= 32:
                raise RPCError(-32000, "Subscription limit exceeded")
        await db.execute(
            """INSERT INTO mcp_event_subscriptions
               (id,user_id,grant_id,name,filter_id,url_hash,callback,verified,expires,created)
               VALUES (?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET callback=excluded.callback,
                   verified=excluded.verified, expires=excluded.expires""",
            (
                subscription_id,
                user_id,
                grant_id,
                name,
                arguments.get("conversation_id"),
                url_hash,
                auth_db._encrypt_password(canonical(callback)),
                verified,
                expires,
                now,
            ),
        )
    return {
        "id": subscription_id,
        "refreshBefore": utc_timestamp(expires),
        "cursor": None,
        "truncated": False,
    }


async def dispatch(grant, method, params):
    if method == "events/list":
        return {
            "events": [
                event for name, (_, event) in EVENTS.items() if permitted(name, grant["scopes"])
            ]
            if not is_demo_user(grant["user_id"])
            else []
        }
    return await change_subscription(grant, method, params)


async def poll_allowed(user_id, name):
    """Revalidate the scheduler snapshot before starting a device-less poll."""
    if not enabled():
        return False
    async with store.database() as db:
        async with db.execute(
            """SELECT g.data FROM mcp_event_subscriptions s
               JOIN notification_preferences p ON p.user_id=s.user_id
               JOIN agent_grants g ON g.id=s.grant_id AND g.user_id=s.user_id AND NOT g.revoked
               WHERE s.user_id=? AND s.name=? AND s.expires>?
                 AND p.enabled AND CASE WHEN s.name=?
                     THEN p.messages_enabled
                     ELSE p.vertretungsplan_enabled AND p.vertretungsplan_class_mode='own'
                 END""",
            (user_id, name, time.time(), MESSAGE),
        ) as cursor:
            async for row in cursor:
                if permitted(name, json.loads(row["data"])["scopes"]):
                    return True
    return False


async def record_poll(
    user_id, name, source, revisions, *, started_at, eligible=None, scope="", before_enqueue=None
):
    """Commit a per-subscription checkpoint and its outbox entries together.

    Revisions map allowed resource IDs to stable hashes. When provided, eligible
    selects the entries that can wake the subscriber, such as unread messages.
    """
    now = time.time()
    id_field = EVENTS[name][1]["payloadSchema"]["required"][0]
    revisions = {key: value for key, value in revisions.items() if identifier(key)}
    async with store.database(True) as db:
        async with db.execute(
            """SELECT s.id, s.created, s.filter_id, g.data, c.scope, c.revisions,
                      (SELECT count(*) FROM mcp_event_outbox WHERE subscription_id=s.id) AS pending
               FROM mcp_event_subscriptions s
               JOIN notification_preferences p ON p.user_id=s.user_id
               JOIN agent_grants g ON g.id=s.grant_id AND g.user_id=s.user_id AND NOT g.revoked
               LEFT JOIN mcp_event_checkpoints c ON c.subscription_id=s.id AND c.source=?
               WHERE s.user_id=? AND s.name=? AND s.created<=? AND s.expires>?
                 AND (c.observed IS NULL OR c.observed<?)
                 AND p.enabled AND CASE WHEN s.name=?
                     THEN p.messages_enabled
                     ELSE p.vertretungsplan_enabled AND p.vertretungsplan_class_mode='own'
                 END""",
            (source, user_id, name, started_at, now, started_at, MESSAGE),
        ) as cursor:
            subscriptions = await cursor.fetchall()
        for sub in subscriptions:
            if not permitted(name, json.loads(sub["data"])["scopes"]):
                continue
            current = revisions
            if (item := sub["filter_id"]) is not None:
                current = {item: revisions[item]} if item in revisions else {}
            if sub["scope"] == scope:
                previous = json.loads(sub["revisions"])
                events = []
                checkpoint = current.copy()
                for resource_id, revision in current.items():
                    if previous.get(resource_id) == revision or (
                        eligible is not None and resource_id not in eligible
                    ):
                        continue
                    if sub["pending"] + len(events) >= MAX_PENDING:
                        # Reconsider still-visible changes on a later successful poll.
                        checkpoint.pop(resource_id)
                        continue
                    event_id = "evt_" + store.digest(
                        canonical(
                            [sub["id"], sub["created"], source, started_at, resource_id]
                        )
                    )
                    payload = {
                        "_source": source,  # Internal routing only, removed before signing.
                        "eventId": event_id,
                        "name": name,
                        "timestamp": utc_timestamp(now),
                        "data": {id_field: resource_id},
                        "cursor": None,
                    }
                    events.append((sub["id"], event_id, canonical(payload), now))
                if events and before_enqueue:
                    if not await before_enqueue():
                        return
                    before_enqueue = None
                current = checkpoint
                await db.executemany(
                    """INSERT OR IGNORE INTO mcp_event_outbox
                       (subscription_id,event_id,payload,due) VALUES (?,?,?,?)""",
                    events,
                )
            await db.execute(
                """INSERT INTO mcp_event_checkpoints VALUES (?,?,?,?,?)
                   ON CONFLICT(subscription_id,source) DO UPDATE SET
                   observed=excluded.observed, scope=excluded.scope, revisions=excluded.revisions""",
                (sub["id"], source, started_at, scope, canonical(current)),
            )


async def remove_unpermitted_subscriptions(db, grant_id, scopes):
    forbidden = [
        (grant_id, name) for name in EVENTS if not permitted(name, scopes)
    ]
    await db.executemany(
        "DELETE FROM mcp_event_subscriptions WHERE grant_id=? AND name=?", forbidden
    )


async def claim_deliveries(limit, busy=()):
    """Claim the oldest due events, with at most one per grant in a batch."""
    now = time.time()
    # Avoid taking SQLite's writer lock on idle ticks. Recheck under the lock below.
    async with store.database() as db:
        if not await store.one(
            db,
            """SELECT 1 WHERE EXISTS (SELECT 1 FROM mcp_event_outbox WHERE due<=?)
                          OR EXISTS (SELECT 1 FROM mcp_event_subscriptions WHERE expires<=?)""",
            (now, now),
        ):
            return []
    async with store.database(True) as db:
        await prune(db, now)
        await db.execute(
            """DELETE FROM mcp_event_outbox WHERE due<=? AND attempts>=?
               AND (attempts>? OR json_extract(payload, '$._refresh_retry') IS NOT 1)""",
            (now, MAX_ATTEMPTS, MAX_ATTEMPTS),
        )
        async with db.execute(
            """
            SELECT * FROM (
                SELECT o.*, s.user_id, s.grant_id, s.name,
                       ROW_NUMBER() OVER (PARTITION BY s.grant_id ORDER BY o.due, o.event_id) AS position
                FROM mcp_event_outbox o
                JOIN mcp_event_subscriptions s ON s.id=o.subscription_id
                WHERE o.due<=? AND s.grant_id NOT IN (SELECT value FROM json_each(?))
            )
            WHERE position=1 ORDER BY due, event_id LIMIT ?
            """,
            (now, canonical(list(busy)), limit),
        ) as cursor:
            jobs = await cursor.fetchall()
        await db.executemany(
            """UPDATE mcp_event_outbox SET due=?, attempts=attempts+1
               WHERE subscription_id=? AND event_id=?""",
            [(now + 60, job["subscription_id"], job["event_id"]) for job in jobs],
        )
    return jobs


async def deliver_batch(limit=4, *, budget=None):
    """Refill free slots without waiting for the slowest callback."""
    remaining = limit if budget is None else budget
    active = {}
    sent = False
    try:
        while remaining or active:
            if remaining and len(active) < limit:
                jobs = await claim_deliveries(min(limit - len(active), remaining), active.values())
                for job in jobs:
                    active[asyncio.create_task(deliver_claim(job))] = job["grant_id"]
                remaining -= len(jobs)
            if not active:
                break
            done, _ = await asyncio.wait(active, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                del active[task]
                try:
                    task.result()
                except Exception:  # noqa: BLE001 - unrelated deliveries must continue
                    logger.error("MCP event delivery failed")
                sent = True
        return sent
    finally:
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)


async def delivery_module_allowed(job, source):
    from .agent_mcp import TOOL_MODULES, account_modules
    from .api import AuthSession, sessions

    user_id = job["user_id"]
    credentials = await auth_db.get_refresh_token_by_user_id(user_id)
    if not credentials:
        return False
    if job["name"] == MESSAGE:
        tool = "lanis_messages"
    elif source in ("native", "dsb"):
        tool = "lanis_dsb_substitutions" if source == "dsb" else "lanis_substitutions"
    else:
        # Legacy queued substitutions cannot prove which feed authorized them.
        return False
    session = await sessions._get_or_create_schulportal_client(user_id)
    auth = AuthSession(client=session.client, user_id=user_id, school_id=credentials["school_id"],
                       username=credentials["username"], session_id=credentials["session_id"])
    return TOOL_MODULES[tool] in await account_modules(auth)


async def deliver_claim(job):
    key = job["subscription_id"], job["event_id"]
    attempt = job["attempts"] + 1
    lock = await account_lifecycle_lock(job["user_id"])
    gate = callback_gate(job["user_id"])
    payload = json.loads(job["payload"])
    payload.pop("_refresh_retry", None)
    # Check live access outside revocation gates. A failed manifest read leaves
    # the claim for bounded retry. Recheck session and grant under the gates.
    async with lock.shared():
        allowed = await delivery_module_allowed(job, payload.pop("_source", None))
    async with lock.shared(), store.grant_lock(job["grant_id"]), gate.shared():
        if not await auth_db.get_refresh_token_by_user_id(job["user_id"]):
            async with store.database(True) as db:
                await db.execute(
                    # A new login can recreate the same subscription ID between
                    # the credential lookup and this write transaction.
                    """DELETE FROM mcp_event_subscriptions WHERE id=? AND NOT EXISTS (
                           SELECT 1 FROM refresh_tokens r
                           WHERE r.user_id=mcp_event_subscriptions.user_id AND r.expires_at>?
                       )""",
                    (key[0], datetime.now(timezone.utc).replace(tzinfo=None)),
                )
            return
        async with store.database() as db:
            sub = await store.one(
                db,
                """SELECT s.* FROM mcp_event_subscriptions s
                       JOIN mcp_event_outbox o ON o.subscription_id=s.id
                       WHERE s.id=? AND o.event_id=? AND s.expires>? AND o.attempts=?""",
                (*key, time.time(), attempt),
            )
            authorized = sub and await grant_allows(
                db, sub["user_id"], sub["grant_id"], sub["name"]
            )
        if not authorized:
            if sub:
                async with store.database(True) as db:
                    await db.execute(
                        "DELETE FROM mcp_event_subscriptions WHERE id=?", (key[0],)
                    )
            return
        if not allowed:
            async with store.database(True) as db:
                await db.execute(
                    "DELETE FROM mcp_event_outbox WHERE subscription_id=? AND event_id=? AND attempts=?",
                    (*key, attempt),
                )
            return
        callback = callback_data(sub)
        keys = [callback["secret"]]
        if callback.get("rotation_until", 0) > time.time():
            keys.append(callback["old_secret"])
        body, headers = webhooks.signed_post(
            key[1], key[0], payload, keys
        )
        try:
            status, _ = await webhooks.post(
                callback["url"], body, headers, expires=sub["expires"]
            )
            retry = status in (408, 425, 429) or 500 <= status < 600
        except webhooks.CallbackError as error:
            status = None
            retry = str(error) in {"timeout", "connection_failed"}
        async with store.database(True) as db:
            if status is None or not 200 <= status < 300:
                current = await store.one(
                    db,
                    """SELECT s.callback, s.expires FROM mcp_event_subscriptions s
                       JOIN mcp_event_outbox o ON o.subscription_id=s.id
                       WHERE s.id=? AND o.event_id=? AND o.attempts=?""",
                    (*key, attempt),
                )
                if not current:
                    return
                # A receiver may start using the new secret during verification,
                # before its refresh commits. Only auth failures need this grace.
                refreshing = status in (401, 403) and key[0] in _subscription_cancellations
                if (refreshing or current["callback"] != sub["callback"]
                        or current["expires"] != sub["expires"]):
                    # A superseded response cannot reject the refreshed callback.
                    # Keep attempt numbers monotonic and allow at most one extra claim.
                    if attempt == MAX_ATTEMPTS:
                        await db.execute(
                            """UPDATE mcp_event_outbox SET due=?, payload=json_set(payload,'$._refresh_retry',1)
                               WHERE subscription_id=? AND event_id=? AND attempts=?""",
                            (time.time() + 15, *key, attempt),
                        )
                        return
                    retry = True
                elif status == 410:
                    await db.execute("DELETE FROM mcp_event_subscriptions WHERE id=?", (key[0],))
                    return
            if retry and attempt < MAX_ATTEMPTS:
                await db.execute(
                    """UPDATE mcp_event_outbox SET due=?
                       WHERE subscription_id=? AND event_id=? AND attempts=?""",
                    (time.time() + 15 * 2 ** (attempt - 1), *key, attempt),
                )
            else:
                await db.execute(
                    "DELETE FROM mcp_event_outbox WHERE subscription_id=? AND event_id=? AND attempts=?",
                    (*key, attempt),
                )


async def delivery_worker():
    while True:
        try:
            await deliver_batch(budget=32)
        except Exception:  # noqa: BLE001 - keep the worker alive without logging callback data
            logger.error("MCP event delivery cycle failed")
        await asyncio.sleep(5)

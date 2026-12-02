"""Opt-in MCP Events lifecycle and persistent event outbox."""

import asyncio
import hmac
import json
import logging
import os
import secrets
import time
from datetime import datetime, timezone

import aiosqlite
from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
from mcp.types import JSONRPCRequest
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import agent_store as store
from . import auth_db
from . import event_webhooks as webhooks
from .account_data import account_lifecycle_lock
from .demo.agents import is_demo_user

logger = logging.getLogger(__name__)
METHODS = {"events/list", "events/subscribe", "events/unsubscribe"}
TTL_MS = 24 * 60 * 60 * 1000
ROTATION_SECONDS = 300
VERIFICATION_SECONDS = 600
MAX_ATTEMPTS = 5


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


async def grant_allows(db, user_id, grant_id, name):
    row = await store.one(
        db,
        "SELECT data FROM agent_grants WHERE id=? AND user_id=? AND revoked=0",
        (grant_id, user_id),
    )
    return row and EVENTS[name][0] in json.loads(row["data"])["scopes"]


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
    if not await store.rate_limit("mcp-events:" + grant_id, 30, 60):
        raise RPCError(-32000, "Subscription rate limit exceeded")

    now = time.time()
    async with (
        store.database() as db,
        db.execute(
            """SELECT callback, verified FROM mcp_event_subscriptions
               WHERE grant_id=? AND url_hash=? AND verified>? AND expires>?""",
            (grant_id, url_hash, now - VERIFICATION_SECONDS, now),
        ) as cursor,
    ):
        recent = await cursor.fetchall()
    verified = next(
        (row["verified"] for row in recent if callback_data(row)["secret"] == secret),
        None,
    )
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
        expires = now + ttl / 1000
        if not await grant_allows(db, user_id, grant_id, name):
            raise RPCError(-32001, "Event permission required")
        await prune(db, now)
        existing = await store.one(
            db,
            "SELECT callback FROM mcp_event_subscriptions WHERE id=?",
            (subscription_id,),
        )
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
                event for scope, event in EVENTS.values() if scope in grant["scopes"]
            ]
            if not is_demo_user(grant["user_id"])
            else []
        }
    name = params.get("name")
    if (
        method == "events/subscribe"
        and isinstance(name, str)
        and name in EVENTS
        and (EVENTS[name][0] not in grant["scopes"] or is_demo_user(grant["user_id"]))
    ):
        raise RPCError(-32001, "Event permission required")
    # Filters only narrow a privately sourced stream for this authenticated grant.
    return await change_subscription(grant, method, params)


async def route(app, security, identity, scope, receive, send):
    """Handle the extension inside FastMCP's bearer middleware."""
    if scope["method"] != "POST":
        return await app(scope, receive, send)
    request = Request(scope, receive)
    raw = await request.body()  # The route is wrapped with the SDK's body size limit.

    async def replay():
        return {"type": "http.request", "body": raw, "more_body": False}

    try:
        message = json.loads(raw)
    except (ValueError, RecursionError):
        message = None
    if (
        not isinstance(message, dict)
        or not isinstance(message.get("method"), str)
        or message["method"] not in METHODS
    ):
        return await app(scope, replay, send)
    denied = await security.validate_request(request, is_post=True)
    if (
        denied is None
        and request.headers.get("content-type", "").split(";")[0].strip()
        != "application/json"
    ):
        denied = Response(status_code=415)
    if denied is None and not any(
        item.strip().startswith("application/json")
        for item in request.headers.get("accept", "").split(",")
    ):
        denied = Response(status_code=406)
    version = request.headers.get("mcp-protocol-version")
    if (
        denied is None
        and version is not None
        and version not in SUPPORTED_PROTOCOL_VERSIONS
    ):
        denied = Response(status_code=400)
    if denied is not None:
        return await denied(scope, receive, send)
    try:
        rpc = JSONRPCRequest.model_validate(message)
    except ValidationError:
        if "id" not in message and message.get("jsonrpc") == "2.0":
            return await Response(status_code=202)(scope, receive, send)
        return await JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            },
            status_code=400,
        )(scope, receive, send)
    envelope = {"jsonrpc": "2.0", "id": rpc.id}
    try:
        try:
            grant = await identity()
        except ValueError:
            raise RPCError(-32001, "Connection revoked") from None
        envelope["result"] = await dispatch(grant, rpc.method, rpc.params or {})
    except RPCError as error:
        envelope["error"] = error.error
    return await JSONResponse(envelope)(scope, receive, send)


async def record_poll(
    user_id, name, source, revisions, *, started_at, eligible=None, scope=""
):
    """Commit a per-subscription checkpoint and its outbox entries together.

    Revisions map allowed resource IDs to stable hashes. When provided, eligible
    selects the entries that can wake the subscriber, such as unread messages.
    """
    if not enabled():
        return
    now = time.time()
    id_field = EVENTS[name][1]["payloadSchema"]["required"][0]
    revisions = {key: value for key, value in revisions.items() if identifier(key)}
    async with store.database(True) as db:
        async with db.execute(
            """SELECT * FROM mcp_event_subscriptions
               WHERE user_id=? AND name=? AND created<=? AND expires>?""",
            (user_id, name, started_at, now),
        ) as cursor:
            subscriptions = await cursor.fetchall()
        for sub in subscriptions:
            if not await grant_allows(db, user_id, sub["grant_id"], name):
                await db.execute(
                    "DELETE FROM mcp_event_subscriptions WHERE id=?", (sub["id"],)
                )
                continue
            key = sub["id"], source
            checkpoint = await store.one(
                db,
                "SELECT * FROM mcp_event_checkpoints WHERE subscription_id=? AND source=?",
                key,
            )
            if checkpoint and checkpoint["observed"] >= started_at:
                continue
            current = revisions
            if sub["filter_id"] is not None:
                current = {
                    item: revision
                    for item, revision in revisions.items()
                    if item == sub["filter_id"]
                }
            if checkpoint and checkpoint["scope"] == scope:
                previous = json.loads(checkpoint["revisions"])
                events = []
                for resource_id, revision in current.items():
                    if previous.get(resource_id) == revision or (
                        eligible is not None and resource_id not in eligible
                    ):
                        continue
                    event_id = "evt_" + store.digest(
                        canonical(
                            [sub["id"], sub["created"], source, started_at, resource_id]
                        )
                    )
                    payload = {
                        "eventId": event_id,
                        "name": name,
                        "timestamp": utc_timestamp(now),
                        "data": {id_field: resource_id},
                        "cursor": None,
                    }
                    events.append((sub["id"], event_id, canonical(payload), now))
                await db.executemany(
                    """INSERT OR IGNORE INTO mcp_event_outbox
                       (subscription_id,event_id,payload,due) VALUES (?,?,?,?)""",
                    events,
                )
            await db.execute(
                """INSERT INTO mcp_event_checkpoints VALUES (?,?,?,?,?)
                   ON CONFLICT(subscription_id,source) DO UPDATE SET
                   observed=excluded.observed, scope=excluded.scope, revisions=excluded.revisions""",
                (*key, started_at, scope, canonical(current)),
            )


async def remove_unpermitted_subscriptions(db, grant_id, scopes):
    forbidden = [
        (grant_id, name) for name, (scope, _) in EVENTS.items() if scope not in scopes
    ]
    await db.executemany(
        "DELETE FROM mcp_event_subscriptions WHERE grant_id=? AND name=?", forbidden
    )


async def claim_deliveries(limit):
    """Claim the oldest due events, with at most one per grant in a batch."""
    now = time.time()
    async with store.database(True) as db:
        await prune(db, now)
        await db.execute(
            "UPDATE mcp_event_outbox SET payload=NULL, due=NULL WHERE attempts>=? AND due<=?",
            (MAX_ATTEMPTS, now),
        )
        async with db.execute(
            """
            SELECT * FROM (
                SELECT o.*, s.user_id, s.grant_id,
                       ROW_NUMBER() OVER (PARTITION BY s.grant_id ORDER BY o.due, o.event_id) AS position
                FROM mcp_event_outbox o
                JOIN mcp_event_subscriptions s ON s.id=o.subscription_id
                WHERE o.due<=?
            )
            WHERE position=1 ORDER BY due, event_id LIMIT ?
            """,
            (now, limit),
        ) as cursor:
            jobs = await cursor.fetchall()
        await db.executemany(
            """UPDATE mcp_event_outbox SET due=?, attempts=attempts+1
               WHERE subscription_id=? AND event_id=?""",
            [(now + 60, job["subscription_id"], job["event_id"]) for job in jobs],
        )
    return jobs


async def deliver_batch(limit=4):
    jobs = await claim_deliveries(limit)
    results = await asyncio.gather(
        *(deliver_claim(job) for job in jobs), return_exceptions=True
    )
    for result in results:
        if isinstance(result, BaseException):
            raise result
    return bool(jobs)


async def deliver_claim(job):
    key = job["subscription_id"], job["event_id"]
    attempt = job["attempts"] + 1
    lock = await account_lifecycle_lock(job["user_id"])
    async with lock.shared(), store.grant_lock(job["grant_id"]):
        if not await auth_db.get_refresh_token_by_user_id(job["user_id"]):
            async with store.database(True) as db:
                await db.execute(
                    "DELETE FROM mcp_event_subscriptions WHERE id=?", (key[0],)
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
        callback = callback_data(sub)
        keys = [callback["secret"]]
        if callback.get("rotation_until", 0) > time.time():
            keys.append(callback["old_secret"])
        body, headers = webhooks.signed_post(
            key[1], key[0], json.loads(job["payload"]), keys
        )
        try:
            status, _ = await webhooks.post(callback["url"], body, headers)
            retry = status in (408, 425, 429) or 500 <= status < 600
        except webhooks.CallbackError as error:
            status = None
            retry = str(error) in {"timeout", "connection_failed"}
        async with store.database(True) as db:
            if status == 410:
                # A concurrent refresh may already have verified a replacement key.
                await db.execute(
                    """DELETE FROM mcp_event_subscriptions WHERE id=? AND callback=? AND expires=?
                       AND EXISTS (SELECT 1 FROM mcp_event_outbox
                                   WHERE subscription_id=mcp_event_subscriptions.id
                                     AND event_id=? AND attempts=?)""",
                    (key[0], sub["callback"], sub["expires"], key[1], attempt),
                )
            due = (
                time.time() + 15 * 2 ** (attempt - 1)
                if retry and attempt < MAX_ATTEMPTS
                else None
            )
            await db.execute(
                """UPDATE mcp_event_outbox SET due=?, payload=CASE WHEN ? IS NULL THEN NULL ELSE payload END
                   WHERE subscription_id=? AND event_id=? AND attempts=?""",
                (due, due, *key, attempt),
            )


async def delivery_worker():
    while True:
        try:
            for _ in range(8):
                if not await deliver_batch():
                    break
        except Exception:  # noqa: BLE001 - keep the worker alive without logging callback data
            logger.error("MCP event delivery cycle failed")
        await asyncio.sleep(5)


async def has_subscribers(user_id, name):
    if not enabled():
        return False
    try:
        async with store.database() as db:
            return bool(
                await store.one(
                    db,
                    "SELECT 1 FROM mcp_event_subscriptions WHERE user_id=? AND name=? AND expires>? LIMIT 1",
                    (user_id, name, time.time()),
                )
            )
    except aiosqlite.Error:
        logger.error("MCP subscriber lookup failed")
        return False

"""OAuth and MCP integration tests with real persistence, no school credentials/network."""

import asyncio
import base64
import hashlib
import time
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import HTTPException, Request

from api import agent_store as store
from api import agents, auth_db
from api import api as api_module
from api.agent_mcp import mcp


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.setattr(auth_db, "DB_PATH", str(tmp_path / "auth.db"))
    for name in ("DSB_SCHOOL_ID", "DSB_USERNAME", "DSB_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANIS_AGENT_ISSUER", "http://localhost:8000")
    monkeypatch.setenv("LANIS_AGENT_UI_ORIGIN", "http://localhost:5173")

    async def owner(request: Request):
        user = request.headers.get("X-Session-Token")
        if not user:
            raise HTTPException(401)
        return api_module.AuthSession(
            client=None, user_id=user, school_id="5201", username=user
        )

    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp
    from api.agent_mcp import TOOL_MODULES

    monkeypatch.setattr(
        api_module.sessions,
        "_get_or_create_schulportal_client",
        AsyncMock(return_value=SimpleNamespace(client=None)),
    )
    monkeypatch.setattr(
        agent_mcp,
        "fetch_module_access",
        lambda _: {
            "success": True,
            "modules": [{"usage": sorted({m for m in TOOL_MODULES.values() if m})}],
        },
    )

    api_module.app.dependency_overrides[agents.owner] = owner
    asyncio.run(auth_db.initialize())
    asyncio.run(
        auth_db.store_refresh_token("5201:alice", "5201", "alice", "fake-test-only")
    )
    asyncio.run(
        auth_db.store_refresh_token("5201:bob", "5201", "bob", "fake-test-only")
    )
    yield
    api_module.app.dependency_overrides.clear()


@asynccontextmanager
async def client():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=api_module.app),
        base_url="http://localhost:8000",
    ) as c:
        yield c


HEAD = {"X-Session-Token": "5201:alice"}
BOB = {"X-Session-Token": "5201:bob"}
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
    .decode()
    .rstrip("=")
)
CALLBACK = "https://agent.example/callback?existing=1"


async def request_grant(c, scopes="schoolwork:read timetable:read", approve=True, owner_headers=HEAD):
    registration = await c.post(
        "/oauth/register",
        json={"client_name": "Study agent", "redirect_uris": [CALLBACK]},
    )
    assert registration.status_code == 201, registration.text
    cid = registration.json()["client_id"]
    response = await c.get(
        "/oauth/authorize",
        params={
            "client_id": cid,
            "redirect_uri": CALLBACK,
            "code_challenge": CHALLENGE,
            "state": "agent-csrf-state",
            "scope": scopes,
            "resource": "http://localhost:8000/mcp",
        },
    )
    assert response.status_code == 303, response.text
    request_id = parse_qs(urlsplit(response.headers["location"]).query)["request"][0]
    details = await c.get("/agents/authorization/" + request_id, headers=owner_headers)
    assert details.json()["verified"] is False
    response = await c.post(
        "/agents/authorization/" + request_id,
        headers=owner_headers,
        json={"approve": approve, "scopes": scopes.split(), "name": "My study agent"},
    )
    assert response.status_code == 200, response.text
    query = parse_qs(urlsplit(response.json()["redirect_url"]).query)
    assert query["state"] == ["agent-csrf-state"]
    assert query["existing"] == ["1"]
    if approve:
        return cid, query["code"][0], request_id
    return cid, query["error"][0], request_id


async def exchange(c, cid, code, **extra):
    return await c.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": cid,
            "redirect_uri": CALLBACK,
            "code": code,
            "code_verifier": VERIFIER,
            **extra,
        },
    )


def test_oauth_pkce_permissions_revocation_and_account_isolation(environment):
    async def scenario():
        async with client() as c:
            cid, code, request_id = await request_grant(c)
            assert (
                await c.get("/agents/authorization/" + request_id, headers=HEAD)
            ).status_code == 410
            assert (
                await exchange(c, cid, code, code_verifier="x" * 64)
            ).status_code == 400
            assert (
                await exchange(c, cid, code, redirect_uri="https://evil.example")
            ).status_code == 400
            result = await exchange(c, cid, code)
            assert result.status_code == 200, result.text
            assert result.headers["cache-control"] == "no-store"
            token = result.json()["access_token"]
            assert (await agents.authenticate(token))["name"] == "My study agent"
            overview = (await c.get("/agents", headers=HEAD)).json()
            grant = overview["connections"][0]["id"]
            assert (await c.get("/agents", headers=BOB)).json()["connections"] == []
            assert (
                await c.patch(
                    "/agents/" + grant,
                    headers=BOB,
                    json={"name": "stolen", "scopes": ["schoolwork:read"]},
                )
            ).status_code == 404
            await c.delete("/agents/" + grant, headers=BOB)
            assert await agents.authenticate(token)
            assert (
                await c.patch(
                    "/agents/" + grant,
                    headers=HEAD,
                    json={"name": "Renamed", "scopes": ["messages:read"]},
                )
            ).status_code == 400
            assert (
                await c.patch(
                    "/agents/" + grant,
                    headers=HEAD,
                    json={"name": "Renamed", "scopes": ["schoolwork:read"]},
                )
            ).status_code == 200
            assert (await agents.authenticate(token))["scopes"] == ["schoolwork:read"]
            await c.delete("/agents/" + grant, headers=HEAD)
            assert await agents.authenticate(token) is None
            async with store.database() as db:
                rows = await store.one(
                    db,
                    "SELECT COUNT(*) AS count FROM agent_tokens WHERE id=?",
                    (store.digest(token),),
                )
                assert rows["count"] == 0

    asyncio.run(scenario())


def test_refresh_rotation_replay_and_independent_agents(environment):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            tokens = (await exchange(c, cid, code)).json()
            cid2, code2, _ = await request_grant(c)
            other = (await exchange(c, cid2, code2)).json()
            refresh = {
                "grant_type": "refresh_token",
                "client_id": cid,
                "refresh_token": tokens["refresh_token"],
            }
            response = await c.post("/oauth/token", data=refresh)
            assert response.status_code == 200
            rotated = response.json()
            assert tokens["refresh_token"] != rotated["refresh_token"]
            assert (await c.post("/oauth/token", data=refresh)).json()[
                "error"
            ] == "invalid_grant"
            assert await agents.authenticate(rotated["access_token"]) is None
            assert await agents.authenticate(other["access_token"])

    asyncio.run(scenario())


def test_discovery_validation_and_denial(environment):
    async def scenario():
        async with client() as c:
            metadata = (await c.get("/.well-known/oauth-authorization-server")).json()
            assert metadata["code_challenge_methods_supported"] == ["S256"]
            resource = (await c.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert resource["resource"].endswith("/mcp")
            assert (await c.get("/agents")).status_code == 401
            for uri in [
                "javascript:alert(1)",
                "http://remote.example/callback",
                "https://agent.example/cb#fragment",
                "https://user:password@agent.example/cb",
            ]:
                assert (
                    await c.post("/oauth/register", json={"redirect_uris": [uri]})
                ).status_code == 400
            cid, error, rid = await request_grant(c, approve=False)
            assert error == "access_denied"
            assert (await c.get("/agents", headers=HEAD)).json()["connections"] == []
            assert (
                await c.get("/agents/authorization/" + rid, headers=HEAD)
            ).status_code == 410
            params = {
                "client_id": cid,
                "redirect_uri": CALLBACK,
                "state": "state",
                "code_challenge": CHALLENGE,
            }
            for updates in [
                {"redirect_uri": "https://evil.example"},
                {"code_challenge_method": "plain"},
                {"scope": "admin"},
                {"resource": "https://evil.example/mcp"},
            ]:
                assert (
                    await c.get("/oauth/authorize", params={**params, **updates})
                ).status_code == 400

    asyncio.run(scenario())


def test_expiry_code_replay_and_account_cleanup(environment):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            tokens = (await exchange(c, cid, code)).json()
            assert (await exchange(c, cid, code)).status_code == 400
            assert await agents.authenticate(tokens["access_token"]) is None
            cid, code, _ = await request_grant(c)
            async with store.database(True) as db:
                await db.execute(
                    "UPDATE agent_tokens SET expires=? WHERE id=?",
                    (time.time() - 1, store.digest(code)),
                )
            assert (await exchange(c, cid, code)).status_code == 400
            cid, code, _ = await request_grant(c)
            tokens = (await exchange(c, cid, code)).json()
            await auth_db.delete_user_data("5201:alice")
            assert await agents.authenticate(tokens["access_token"]) is None
            assert await store.connections("5201:alice") == []

    asyncio.run(scenario())


def test_real_mcp_transport_scoped_discovery_and_revocation(environment):
    async def scenario():
        async with mcp.session_manager.run(), client() as c:
            unauth = await c.post(
                "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            )
            assert unauth.status_code == 401
            assert "resource_metadata=" in unauth.headers["www-authenticate"]
            cid, code, _ = await request_grant(c, scopes="schoolwork:read")
            tokens = (await exchange(c, cid, code)).json()
            headers = {
                "Authorization": "Bearer " + tokens["access_token"],
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-06-18",
            }
            init = await c.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "test-agent", "version": "1"},
                    },
                },
            )
            assert init.status_code == 200, init.text
            assert "LANIS" in init.text
            response = await c.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            )
            assert response.status_code == 200, response.text
            descriptors = response.json()["result"]["tools"]
            assert all(t["outputSchema"]["type"] == "object" for t in descriptors)
            names = {t["name"] for t in descriptors}
            assert names == {
                "lanis_connection",
                "lanis_courses",
                "lanis_course",
                "lanis_study_groups",
                "lanis_exams",
            }
            response = await c.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "lanis_connection", "arguments": {}},
                },
            )
            assert response.status_code == 200, response.text
            assert "Europe/Berlin" in response.text
            assert isinstance(response.json()["result"]["structuredContent"], dict)
            denied = await c.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "lanis_messages", "arguments": {}},
                },
            )
            assert denied.json()["result"]["isError"] is True
            assert "PERMISSION_REQUIRED" in denied.text
            grant = (await c.get("/agents", headers=HEAD)).json()["connections"][0][
                "id"
            ]
            await c.delete("/agents/" + grant, headers=HEAD)
            assert (
                await c.post(
                    "/mcp",
                    headers=headers,
                    json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
                )
            ).status_code == 401

    asyncio.run(scenario())


def test_schoolwork_projection_excludes_grades_and_attendance():
    from api.agent_mcp import course_payload

    original = {
        "success": True,
        "course_id": "42",
        "marks": ["private grade"],
        "attendance_summary": {"absent": 4},
        "entries": [
            {
                "entry_id": str(i),
                "date": "2026-10-22",
                "homework": "Read chapter 2",
                "attendance": "private",
            }
            for i in range(3)
        ],
    }
    first = course_payload(original, 0, 2)
    assert "marks" not in first and "attendance_summary" not in first
    assert first["next_offset"] == 2
    assert len(first["entries"]) == 2
    assert all("attendance" not in entry for entry in first["entries"])
    last = course_payload(original, first["next_offset"], 2)
    assert last["next_offset"] is None
    assert last["entries"][0]["entry_id"] == "2"
    assert (
        original["entries"][0]["attendance"] == "private"
    )  # Shared UI cache stays intact.


def test_rate_limit_and_authorization_request_expiry(environment):
    async def scenario():
        async with client() as c:
            registration = (
                await c.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
            ).json()
            response = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": registration["client_id"],
                    "redirect_uri": CALLBACK,
                    "state": "state",
                    "code_challenge": CHALLENGE,
                },
            )
            rid = parse_qs(urlsplit(response.headers["location"]).query)["request"][0]
            async with store.database(True) as db:
                await db.execute("UPDATE agent_requests SET expires=0")
            assert (
                await c.get("/agents/authorization/" + rid, headers=HEAD)
            ).status_code == 410
            assert (
                await c.post(
                    "/agents/authorization/" + rid,
                    headers=HEAD,
                    json={"approve": True, "scopes": ["schoolwork:read"]},
                )
            ).status_code == 410
            assert await store.rate_limit("test-limiter", 1, 60)
            assert not await store.rate_limit("test-limiter", 1, 60)

    asyncio.run(scenario())


def test_school_tool_holds_account_lifecycle_lease(environment, monkeypatch):
    """Account deletion cannot race a tool into recreating school caches."""
    from types import SimpleNamespace

    from api import agent_mcp
    from api.account_data import account_lifecycle_lock

    async def scenario():
        entered, release, deleting = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def identity(_scope=None):
            return {
                "id": "test-grant",
                "user_id": "5201:alice",
                "scopes": ["schoolwork:read"],
            }

        async def session(_user_id):
            return SimpleNamespace(client=None)

        async def read_school(auth):
            assert auth.session_id
            entered.set()
            await release.wait()
            return {"success": True}

        async def delete():
            lock = await account_lifecycle_lock("5201:alice")
            async with lock:
                deleting.set()

        monkeypatch.setattr(agent_mcp, "identity", identity)
        monkeypatch.setattr(
            api_module.sessions, "_get_or_create_schulportal_client", session
        )
        task = asyncio.create_task(agent_mcp.run("schoolwork:read", read_school))
        await asyncio.wait_for(entered.wait(), 3)
        deletion = asyncio.create_task(delete())
        await asyncio.sleep(0)
        assert not deleting.is_set()
        release.set()
        assert (await task)["success"] is True
        await deletion
        assert deleting.is_set()

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "failure, expected_error",
    [
        ("validation", "INVALID_REQUEST"),
        (400, "INVALID_REQUEST"),
        (404, "INVALID_REQUEST"),
        (409, "INVALID_REQUEST"),
        (422, "INVALID_REQUEST"),
        (429, "INVALID_REQUEST"),
        (499, "INVALID_REQUEST"),
        (401, "SCHOOL_SESSION_EXPIRED"),
        (403, "SCHOOL_SESSION_EXPIRED"),
        (500, "SCHOOL_UNAVAILABLE"),
        (503, "SCHOOL_UNAVAILABLE"),
        ("unexpected", "SCHOOL_UNAVAILABLE"),
    ],
)
@pytest.mark.parametrize("write", [False, True])
def test_school_tool_error_recovery(
    environment, monkeypatch, failure, expected_error, write
):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(return_value={"id": "test-grant", "user_id": "5201:alice"}),
        )
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=None)),
        )
        details = {"field": "period", "message": "Invalid lesson period"}

        async def fail(_auth):
            if failure == "validation":
                api_module.CustomLessonRequest(
                    date="2026-10-22", period="1", duration=0
                )
            elif isinstance(failure, int):
                raise HTTPException(failure, detail=details)
            else:
                raise RuntimeError("private session internals")

        result = await agent_mcp.run("timetable:write", fail, write=write)
        assert result["success"] is False
        if write and expected_error == "SCHOOL_UNAVAILABLE":
            assert result["error"] == "OUTCOME_UNKNOWN"
            assert "next_step" not in result
            assert "details" not in result
            return
        assert result["error"] == expected_error
        if expected_error == "INVALID_REQUEST":
            assert "next_step" not in result
            if failure == "validation":
                assert result["details"] == [
                    {
                        "type": "greater_than_equal",
                        "loc": ("duration",),
                        "msg": "Input should be greater than or equal to 1",
                    }
                ]
            else:
                assert result["details"] == details
        else:
            assert "details" not in result
            assert "next_step" not in result

    asyncio.run(scenario())


@pytest.mark.parametrize("approve", [True, False])
def test_real_browser_consent_does_not_upgrade_middleware_lock(environment, approve):
    async def scenario():
        api_module.app.dependency_overrides.pop(agents.owner)
        credentials = await auth_db.get_refresh_token_by_user_id("5201:alice")
        jwt = api_module.sessions.create_access_token(
            "5201:alice", "5201", "alice", credentials["session_id"]
        )
        async with client() as c:
            cid = (
                await c.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
            ).json()["client_id"]
            response = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": CALLBACK,
                    "state": "signed-browser-state",
                    "code_challenge": CHALLENGE,
                },
            )
            rid = parse_qs(urlsplit(response.headers["location"]).query)["request"][0]
            response = await asyncio.wait_for(
                c.post(
                    "/agents/authorization/" + rid,
                    headers={"X-Session-Token": jwt},
                    json={"approve": approve, "mode": "restricted"},
                ),
                2,
            )
            assert response.status_code == 200, response.text
            query = parse_qs(urlsplit(response.json()["redirect_url"]).query)
            assert ("code" if approve else "error") in query

    asyncio.run(scenario())


def test_token_exchange_and_rotation_with_unrelated_expired_browser_session(
    environment,
):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            async with store.database(True) as db:
                await db.execute(
                    "UPDATE refresh_tokens SET expires_at='2000-01-01 00:00:00' WHERE user_id='5201:bob'"
                )
            result = await asyncio.wait_for(exchange(c, cid, code), 2)
            assert result.status_code == 200, result.text
            rotated = await asyncio.wait_for(
                c.post(
                    "/oauth/token",
                    data={
                        "client_id": cid,
                        "grant_type": "refresh_token",
                        "refresh_token": result.json()["refresh_token"],
                    },
                ),
                2,
            )
            assert rotated.status_code == 200, rotated.text

    asyncio.run(scenario())


@pytest.mark.parametrize("mode", ["restricted", "full", "custom"])
def test_presets_are_enforced_on_server_and_custom_is_exact(environment, mode):
    async def scenario():
        async with client() as c:
            cid = (
                await c.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
            ).json()["client_id"]
            response = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": CALLBACK,
                    "state": "state",
                    "code_challenge": CHALLENGE,
                },
            )
            rid = parse_qs(urlsplit(response.headers["location"]).query)["request"][0]
            details = (await c.get("/agents/authorization/" + rid, headers=HEAD)).json()
            assert set(details["presets"]["full"]) == set(agents.SCOPES)
            assert not any(
                s in details["presets"]["restricted"]
                for s in [
                    "grades:read",
                    "profile:personal:read",
                    "meetings:read",
                    "attendance:read",
                    "messages:mark-read",
                    "messages:write",
                    "schoolwork:write",
                ]
            )
            selected = ["grades:read", "schoolwork:write"]
            result = await c.post(
                "/agents/authorization/" + rid,
                headers=HEAD,
                json={"approve": True, "mode": mode, "scopes": selected},
            )
            assert result.status_code == 200, result.text
            grant = (await c.get("/agents", headers=HEAD)).json()["connections"][0]
            expected = (
                agents.RESTRICTED_SCOPES
                if mode == "restricted"
                else list(agents.SCOPES)
                if mode == "full"
                else selected
            )
            assert set(grant["scopes"]) == set(expected)
            assert set(grant["requested_scopes"]) == set(agents.SCOPES)
            # Changes stay inside the original client's requested capability ceiling.
            change = await c.patch(
                "/agents/" + grant["id"],
                headers=HEAD,
                json={"name": "Updated", "mode": "custom", "scopes": ["calendar:read"]},
            )
            assert change.status_code == 200

    asyncio.run(scenario())


def test_legacy_full_preset_cannot_grant_events_after_rollback(environment, monkeypatch):
    import json

    monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")

    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c, agents.DEFAULT_SCOPES + " events:subscribe")
            token = (await exchange(c, cid, code)).json()["access_token"]
            grant = await agents.authenticate(token)
            route = "/agents/" + grant["id"]
            update = await c.patch(route, headers=HEAD, json={"name": "Agent", "mode": "full", "scopes": []})
            assert update.status_code == 200
            async with store.database(True) as db:
                row = await store.one(db, "SELECT data FROM agent_grants WHERE id=?", (grant["id"],))
                data = json.loads(row["data"])
                assert "events:subscribe" not in data["scopes"]
                # The rollback build copies the entire stored ceiling for Full Access.
                data["scopes"] = data["requested_scopes"]
                await db.execute("UPDATE agent_grants SET data=? WHERE id=?", (json.dumps(data), grant["id"]))
            assert set((await agents.authenticate(token))["scopes"]) == set(agents.SCOPES)
            connection = (await c.get("/agents", headers=HEAD)).json()["connections"][0]
            assert "events:subscribe" in connection["requested_scopes"]
            custom = ["messages:read", "events:subscribe"]
            update = await c.patch(route, headers=HEAD, json={"name": "Agent", "mode": "custom", "scopes": custom})
            assert update.status_code == 200
            assert (await agents.authenticate(token))["scopes"] == custom

    asyncio.run(scenario())


def test_full_preset_cannot_expand_client_requested_scope(environment):
    async def scenario():
        async with client() as c:
            cid = (
                await c.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
            ).json()["client_id"]
            response = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": CALLBACK,
                    "state": "state",
                    "code_challenge": CHALLENGE,
                    "scope": "calendar:read",
                },
            )
            rid = parse_qs(urlsplit(response.headers["location"]).query)["request"][0]
            response = await c.post(
                "/agents/authorization/" + rid,
                headers=HEAD,
                json={"approve": True, "mode": "full"},
            )
            assert response.status_code == 400

    asyncio.run(scenario())


def test_restricted_message_read_never_fetches_or_marks_conversation(
    environment, monkeypatch
):
    from api import agent_mcp

    async def scenario():
        async def identity(scope=None):
            assert scope == "messages:read"
            return {"id": "test", "user_id": "5201:alice", "scopes": ["messages:read"]}

        async def cache(*_args):
            return None

        async def forbidden_fetch(*_args, **_kwargs):
            raise AssertionError("Read-only tool fetched a conversation")

        monkeypatch.setattr(agent_mcp, "identity", identity)
        monkeypatch.setattr(api_module.sessions, "get_cached", cache)
        monkeypatch.setattr(api_module, "get_conversation", forbidden_fetch)
        result = await agent_mcp.lanis_message("conversation-1")
        assert result["error"] == "MESSAGE_NOT_CACHED"

    asyncio.run(scenario())


def test_personal_profile_requires_fresh_sensitive_permission(environment, monkeypatch):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        # Existing profile:read grants permit module discovery, not personal data.
        allowed = set(agents.RESTRICTED_SCOPES) | {"profile:read"}

        async def identity(scope=None):
            if scope and scope not in allowed:
                raise ValueError("PERMISSION_REQUIRED")
            return {"id": "test", "user_id": "5201:alice", "scopes": list(allowed)}

        monkeypatch.setattr(agent_mcp, "identity", identity)
        profile = AsyncMock(return_value={"success": True, "data": {"klasse": "9C", "name": "Alice"}})
        monkeypatch.setattr(api_module, "get_user_data", profile)
        names = {t.name for t in await agent_mcp.permitted_tools()}
        assert "lanis_modules" in names
        assert "lanis_profile" not in names
        tool = mcp._tool_manager.get_tool("lanis_profile")
        with pytest.raises(ValueError, match="PERMISSION_REQUIRED"):
            await tool.fn()
        profile.assert_not_called()

        allowed.add("profile:personal:read")
        assert "lanis_profile" in {t.name for t in await agent_mcp.permitted_tools()}
        expected = {
            "success": True,
            "class": "9C",
            "privacy_notice": "Other profile fields are withheld for privacy.",
        }
        assert await tool.fn() == expected
        profile.assert_awaited_once()
        for value in (None, "9C Alice", {"name": "Alice"}, "01.02.2010"):
            profile.return_value = {"success": True, "data": {"klasse": value}}
            assert await tool.fn() == {**expected, "class": None}
        profile.return_value = {"success": False, "error": "Alice", "data": {"id": 42}}
        assert await tool.fn() == {"success": False, "error": "PROFILE_UNAVAILABLE"}

    assert agents.SCOPES["profile:personal:read"]["sensitive"]
    assert "profile:personal:read" not in agents.RESTRICTED_SCOPES
    asyncio.run(scenario())


def test_write_and_sensitive_tools_enforce_separate_permissions(
    environment, monkeypatch
):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        allowed = set(agents.RESTRICTED_SCOPES)

        async def identity(scope=None):
            if scope and scope not in allowed:
                raise ValueError("PERMISSION_REQUIRED")
            return {
                "id": "test-grant",
                "user_id": "5201:alice",
                "scopes": list(allowed),
            }

        async def session(_user):
            return SimpleNamespace(client=None)

        monkeypatch.setattr(agent_mcp, "identity", identity)
        monkeypatch.setattr(
            api_module.sessions, "_get_or_create_schulportal_client", session
        )
        writer = AsyncMock(return_value={"success": True})
        monkeypatch.setattr(api_module, "meinunterricht_homework_done", writer)
        tool = mcp._tool_manager.get_tool("lanis_set_homework")
        with pytest.raises(ValueError, match="PERMISSION_REQUIRED"):
            await tool.fn(course_id="42", entry_id="1", done=True)
        writer.assert_not_called()
        allowed.add("schoolwork:write")
        assert (await tool.fn(course_id="42", entry_id="1", done=True))[
            "success"
        ] is True
        writer.assert_awaited_once()
        assert writer.call_args.kwargs["auth"].user_id == "5201:alice"
        assert not tool.annotations.readOnlyHint
        assert (
            mcp._tool_manager.get_tool("lanis_open_message").annotations.readOnlyHint
            is False
        )
        assert (
            mcp._tool_manager.get_tool(
                "lanis_delete_submission_file"
            ).annotations.destructiveHint
            is True
        )
        with pytest.raises(ValueError, match="PERMISSION_REQUIRED"):
            await mcp._tool_manager.get_tool("lanis_grades").fn(course_id="42")
        allowed.add("grades:read")
        monkeypatch.setattr(
            api_module,
            "meinunterricht_course",
            AsyncMock(
                return_value={
                    "success": True,
                    "marks": ["A"],
                    "attendance_summary": {"absent": 2},
                    "entries": [],
                }
            ),
        )
        result = await mcp._tool_manager.get_tool("lanis_grades").fn(course_id="42")
        assert result == {"success": True, "course_id": "42", "marks": ["A"]}

    asyncio.run(scenario())


def test_file_download_is_bounded_and_closes_stream():
    from types import SimpleNamespace

    from api.agent_tools import download_file

    closed = []

    def oversized():
        try:
            yield b"x" * (2 * 1024 * 1024)
            yield b"x"
        finally:
            closed.append(True)

    client = SimpleNamespace(
        dateispeicher_download_file=lambda _id: {"success": True, "stream": oversized()}
    )
    assert download_file(client, 1)["error"] == "FILE_TOO_LARGE"
    assert closed == [True]
    client.dateispeicher_download_file = lambda _id: {
        "success": True,
        "content": b"homework",
        "content_type": "text/plain",
        "filename": "task.txt",
    }
    assert download_file(client, 1) == {
        "success": True,
        "filename": "task.txt",
        "mime_type": "text/plain",
        "text": "homework",
    }


def test_custom_backend_metadata_consent_and_refresh_are_issuer_bound(
    environment, monkeypatch
):
    monkeypatch.setenv("LANIS_AGENT_ISSUER", "https://school-api.example")
    monkeypatch.setenv("LANIS_AGENT_UI_ORIGIN", "https://school-ui.example")

    async def scenario():
        async with client() as c:
            metadata = (await c.get("/.well-known/oauth-authorization-server")).json()
            assert metadata["issuer"] == "https://school-api.example"
            assert (
                metadata["token_endpoint"] == "https://school-api.example/oauth/token"
            )
            resource = (await c.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert resource["resource"] == "https://school-api.example/mcp"
            cid = (
                await c.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
            ).json()["client_id"]
            response = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": CALLBACK,
                    "state": "custom-state",
                    "code_challenge": CHALLENGE,
                    "resource": "https://school-api.example/mcp",
                },
            )
            target = urlsplit(response.headers["location"])
            assert target.scheme == "https" and target.netloc == "school-ui.example"
            query = parse_qs(target.query)
            assert query["issuer"] == ["https://school-api.example"]
            rid = query["request"][0]
            approval = await c.post(
                "/agents/authorization/" + rid,
                headers=HEAD,
                json={"approve": True, "mode": "restricted"},
            )
            code = parse_qs(urlsplit(approval.json()["redirect_url"]).query)["code"][0]
            wrong = await exchange(
                c, cid, code, resource="https://different-api.example/mcp"
            )
            assert (
                wrong.status_code == 400 and wrong.json()["error"] == "invalid_target"
            )
            tokens = await exchange(
                c, cid, code, resource="https://school-api.example/mcp"
            )
            assert tokens.status_code == 200, tokens.text
            overview = (await c.get("/agents", headers=HEAD)).json()
            assert overview["mcp_url"] == "https://school-api.example/mcp"
            assert len(overview["connections"]) == 1

    asyncio.run(scenario())


def test_custom_frontend_cors_and_mcp_discovery_use_operator_origins():
    import os
    import subprocess
    import sys

    code = """
from fastapi.testclient import TestClient
from api.api import app
from api.agent_mcp import mcp
client=TestClient(app,base_url="https://school-api.example")
response=client.options("/agents/authorization/request",headers={"Origin":"https://school-ui.example","Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"X-Session-Token,Content-Type"})
assert response.status_code==200,response.text
assert response.headers["access-control-allow-origin"]=="https://school-ui.example"
assert str(mcp.settings.auth.issuer_url).rstrip("/")=="https://school-api.example"
assert str(mcp.settings.auth.resource_server_url)=="https://school-api.example/mcp"
response=client.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/list"})
assert response.status_code==401,response.text
assert "https://school-api.example/.well-known/oauth-protected-resource/mcp" in response.headers["www-authenticate"]
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        env={
            **os.environ,
            "LANIS_AGENT_ISSUER": "https://school-api.example",
            "LANIS_AGENT_UI_ORIGIN": "https://school-ui.example",
        },
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_agent_lesson_patch_preserves_details_and_timetable_reads_overrides(
    environment, monkeypatch
):
    from types import SimpleNamespace

    from api import agent_mcp

    async def scenario():
        async def identity(scope=None):
            return {
                "id": "lesson-test",
                "user_id": "5201:alice",
                "scopes": ["timetable:read", "timetable:write"],
            }

        async def session(_user):
            return SimpleNamespace(
                client=SimpleNamespace(stundenplan_get_plan=lambda: {"success": True})
            )

        monkeypatch.setattr(agent_mcp, "identity", identity)
        monkeypatch.setattr(
            api_module.sessions, "_get_or_create_schulportal_client", session
        )
        await auth_db.save_custom_lesson(
            "5201:alice",
            {
                "date": "2026-10-19",
                "period": "1–2",
                "subject": "Math",
                "teacher": "Teacher",
                "room": "Old",
                "info": "Keep notes",
                "class_name": "Class",
                "start_time": "08:00",
                "end_time": "09:30",
                "duration": 2,
                "week_type": "A",
                "course_id": "42",
                "removed": False,
            },
        )
        edit = mcp._tool_manager.get_tool("lanis_update_lesson")
        assert edit.annotations.destructiveHint is True
        result = await edit.fn(date="2026-10-26", period="1", room="New")
        lesson = result["lesson"]
        assert lesson["room"] == "New"
        assert lesson["period"] == "1–2"
        assert lesson["date"] == "2026-10-19"
        assert len(await auth_db.get_custom_lessons("5201:alice")) == 1
        for key, expected in {
            "subject": "Math",
            "info": "Keep notes",
            "duration": 2,
            "course_id": "42",
            "start_time": "08:00",
            "end_time": "09:30",
        }.items():
            assert lesson[key] == expected
        # Force overlapping edits; neither may restore the other's old field.
        await asyncio.gather(
            edit.fn(date="2026-10-19", period="1", room="Parallel room"),
            edit.fn(date="2026-10-19", period="1", teacher="Parallel teacher"),
        )
        saved = (await auth_db.get_custom_lessons("5201:alice"))[0]
        assert saved["room"] == "Parallel room"
        assert saved["teacher"] == "Parallel teacher"
        assert saved["info"] == "Keep notes"
        read = await agent_mcp.lanis_timetable()
        assert read["custom_lessons"][0]["room"] == "Parallel room"
        await edit.fn(date="2026-10-19", period="1", removed=True)
        assert (await agent_mcp.lanis_timetable())["custom_lessons"][0][
            "removed"
        ] is True

    asyncio.run(scenario())


def test_token_scope_ceiling_resubmission_never_expands_user_grant(environment):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c, agents.DEFAULT_SCOPES)
            grant = (await c.get("/agents", headers=HEAD)).json()["connections"][0]
            restricted = list(agents.RESTRICTED_SCOPES)
            changed = await c.patch(
                "/agents/" + grant["id"],
                headers=HEAD,
                json={"name": "Restricted", "scopes": restricted},
            )
            assert changed.status_code == 200
            response = await exchange(c, cid, code, scope=agents.DEFAULT_SCOPES)
            assert response.status_code == 200
            tokens = response.json()
            for requested in ["schoolwork:read", agents.DEFAULT_SCOPES]:
                assert set(tokens["scope"].split()) == set(restricted)
                assert set(
                    (await agents.authenticate(tokens["access_token"]))["scopes"]
                ) == set(restricted)
                response = await c.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": cid,
                        "refresh_token": tokens["refresh_token"],
                        "scope": requested,
                    },
                )
                assert response.status_code == 200, response.text
                tokens = response.json()
            assert set(tokens["scope"].split()) == set(restricted)

    asyncio.run(scenario())


def test_token_rate_limits_isolate_clients_and_guard_missing_peer(environment):
    async def scenario():
        # No ASGI peer is valid for in-process transports and some deployments.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api_module.app, client=None),
            base_url="http://localhost:8000",
        ) as c:
            registration = await c.post(
                "/oauth/register",
                json={"client_name": "No peer", "redirect_uris": [CALLBACK]},
            )
            assert registration.status_code == 201
            authorization = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": registration.json()["client_id"],
                    "redirect_uri": CALLBACK,
                    "code_challenge": CHALLENGE,
                    "state": "no-peer-state",
                    "scope": "schoolwork:read",
                    "resource": "http://localhost:8000/mcp",
                },
            )
            assert authorization.status_code == 303, authorization.text

            for _ in range(120):
                assert await store.rate_limit(
                    "token-client:" + store.digest("busy-client"), 120, 60
                )
            request = {
                "grant_type": "refresh_token",
                "client_id": "busy-client",
                "refresh_token": "invalid",
            }
            assert (await c.post("/oauth/token", data=request)).status_code == 400
            request["client_id"] = "other-client"
            assert (await c.post("/oauth/token", data=request)).status_code == 400
            # The independent IP bucket still stops callers rotating client IDs.
            async with store.database(True) as db:
                await db.execute(
                    "INSERT OR REPLACE INTO agent_rate_limits VALUES (?,?,?)",
                    (store.digest("token-ip:unknown"), 2000, time.time() + 60),
                )
            request["client_id"] = "third-client"
            assert (await c.post("/oauth/token", data=request)).status_code == 429

    asyncio.run(scenario())


def test_invalid_token_requests_cannot_charge_another_clients_limit(environment):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(
                    app=api_module.app, client=("198.51.100.7", 1234)
                ),
                base_url="http://localhost:8000",
            ) as attacker:
                for _ in range(121):
                    response = await attacker.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "client_id": cid,
                            "refresh_token": "not-a-token",
                        },
                    )
                    assert response.status_code == 400
                response = await exchange(attacker, cid, code, code_verifier="x" * 64)
                assert response.status_code == 400
            async with store.database() as db:
                assert (
                    await store.one(
                        db,
                        "SELECT count FROM agent_rate_limits WHERE id=?",
                        (store.digest("token-client:" + store.digest(cid)),),
                    )
                    is None
                )
            issued = await exchange(c, cid, code)
            assert issued.status_code == 200
            tokens = issued.json()
            refresh = await c.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": cid,
                    "refresh_token": tokens["refresh_token"],
                },
            )
            assert refresh.status_code == 200
            # Authenticated traffic is still bounded and rejection consumes no code.
            async with store.database(True) as db:
                await db.execute(
                    "INSERT OR REPLACE INTO agent_rate_limits VALUES (?,?,?)",
                    (
                        store.digest("token-client:" + store.digest(cid)),
                        120,
                        time.time() + 60,
                    ),
                )
            retry = await c.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": cid,
                    "refresh_token": refresh.json()["refresh_token"],
                },
            )
            assert retry.status_code == 429

    asyncio.run(scenario())


def test_dotenv_loaded_before_mcp_construction(tmp_path):
    import os
    import subprocess
    import sys

    config = tmp_path / ".env"
    config.write_text(
        "LANIS_AGENT_ISSUER=https://dotenv-api.example\nLANIS_AGENT_UI_ORIGIN=https://dotenv-ui.example\n"
    )
    code = """
import os, sys
import dotenv
original = dotenv.load_dotenv
dotenv.load_dotenv = lambda *a, **kw: original(dotenv_path=sys.argv[1])
from api.api import app
from api.agent_mcp import mcp
from fastapi.testclient import TestClient
assert str(mcp.settings.auth.issuer_url).rstrip('/') == 'https://dotenv-api.example'
assert str(mcp.settings.auth.resource_server_url) == 'https://dotenv-api.example/mcp'
assert 'dotenv-api.example' in mcp.settings.transport_security.allowed_hosts
assert 'https://dotenv-ui.example' in mcp.settings.transport_security.allowed_origins
client = TestClient(app, base_url='https://dotenv-api.example')
metadata = client.get('/.well-known/oauth-authorization-server').json()
assert metadata['issuer'] == 'https://dotenv-api.example'
response = client.post('/mcp', json={'jsonrpc':'2.0','id':1,'method':'tools/list'})
assert response.status_code == 401, response.text
assert 'https://dotenv-api.example/.well-known/oauth-protected-resource/mcp' in response.headers['www-authenticate']
"""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"LANIS_AGENT_ISSUER", "LANIS_AGENT_UI_ORIGIN"}
    }
    result = subprocess.run(
        [sys.executable, "-c", code, str(config)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("badge", ["A", "Q1"])
@pytest.mark.parametrize("personal_plan", [True, False])
def test_first_agent_lesson_edit_preserves_portal_details(
    environment, monkeypatch, badge, personal_plan
):
    from types import SimpleNamespace

    from api import agent_mcp

    async def scenario():
        async def identity(scope=None):
            return {
                "id": "first-edit",
                "user_id": "5201:alice",
                "scopes": ["timetable:write"],
            }

        original = {
            "stunde": 1,
            "name": "Math",
            "teacher": "Teacher",
            "room": "Old",
            "duration": 2,
            "start_time": {"hour": 8, "minute": 0},
            "end_time": {"hour": 9, "minute": 30},
            "info": "Notes",
            "class_name": "9A",
            "course_id": "42",
            "badge": badge,
        }
        plan = {
            "success": True,
            "plan_for_own": [[original]] if personal_plan else None,
            "plan_for_all": [[original]],
        }

        async def session(_user):
            return SimpleNamespace(
                client=SimpleNamespace(stundenplan_get_plan=lambda: plan)
            )

        monkeypatch.setattr(agent_mcp, "identity", identity)
        monkeypatch.setattr(
            api_module.sessions, "_get_or_create_schulportal_client", session
        )
        edit = mcp._tool_manager.get_tool("lanis_update_lesson")
        result = await edit.fn(date="2026-10-19", period="1", room="New")
        assert result["success"] is True, result
        saved = result["lesson"]
        for key, expected in {
            "subject": "Math",
            "teacher": "Teacher",
            "room": "New",
            "duration": 2,
            "start_time": "08:00",
            "end_time": "09:30",
            "course_id": "42",
            "info": "Notes",
            "week_type": "A" if badge == "A" else None,
        }.items():
            assert saved[key] == expected
        assert original["room"] == "Old"
        again = await edit.fn(date="2026-10-26", period="1", teacher="New teacher")
        assert again["success"] is True
        assert again["lesson"]["date"] == "2026-10-19"
        assert again["lesson"]["room"] == "New"
        assert again["lesson"]["teacher"] == "New teacher"
        assert len(await auth_db.get_custom_lessons("5201:alice")) == 1

        # The same first-time edit is safe for another user; no overrides are shared.
        assert await auth_db.get_custom_lessons("5201:bob") == []
        plan["plan_for_own"] = [[], [original, dict(original, name="Other")]]
        ambiguous = await edit.fn(date="2026-10-20", period="1", teacher="Changed")
        assert ambiguous["error"] == "INVALID_REQUEST"
        assert len(await auth_db.get_custom_lessons("5201:alice")) == 1

    asyncio.run(scenario())


def test_empty_personal_plan_does_not_seed_another_classes_lesson():
    from api.agent_tools import portal_lesson_defaults

    portal = [[{"stunde": 1, "name": "Other class", "teacher": "Other"}]]
    for own in ([], [[]]):
        assert (
            portal_lesson_defaults(
                {"success": True, "plan_for_own": own, "plan_for_all": portal},
                "2026-10-19",
                "1",
            )
            == {}
        )
    for plan in (
        {"success": True, "plan_for_all": portal},
        {"success": True, "plan_for_own": None, "plan_for_all": portal},
    ):
        assert (
            portal_lesson_defaults(plan, "2026-10-19", "1")["subject"] == "Other class"
        )


@pytest.mark.parametrize("omitted", ["code_challenge", "state"])
def test_missing_authorization_parameters_return_oauth_error(environment, omitted):
    async def scenario():
        async with client() as c:
            params = {
                "client_id": "unused",
                "redirect_uri": CALLBACK,
                "code_challenge": CHALLENGE,
                "state": "state",
            }
            params.pop(omitted)
            response = await c.get("/oauth/authorize", params=params)
            assert response.status_code == 400
            assert response.json()["error"] == "invalid_request"
            assert response.headers["cache-control"] == "no-store"

    asyncio.run(scenario())


def test_successful_write_survives_metadata_database_failure(
    environment, monkeypatch, caplog
):
    import sqlite3
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(return_value={"id": "test", "user_id": "5201:alice"}),
        )
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=None)),
        )
        result = {"success": True, "message_id": "sent-once"}
        writes = []

        @asynccontextmanager
        async def failed_database(*args, **kwargs):
            raise sqlite3.OperationalError("database is locked")
            yield  # pragma: no cover

        async def send(_auth):
            writes.append("sent")
            monkeypatch.setattr(store, "database", failed_database)
            return result

        assert await agent_mcp.run("messages:write", send, write=True) is result
        assert writes == ["sent"]
        assert "Could not record agent last_used" in caplog.text

    asyncio.run(scenario())


def test_registration_reclaims_idle_capacity_without_breaking_pending_consent(
    environment,
):
    import json

    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            async with store.database(True) as db:
                await db.executemany(
                    "INSERT INTO agent_clients VALUES(?,?,?)",
                    [
                        (
                            f"idle-{i:05}",
                            json.dumps(
                                {"client_name": "Idle", "redirect_uris": [CALLBACK]}
                            ),
                            time.time() + 86400,
                        )
                        for i in range(9999)
                    ],
                )
            pending = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": "idle-00000",
                    "redirect_uri": CALLBACK,
                    "code_challenge": CHALLENGE,
                    "state": "pending-state",
                    "scope": "schoolwork:read",
                },
            )
            assert pending.status_code == 303
            rid = parse_qs(urlsplit(pending.headers["location"]).query)["request"][0]
            registered = await c.post(
                "/oauth/register",
                json={"client_name": "New", "redirect_uris": [CALLBACK]},
            )
            assert registered.status_code == 201
            async with store.database() as db:
                assert (
                    await store.one(db, "SELECT COUNT(*) AS count FROM agent_clients")
                )["count"] == 9001
                assert await store.one(
                    db, "SELECT id FROM agent_clients WHERE id=?", (cid,)
                )
                assert (
                    await store.one(
                        db, "SELECT id FROM agent_clients WHERE id=?", ("idle-00000",)
                    )
                    is None
                )
            assert (await exchange(c, cid, code)).status_code == 200
            approval = await c.post(
                "/agents/authorization/" + rid,
                headers=HEAD,
                json={
                    "approve": True,
                    "scopes": ["schoolwork:read"],
                    "name": "Pending",
                },
            )
            assert approval.status_code == 200
            pending_code = parse_qs(urlsplit(approval.json()["redirect_url"]).query)[
                "code"
            ][0]
            assert (await exchange(c, "idle-00000", pending_code)).status_code == 200

    asyncio.run(scenario())


def test_recurring_lesson_exact_match_and_ambiguous_fallback(environment):
    async def scenario():
        for period, room in [("1", "Single"), ("1–2", "Double")]:
            await auth_db.save_custom_lesson(
                "5201:alice",
                {
                    "date": "2026-10-19",
                    "period": period,
                    "subject": "Math",
                    "room": room,
                },
            )
        saved = await auth_db.save_custom_lesson(
            "5201:alice",
            {"date": "2026-10-26", "period": "1–2", "teacher": "Changed"},
            merge_and_validate=lambda values: values,
        )
        assert saved["period"] == "1–2"
        assert saved["room"] == "Double"
        before = await auth_db.get_custom_lessons("5201:alice")
        assert next(row for row in before if row["period"] == "1")["teacher"] == ""
        with pytest.raises(HTTPException) as error:
            await auth_db.save_custom_lesson(
                "5201:alice",
                {"date": "2026-11-02", "period": "1–3", "room": "Wrong"},
                merge_and_validate=lambda values: values,
            )
        assert error.value.status_code == 422
        assert await auth_db.get_custom_lessons("5201:alice") == before

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "redirect",
    [
        "http://school.example/callback",
        "javascript:alert(1)",
        "https://user:pass@example.com/cb",
        "https://[broken",
    ],
)
def test_registration_invalid_redirect_has_oauth_error(environment, redirect):
    async def scenario():
        async with client() as c:
            result = await c.post("/oauth/register", json={"redirect_uris": [redirect]})
            assert result.status_code == 400
            assert result.json()["error"] == "invalid_redirect_uri"
            assert result.headers["cache-control"] == "no-store"

    asyncio.run(scenario())


def test_preferences_validation_runs_after_permission_check(environment, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        identity = AsyncMock(return_value={"id": "test", "user_id": "5201:alice"})
        monkeypatch.setattr(agent_mcp, "identity", identity)
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=None)),
        )
        tool = mcp._tool_manager.get_tool("lanis_update_preferences")
        result = await tool.fn(updates={"appearance": {"theme_mode": "invalid"}})
        assert result["error"] == "INVALID_REQUEST"
        identity.assert_awaited_with("preferences:write")
        identity.side_effect = HTTPException(403, "Not permitted")
        with pytest.raises(HTTPException) as error:
            await tool.fn(updates={"appearance": {"theme_mode": "invalid"}})
        assert error.value.status_code == 403

    asyncio.run(scenario())


@pytest.mark.parametrize("refresh", [False, True])
def test_concurrent_credential_redemption_has_single_winner(environment, refresh):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            if refresh:
                tokens = (await exchange(c, cid, code)).json()

                async def redeem():
                    return await c.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "client_id": cid,
                            "refresh_token": tokens["refresh_token"],
                        },
                    )
            else:

                async def redeem():
                    return await exchange(c, cid, code)

            responses = await asyncio.gather(redeem(), redeem())
            assert sorted(r.status_code for r in responses) == [200, 400]
            winner = next(r for r in responses if r.status_code == 200)
            assert await agents.authenticate(winner.json()["access_token"]) is None

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "methods, expected",
    [
        (["stundenplan_get_plan"], {"lanis_timetable", "lanis_update_lesson"}),
        (["vertretungsplan_get_plan"], {"lanis_substitutions"}),
        (["lerngruppen_get_overview"], {"lanis_study_groups", "lanis_exams"}),
        ([], set()),
    ],
)
def test_module_discovery_is_independent_of_shared_scopes(
    environment, monkeypatch, methods, expected
):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": list(agents.SCOPES),
                }
            ),
        )
        monkeypatch.setattr(
            agent_mcp,
            "fetch_module_access",
            lambda _: {"success": True, "modules": [{"usage": methods}]},
        )
        tools = {t.name for t in await agent_mcp.permitted_tools()}
        assert tools == expected | {
            "lanis_connection",
            "lanis_profile",
            "lanis_modules",
            "lanis_preferences",
            "lanis_update_preferences",
        }

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "name, arguments",
    [
        ("lanis_substitutions", {}),
        ("lanis_message", {"conversation_id": "42"}),
        ("lanis_set_homework", {"course_id": "42", "entry_id": "1", "done": True}),
    ],
)
def test_hidden_module_cannot_be_called_directly(
    environment, monkeypatch, name, arguments
):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": list(agents.SCOPES),
                }
            ),
        )
        monkeypatch.setattr(
            agent_mcp, "fetch_module_access", lambda _: {"success": True, "modules": []}
        )
        operation = AsyncMock(
            side_effect=AssertionError("Unavailable module must not execute")
        )
        monkeypatch.setattr(api_module, "get_vertretungsplan", operation)
        monkeypatch.setattr(api_module.sessions, "get_cached", operation)
        monkeypatch.setattr(api_module, "meinunterricht_homework_done", operation)
        registered = mcp._tool_manager.get_tool(name)
        assert (await registered.fn(**arguments))["error"] == "MODULE_UNAVAILABLE"
        operation.assert_not_called()

    asyncio.run(scenario())


def test_module_lookup_failure_fails_closed_before_write(environment, monkeypatch):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": list(agents.SCOPES),
                }
            ),
        )
        monkeypatch.setattr(
            agent_mcp, "fetch_module_access", lambda _: {"success": False}
        )
        assert {t.name for t in await agent_mcp.permitted_tools()} == {
            "lanis_connection",
            "lanis_profile",
            "lanis_modules",
            "lanis_preferences",
            "lanis_update_preferences",
        }
        registered = mcp._tool_manager.get_tool("lanis_set_homework")
        assert (await registered.fn(course_id="42", entry_id="1", done=True))[
            "error"
        ] == "SCHOOL_UNAVAILABLE"

    asyncio.run(scenario())


def test_exam_tool_uses_lerngruppen_not_calendar(environment, monkeypatch):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": list(agents.SCOPES),
                }
            ),
        )
        source = AsyncMock(
            return_value={
                "success": True,
                "exams": [
                    {
                        "id": "internal-id",
                        "course_sys_id": "internal-course-code",
                        "course_name": "Geschichte",
                        "date": "2026-12-08",
                        "type": "Arbeit",
                        "duration_label": "60 Minuten",
                        "hours": "1.–2. Stunde",
                        "teacher": "PRIVATE-TEACHER",
                    },
                    {"date": "2026-11-05", "type": "Lernkontrolle"},
                    {"date": None, "type": "Arbeit"},
                ],
                "grades": ["must not leak"],
            }
        )
        monkeypatch.setattr(api_module, "get_lerngruppen", source)
        calendar = AsyncMock(side_effect=AssertionError("Wrong exam source"))
        monkeypatch.setattr(api_module, "get_calendar_events", calendar)
        registered = mcp._tool_manager.get_tool("lanis_exams")
        result = await registered.fn()
        assert result["source"] == "lerngruppen"
        assert result["exams"] == [
            {"date": "2026-11-05", "type": "Lernkontrolle"},
            {
                "course_name": "Geschichte",
                "date": "2026-12-08",
                "type": "Arbeit",
                "duration_label": "60 Minuten",
                "hours": "1.–2. Stunde",
            },
            {"date": None, "type": "Arbeit"},
        ]
        assert "grades" not in result
        calendar.assert_not_called()

    asyncio.run(scenario())


def test_calendar_tools_project_live_results_without_mutating_cache(environment, monkeypatch):
    from copy import deepcopy
    from unittest.mock import AsyncMock

    from api import agent_mcp
    from schulportal_hessen.applets.kalender.api import _normalize_event_payload

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "calendar-test",
                    "user_id": "5201:alice",
                    "scopes": ["calendar:read"],
                }
            ),
        )
        portal_event = {
            "Id": 42,
            "Category": 1,
            "allDay": False,
            "title": "Geschichte-Arbeit",
            "start": {"date": "2026-12-08 09:40:00", "teacher": "PRIVATE-TEACHER"},
            "end": "2026-12-08T10:40:00",
            "description": '<p data-teacher="PRIVATE-TEACHER">Quellenanalyse</p>',
            "teacher_code": "PRIVATE-TEACHER",
            "location": "Building B",
            "room": {"owner": "PRIVATE-TEACHER"},
            "properties": {
                "Lehrkraft": "PRIVATE-TEACHER",
                "Fach": "Geschichte",
                "Klasse": "9C",
                "Raum": "B204",
                "Ort": {"owner": "PRIVATE-TEACHER"},
                "Dauer": "60 Minuten",
            },
        }
        upstream = {
            "success": True,
            "events": _normalize_event_payload([portal_event]),
            "raw": [portal_event],
            "filters": {"year": 2026, "view_id": "school", "key": "PRIVATE-KEY"},
            "groups": [{"teacher": "PRIVATE-TEACHER"}],
        }
        original = deepcopy(upstream)
        events = AsyncMock(return_value=upstream)
        monkeypatch.setattr(api_module, "get_calendar_events", events)
        listed = await mcp._tool_manager.get_tool("lanis_calendar").fn(year=2026)
        schedule = {
            "id": "42",
            "category": 1,
            "all_day": False,
            "title": "Geschichte-Arbeit",
            "start": "2026-12-08 09:40:00",
            "end": "2026-12-08T10:40:00",
            "properties": {
                "Fach": "Geschichte",
                "Klasse": "9C",
                "Raum": "B204",
                "Dauer": "60 Minuten",
                "location": "Building B",
            },
        }
        assert listed == {
            "success": True,
            "events": [schedule],
            "count": 1,
            "filters": {"year": 2026, "view_id": "school"},
        }
        assert upstream == original

        views = AsyncMock(
            return_value={
                "success": True,
                "calendar": {"first_id": "school", "key": "PRIVATE-KEY"},
                "categories": [{"id": 1, "name": "Klausuren", "logo": "PRIVATE-URL"}],
                "export_links": [{"url": "PRIVATE-URL"}],
            }
        )
        monkeypatch.setattr(api_module, "get_calendar_overview", views)
        assert await mcp._tool_manager.get_tool("lanis_calendar_views").fn() == {
            "success": True,
            "calendar": {"first_id": "school"},
            "categories": [{"id": 1, "name": "Klausuren"}],
        }

        detail = AsyncMock(return_value={"success": True, "event": portal_event})
        monkeypatch.setattr(api_module, "get_calendar_event", detail)
        tool = mcp._tool_manager.get_tool("lanis_calendar_event")
        assert await tool.fn(event_id="42", view_id="school") == {
            "success": True,
            "event": {**schedule, "description": "Quellenanalyse"},
        }

        detail.return_value = {"success": False, "error": "PRIVATE-URL"}
        assert await tool.fn(event_id="42") == {
            "success": False,
            "error": "SCHOOL_UNAVAILABLE",
        }
        events.return_value = {"success": True, "events": []}
        assert (await mcp._tool_manager.get_tool("lanis_calendar").fn(year=2026))["events"] == []

    asyncio.run(scenario())


def test_connector_branding_is_served_locally(environment):
    async def scenario():
        async with client() as c:
            response = await c.get("/agent-icon.png")
            assert response.status_code == 200
            assert response.headers["content-type"] == "image/png"
            from pathlib import Path

            assert (
                response.content
                == (
                    Path(__file__).parents[1] / "plugins/lanis/assets/icon.png"
                ).read_bytes()
            )
            assert (await c.get("/favicon.ico")).content == response.content
        # The Docker runtime copies api/ but deliberately excludes plugins/.
        # The served asset must therefore live inside the API package.
        from pathlib import Path

        icon = await api_module.agent_icon()
        assert Path(icon.path).is_relative_to(
            Path(api_module.__file__).resolve().parent
        )
        assert mcp._mcp_server.icons[0].src.endswith("/agent-icon.png")
        assert mcp._mcp_server.website_url == agents.ui_url()

    asyncio.run(scenario())


def test_consent_identity_requires_operator_pinned_id_and_callback(monkeypatch):
    import json

    data = {
        "client_id": "known",
        "client_name": "Claude",
        "redirect_uri": "https://claude.ai/callback",
    }
    monkeypatch.delenv("LANIS_AGENT_TRUSTED_CLIENTS", raising=False)
    assert agents.consent_identity(data) == ("Claude", False)
    monkeypatch.setenv(
        "LANIS_AGENT_TRUSTED_CLIENTS",
        json.dumps(
            {
                "known": {
                    "name": "Confirmed provider",
                    "redirect_uris": [data["redirect_uri"]],
                }
            }
        ),
    )
    assert agents.consent_identity(data) == ("Confirmed provider", True)
    assert agents.consent_identity({**data, "client_id": "impostor"}) == (
        "Claude",
        False,
    )
    assert agents.consent_identity(
        {**data, "redirect_uri": "https://claude.ai.evil.example/callback"}
    ) == ("Claude", False)
    monkeypatch.setenv("LANIS_AGENT_TRUSTED_CLIENTS", "[]")
    assert agents.consent_identity(data) == ("Claude", False)


def test_portal_manifest_access_uses_paths_not_names_or_external_links():
    from types import SimpleNamespace

    from api.agent_mcp import fetch_module_access, module_methods

    client = SimpleNamespace(
        BASE_START_URL="https://start.schulportal.hessen.de",
        get_apps=lambda: {
            "success": True,
            "data": {
                "entrys": [
                    {
                        "Name": "Vertretungsplan",
                        "link": "https://external.example/vertretungsplan.php",
                    },
                    {"link": "other.php?redirect=vertretungsplan.php"},
                    {"link": "stundenplan.php?a=view"},
                    {"link": "https://start.schulportal.hessen.de/lerngruppen.php"},
                ]
            },
        },
    )
    assert module_methods(fetch_module_access(client)) == {
        "stundenplan_get_plan",
        "lerngruppen_get_overview",
    }


def test_module_access_is_per_account_and_refreshed(monkeypatch):
    from types import SimpleNamespace

    from api import agent_mcp

    async def scenario():
        alice_apps = [{"link": "stundenplan.php"}]
        alice = SimpleNamespace(
            user_id="alice",
            school_id="test-school",
            client=SimpleNamespace(
                BASE_START_URL="https://start.schulportal.hessen.de",
                get_apps=lambda: {"success": True, "data": {"entrys": alice_apps}},
            ),
        )
        bob = SimpleNamespace(
            user_id="bob",
            school_id="test-school",
            client=SimpleNamespace(
                BASE_START_URL="https://start.schulportal.hessen.de",
                get_apps=lambda: {
                    "success": True,
                    "data": {"entrys": [{"link": "lerngruppen.php"}]},
                },
            ),
        )
        assert await agent_mcp.account_modules(alice) == {"stundenplan_get_plan"}
        assert await agent_mcp.account_modules(bob) == {"lerngruppen_get_overview"}
        alice_apps.clear()
        assert await agent_mcp.account_modules(alice) == set()
        assert await agent_mcp.account_modules(bob) == {"lerngruppen_get_overview"}

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "method,names",
    [
        ("videokonferenz_get_rooms", {"lanis_video_rooms"}),
        ("dsb_school_plan", {"lanis_dsb_substitutions"}),
        (
            "kalender_get_events",
            {"lanis_calendar", "lanis_calendar_views", "lanis_calendar_event"},
        ),
        (
            "dateiverteilung_get_overview",
            {"lanis_distributions", "lanis_distributed_file"},
        ),
    ],
)
def test_new_module_tools_are_filtered_by_actual_access(
    environment, monkeypatch, method, names
):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": list(agents.SCOPES),
                }
            ),
        )
        monkeypatch.setattr(
            agent_mcp,
            "fetch_module_access",
            lambda _: {"success": True, "modules": [{"usage": [method]}]},
        )
        discovered = {t.name for t in await agent_mcp.permitted_tools()}
        assert discovered == names | {
            "lanis_connection",
            "lanis_profile",
            "lanis_modules",
            "lanis_preferences",
            "lanis_update_preferences",
        }

    asyncio.run(scenario())


def test_dsb_discovery_is_limited_to_configured_school(monkeypatch):
    from types import SimpleNamespace

    from api import agent_mcp

    async def scenario():
        monkeypatch.setenv("DSB_SCHOOL_ID", "5201")
        monkeypatch.setenv("DSB_USERNAME", "test-only")
        monkeypatch.setenv("DSB_PASSWORD", "test-only")
        client = SimpleNamespace(
            get_apps=lambda: {"success": True, "data": {"entrys": []}}
        )
        assert await agent_mcp.account_modules(
            SimpleNamespace(client=client, user_id="synthetic", school_id="5201")
        ) == {"dsb_school_plan"}
        assert (
            await agent_mcp.account_modules(
                SimpleNamespace(client=client, user_id="synthetic", school_id="other")
            )
            == set()
        )

    asyncio.run(scenario())


def test_module_catalog_distinguishes_unsupported_from_inaccessible(
    environment, monkeypatch
):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": ["profile:read"],
                }
            ),
        )
        portal = SimpleNamespace(
            BASE_START_URL="https://start.schulportal.hessen.de",
            get_apps=lambda: {
                "success": True,
                "data": {
                    "entrys": [
                        {"Name": "Videokonferenz", "link": "videokonferenz.php"},
                        {"Name": "bettermarks", "link": "index.php?a=f&e=t108-1"},
                        {"Name": "Course", "link": "https://school.example/course/view.php?id=42"},
                        {
                            "Name": "Moodle",
                            "link": "https://school.example/moodle?secret=must-not-leak",
                        },
                    ]
                },
            },
        )
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=portal)),
        )
        result = await mcp._tool_manager.get_tool("lanis_modules").fn()
        assert result["modules"] == [
            {"name": "Videokonferenz", "integrated": True},
            {"name": "bettermarks", "integrated": False, "url": "https://start.schulportal.hessen.de/index.php?a=f&e=t108-1"},
            {"name": "Course", "integrated": False},
            {"name": "Moodle", "integrated": False},
        ]
        assert "secret" not in str(result)

    asyncio.run(scenario())


def test_video_rooms_require_separate_permission(environment, monkeypatch):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        async def identity(scope=None):
            if scope == "meetings:read":
                raise ValueError("PERMISSION_REQUIRED")
            return {"id": "test", "user_id": "5201:alice", "scopes": ["profile:read"]}

        monkeypatch.setattr(agent_mcp, "identity", identity)
        operation = AsyncMock(side_effect=AssertionError("No meeting permission"))
        monkeypatch.setattr(api_module, "get_videokonferenz", operation)
        with pytest.raises(ValueError, match="PERMISSION_REQUIRED"):
            await mcp._tool_manager.get_tool("lanis_video_rooms").fn()
        operation.assert_not_called()

    asyncio.run(scenario())


def test_every_supported_portal_module_has_an_agent_integration():
    """New portal adapters must not silently omit their MCP counterpart."""
    import ast
    import inspect
    import textwrap

    from api.agent_mcp import PORTAL_MODULES, TOOL_MODULES
    from schulportal_hessen.base import SchulportalHessenAPI

    tree = ast.parse(
        textwrap.dedent(inspect.getsource(SchulportalHessenAPI.get_available_modules))
    )
    assignment = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "usage_by_link"
            for target in node.targets
        )
    )
    supported = ast.literal_eval(assignment.value)
    assert set(supported) == set(PORTAL_MODULES) | {"benutzerverwaltung.php"}
    # Benutzerverwaltung is covered by the universal, own-account profile tool.
    assert set(PORTAL_MODULES.values()).issubset(set(TOOL_MODULES.values()))


def test_distributed_file_download_uses_bounded_file_pipeline(environment, monkeypatch):
    from io import BytesIO
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": ["files:read"],
                }
            ),
        )
        stream = BytesIO(b"School handout")
        closed = Mock()
        download = Mock(
            return_value={
                "success": True,
                "stream": stream,
                "close": closed,
                "content_type": "text/plain",
                "filename": "handout.txt",
            }
        )
        portal = SimpleNamespace(dateiverteilung_download_file=download)
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=portal)),
        )
        result = await mcp._tool_manager.get_tool("lanis_distributed_file").fn(
            url="dateiverteilung.php?a=download&id=42"
        )
        assert result["text"] == "School handout"
        download.assert_called_once_with("dateiverteilung.php?a=download&id=42")
        closed.assert_called_once()
        assert stream.closed

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "link,allowed",
    [
        ("https://START.SCHULPORTAL.HESSEN.DE/videokonferenz.php", True),
        ("https://start.schulportal.hessen.de:444/videokonferenz.php", False),
        ("https://user@start.schulportal.hessen.de/videokonferenz.php", False),
        ("https://start.schulportal.hessen.de.evil.example/videokonferenz.php", False),
    ],
)
def test_module_origin_ignores_host_case_but_not_userinfo_or_port(link, allowed):
    from types import SimpleNamespace

    from api.agent_mcp import fetch_module_access, module_methods

    portal = SimpleNamespace(
        BASE_START_URL="https://start.schulportal.hessen.de",
        get_apps=lambda: {"success": True, "data": {"entrys": [{"link": link}]}},
    )
    assert module_methods(fetch_module_access(portal)) == (
        {"videokonferenz_get_rooms"} if allowed else set()
    )


@pytest.mark.parametrize(
    "kind,expected,status",
    [
        ("authentication", "SCHOOL_SESSION_EXPIRED", 401),
        ("upstream", "SCHOOL_UNAVAILABLE", 503),
    ],
)
def test_manifest_failure_preserves_session_recovery(
    environment, monkeypatch, kind, expected, status
):
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": ["timetable:read"],
                }
            ),
        )
        monkeypatch.setattr(
            agent_mcp,
            "fetch_module_access",
            lambda _: {"success": False, "error_kind": kind},
        )
        invalidate = AsyncMock()
        monkeypatch.setattr(
            api_module.sessions, "invalidate_schulportal_client", invalidate
        )
        result = await mcp._tool_manager.get_tool("lanis_timetable").fn()
        assert result["error"] == expected
        assert invalidate.await_count == (1 if status == 401 else 0)
        tools, availability = await agent_mcp.available_tools(
            await agent_mcp.identity()
        )
        assert {t.name for t in tools} == {"lanis_connection"}
        assert availability["error"] == expected

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "status,expected",
    [(401, "authentication"), (403, "authentication"), (503, "upstream")],
)
def test_apps_client_classifies_http_failure(status, expected):
    from unittest.mock import Mock

    import requests

    from api.agent_mcp import fetch_module_access
    from schulportal_hessen.base import SchulportalHessenAPI

    portal = SchulportalHessenAPI()
    portal.logged_in = True
    response = requests.Response()
    response.status_code = status
    portal.session.get = Mock(side_effect=requests.HTTPError(response=response))
    try:
        assert fetch_module_access(portal)["error_kind"] == expected
        portal.logged_in = False
        assert fetch_module_access(portal)["error_kind"] == "authentication"
    finally:
        portal.close()


def test_module_catalog_recovers_expired_session(environment, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": ["profile:read"],
                }
            ),
        )
        portal = SimpleNamespace(
            get_apps=lambda: {"success": False, "error_kind": "authentication"}
        )
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=portal)),
        )
        invalidate = AsyncMock()
        monkeypatch.setattr(
            api_module.sessions, "invalidate_schulportal_client", invalidate
        )
        result = await mcp._tool_manager.get_tool("lanis_modules").fn()
        assert result["error"] == "SCHOOL_SESSION_EXPIRED"
        invalidate.assert_awaited_once_with("5201:alice", portal)

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "status,body,expected",
    [
        (302, "", "authentication"),
        (
            200,
            '<form action="/login.php"><input type="password"></form>',
            "authentication",
        ),
        (200, "<h1>Temporary maintenance</h1>", "upstream"),
    ],
)
def test_apps_login_redirect_and_html_are_classified(status, body, expected):
    from unittest.mock import Mock

    import requests

    from schulportal_hessen.base import SchulportalHessenAPI

    portal = SchulportalHessenAPI()
    portal.logged_in = True
    response = requests.Response()
    response.status_code = status
    response.url = "https://start.schulportal.hessen.de/startseite.php?a=ajax&f=apps"
    response.headers["Content-Type"] = "text/html"
    response.headers["Location"] = "https://login.schulportal.hessen.de/"
    response._content = body.encode()
    response.close = Mock()
    portal.session.get = Mock(return_value=response)
    try:
        result = portal.get_apps()
        assert result["error_kind"] == expected
        portal.session.get.assert_called_once_with(
            response.url, allow_redirects=False, timeout=(10, 30)
        )
        response.close.assert_called_once()
    finally:
        portal.close()


@pytest.mark.parametrize(
    "location,expected",
    [
        ("https://login.schulportal.hessen.de/", "authentication"),
        ("/login.php", "authentication"),
        ("/new-app-manifest", "upstream"),
        ("https://login.schulportal.hessen.de.evil.example/", "upstream"),
        ("", "upstream"),
        ("https://[bad", "upstream"),
        ("https://example.com／invalid", "upstream"),
    ],
)
def test_apps_redirect_destination_controls_session_classification(location, expected):
    from unittest.mock import Mock

    import requests

    from schulportal_hessen.base import SchulportalHessenAPI

    portal = SchulportalHessenAPI()
    portal.logged_in = True
    response = requests.Response()
    response.status_code = 302
    response.headers["Location"] = location
    response.close = Mock()
    portal.session.get = Mock(return_value=response)
    try:
        assert portal.get_apps()["error_kind"] == expected
        response.close.assert_called_once()
    finally:
        portal.close()


def test_authorization_details_returns_operator_pinned_identity(
    environment, monkeypatch
):
    import json

    async def scenario():
        async with client() as c:
            cid, _, rid = await request_grant(c)
            # Start a second consent request because request_grant consumed the first.
            response = await c.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": CALLBACK,
                    "code_challenge": CHALLENGE,
                    "state": "test",
                    "scope": "schoolwork:read",
                    "resource": "http://localhost:8000/mcp",
                },
            )
            rid = parse_qs(urlsplit(response.headers["location"]).query)["request"][0]
            monkeypatch.setenv(
                "LANIS_AGENT_TRUSTED_CLIENTS",
                json.dumps(
                    {cid: {"name": "Verified provider", "redirect_uris": [CALLBACK]}}
                ),
            )
            response = await c.get("/agents/authorization/" + rid, headers=HEAD)
            assert response.status_code == 200
            assert response.json()["client_name"] == "Verified provider"
            assert response.json()["verified"] is True

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "manifest",
    [
        None,
        [],
        {"success": True, "data": None},
        {"success": True, "data": {"entrys": {}}},
        {"success": True, "data": {}},
    ],
)
def test_invalid_manifest_envelope_is_unavailable(manifest):
    from api.agent_mcp import normalized_manifest

    assert normalized_manifest(manifest) == {"success": False, "error_kind": "upstream"}


def test_malformed_apps_do_not_hide_valid_modules(environment, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api import agent_mcp

    async def scenario():
        portal = SimpleNamespace(
            BASE_START_URL="https://start.schulportal.hessen.de",
            get_apps=lambda: {
                "success": True,
                "data": {
                    "entrys": [
                        None,
                        [],
                        {"link": []},
                        {"link": "https://[broken"},
                        {"link": ""},
                        {"Name": "Stundenplan", "link": "stundenplan.php"},
                        {"Name": "Moodle", "link": "https://school.example/moodle"},
                    ]
                },
            },
        )
        # Exercise the real reader, independently of the fixture's access stub.
        manifest = agent_mcp.normalized_manifest(portal.get_apps())
        assert manifest["success"] is True
        assert [e["name"] for e in manifest["entries"]] == ["Stundenplan", "Moodle"]
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": ["profile:read"],
                }
            ),
        )
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=portal)),
        )
        result = await mcp._tool_manager.get_tool("lanis_modules").fn()
        assert result["modules"] == [
            {"name": "Stundenplan", "integrated": True},
            {"name": "Moodle", "integrated": False, "url": "https://school.example/moodle"},
        ]

    asyncio.run(scenario())


def test_access_manifest_skips_bad_entries_and_excludes_external_apps():
    from types import SimpleNamespace

    from api.agent_mcp import fetch_module_access, module_methods

    portal = SimpleNamespace(
        BASE_START_URL="https://start.schulportal.hessen.de",
        get_apps=lambda: {
            "success": True,
            "data": {
                "entrys": [
                    {"link": 42},
                    None,
                    {"link": "https://[bad"},
                    {"link": "stundenplan.php"},
                    {"link": "https://external.example/vertretungsplan.php"},
                ]
            },
        },
    )
    assert module_methods(fetch_module_access(portal)) == {"stundenplan_get_plan"}


@pytest.mark.parametrize(
    "kind,expected",
    [
        ("authentication", "SCHOOL_SESSION_EXPIRED"),
        ("upstream", "FILE_UNAVAILABLE"),
        ("validation", "FILE_UNAVAILABLE"),
    ],
)
def test_distributed_download_failure_preserves_authentication(
    environment, monkeypatch, kind, expected
):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock

    from api import agent_mcp

    async def scenario():
        monkeypatch.setattr(
            agent_mcp,
            "identity",
            AsyncMock(
                return_value={
                    "id": "test",
                    "user_id": "5201:alice",
                    "scopes": ["files:read"],
                }
            ),
        )
        portal = SimpleNamespace(
            dateiverteilung_download_file=Mock(
                return_value={
                    "success": False,
                    "error_kind": kind,
                    "error": "private upstream details",
                }
            )
        )
        monkeypatch.setattr(
            api_module.sessions,
            "_get_or_create_schulportal_client",
            AsyncMock(return_value=SimpleNamespace(client=portal)),
        )
        invalidate = AsyncMock()
        monkeypatch.setattr(
            api_module.sessions, "invalidate_schulportal_client", invalidate
        )
        result = await mcp._tool_manager.get_tool("lanis_distributed_file").fn(
            url="dateiverteilung.php?a=download&id=42"
        )
        assert result["error"] == expected
        assert "private upstream details" not in str(result)
        assert invalidate.await_count == (1 if kind == "authentication" else 0)

    asyncio.run(scenario())


def test_openai_domain_verification_is_exact_and_optional(environment, monkeypatch):
    async def scenario():
        async with client() as c:
            monkeypatch.delenv("LANIS_OPENAI_APPS_CHALLENGE", raising=False)
            assert (await c.get("/.well-known/openai-apps-challenge")).status_code == 404
            monkeypatch.setenv("LANIS_OPENAI_APPS_CHALLENGE", "public-portal-challenge")
            result = await c.get("/.well-known/openai-apps-challenge")
            assert result.status_code == 200
            assert result.text == "public-portal-challenge"
            assert result.headers["content-type"].startswith("text/plain")
            assert result.headers["cache-control"] == "no-store"
            monkeypatch.setenv("LANIS_OPENAI_APPS_CHALLENGE", "one\ntwo")
            assert (await c.get("/.well-known/openai-apps-challenge")).status_code == 404
    asyncio.run(scenario())


def test_sent_messages_are_annotated_as_irreversible():
    for name in ("lanis_send_message", "lanis_reply_message"):
        annotations = mcp._tool_manager.get_tool(name).annotations
        assert annotations.destructiveHint is True
        assert annotations.readOnlyHint is False
        assert annotations.openWorldHint is True


def test_submission_tool_inventory_matches_mcp():
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    submitted = json.loads((root / "chatgpt-app-submission.json").read_text())["tools"]
    tools = {tool.name: tool for tool in mcp._tool_manager.list_tools()}
    assert set(submitted) == set(tools)
    for name, tool in tools.items():
        hints = submitted[name]["annotations"]
        assert tool.annotations.model_dump(
            include={"readOnlyHint", "openWorldHint", "destructiveHint"}
        ) == hints, name
        assert tool.output_schema is not None, name


@pytest.mark.parametrize("keep_session", [False, True])
def test_mcp_event_lifecycle_with_synthetic_notification_polls(environment, monkeypatch, keep_session):
    import hmac
    import json
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace
    from zoneinfo import ZoneInfo

    from api import event_webhooks, mcp_events, message_notifications as notifications

    secret = "whsec_" + base64.b64encode(b"a" * 32).decode()
    replacement = "whsec_" + base64.b64encode(b"b" * 32).decode()
    callbacks = []
    statuses = iter([503, 204, 413, 204, 204, 204, 410])
    callback = "https://receiver.example/events"
    rotated_id = None
    replacing_id = None

    async def receiver(url, body, headers, *, verification=False, expires=None):
        payload = json.loads(body)
        if url == "https://receiver.example/wrong":
            assert verification
            return 200, b'{"challenge":"wrong"}'
        assert url == callback
        prefix = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode()
        matches = [
            "v1," + base64.b64encode(hmac.digest(key, prefix + body, "sha256")).decode()
            for key in (b"a" * 32, b"b" * 32)
        ]
        signatures = headers["webhook-signature"].split()
        if not verification and headers["X-MCP-Subscription-Id"] == rotated_id:
            assert sorted(signatures) == sorted(matches)
        else:
            assert signatures == [matches[1] if verification and headers["X-MCP-Subscription-Id"] == replacing_id else matches[0]]
        callbacks.append((payload, headers))
        if verification:
            return 200, json.dumps({"challenge": payload["challenge"]}).encode()
        assert "_source" not in payload
        assert payload["eventId"] == headers["webhook-id"]
        return next(statuses), b""

    monkeypatch.setattr(event_webhooks, "post", receiver)
    monkeypatch.setattr(mcp.session_manager, "_has_started", False)

    async def scenario():
        nonlocal rotated_id, replacing_id
        async with mcp.session_manager.run(), client() as c:
            async def token(scopes, owner_headers=HEAD):
                cid, code, _ = await request_grant(c, scopes, owner_headers=owner_headers)
                return (await exchange(c, cid, code)).json()["access_token"]

            monkeypatch.delenv("LANIS_MCP_EVENTS_ENABLED", raising=False)
            assert "events:subscribe" not in (await agents.resource_metadata())["scopes_supported"]
            denied = await token("messages:read timetable:read")
            monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")
            supported = (await agents.resource_metadata())["scopes_supported"]
            assert "events:subscribe" in supported
            assert "events:subscribe" not in agents.DEFAULT_SCOPES.split()
            assert all("events:subscribe" not in preset for preset in agents.access_presets(supported).values())
            alice = await token("messages:read timetable:read events:subscribe")
            bob = await token("messages:read events:subscribe", BOB)

            async def rpc(method, params=None, *, auth=alice, **extra_headers):
                headers = {"Accept": "application/json, text/event-stream", **extra_headers}
                if auth:
                    headers["Authorization"] = "Bearer " + auth
                return await c.post("/mcp", headers=headers, json={
                    "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
                })

            init = {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "local", "version": "1"},
            }
            monkeypatch.delenv("LANIS_MCP_EVENTS_ENABLED", raising=False)
            assert "events" not in (await rpc("initialize", init)).json()["result"]["capabilities"]
            monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")
            assert (await rpc("initialize", init)).json()["result"]["capabilities"]["events"] == {}
            for accept in ("application/jsonp", "application/json;q=0, text/event-stream"):
                assert (await rpc("events/list", Accept=accept)).status_code == 406
            assert (await rpc("events/list", Accept="application/json; q=0.5")).status_code == 200
            assert (await rpc("events/list", auth=None)).status_code == 401
            assert (await rpc("events/list", Origin="https://invalid.example")).status_code == 403
            assert (await rpc("events/list", auth=denied)).json()["result"] == {"events": []}
            assert {
                item["name"] for item in (await rpc("events/list")).json()["result"]["events"]
            } == {mcp_events.MESSAGE, mcp_events.TIMETABLE}
            assert "tools" in (await rpc("tools/list")).json()["result"]

            def params(name=mcp_events.MESSAGE, arguments=None, signing_secret=secret):
                return {"name": name, "arguments": arguments or {},
                        "delivery": {"mode": "webhook", "url": callback, "secret": signing_secret}}

            message = params(arguments={"conversation_id": "match"})
            timetable = params(mcp_events.TIMETABLE)
            assert (await rpc("events/subscribe", message, auth=denied)).json()["error"]["code"] == -32001
            assert (await rpc("events/subscribe", timetable, auth=bob)).json()["error"]["code"] == -32001
            assert (await rpc("events/subscribe", params(arguments={"unknown": "x"}))).json()["error"]["code"] == -32602
            invalid = params()
            invalid["delivery"]["url"] = "http://receiver.example/events"
            assert (await rpc("events/subscribe", invalid)).json()["error"]["data"]["reason"] == "invalid_url"
            invalid["delivery"]["url"] = "https://receiver.example/wrong"
            assert (await rpc("events/subscribe", invalid)).json()["error"]["data"]["reason"] == "challenge_failed"
            subscribed = (await rpc("events/subscribe", message)).json()["result"]
            assert subscribed["cursor"] is None and subscribed["truncated"] is False
            refreshed = (await rpc("events/subscribe", message)).json()["result"]
            assert subscribed["id"] == refreshed["id"] and len(callbacks) == 1
            date = datetime.fromisoformat(refreshed["refreshBefore"])
            assert 0 < (date - datetime.now(timezone.utc)).total_seconds() <= 86400
            # Pause an old-key renewal after it obtains verification credit.
            grant = await agents.authenticate(alice)
            original_lock = mcp_events.account_lifecycle_lock
            ready, resume = asyncio.Event(), asyncio.Event()

            async def delay_renewal(owner):
                if asyncio.current_task() is renewal:
                    ready.set()
                    await resume.wait()
                return await original_lock(owner)

            with monkeypatch.context() as pending:
                pending.setattr(mcp_events, "account_lifecycle_lock", delay_renewal)
                renewal = asyncio.create_task(mcp_events.change_subscription(grant, "events/subscribe", message))
                await asyncio.wait_for(ready.wait(), 2)
                replacing_id = subscribed["id"]
                rotated = (await rpc("events/subscribe", params(
                    arguments={"conversation_id": "match"}, signing_secret=replacement
                ))).json()["result"]
                resume.set()
                with pytest.raises(mcp_events.RPCError) as stale:
                    await renewal
                assert stale.value.error["code"] == -32000
            assert rotated["id"] == subscribed["id"] and len(callbacks) == 2
            rotated_id, replacing_id = rotated["id"], None

            other = (await rpc("events/subscribe", message, auth=bob)).json()["result"]
            assert other["id"] != subscribed["id"]
            plan = (await rpc("events/subscribe", timetable)).json()["result"]

            class Portal:
                revision = 1
                available = True

                def get_apps(self):
                    return {"success": True, "data": {"entrys": [
                        {"link": "nachrichten.php"}, {"link": "vertretungsplan.php"}
                    ]}}

                periods = {"7B": 1, "8A": 1}

                def nachrichten_get_headers(self, *_):
                    return {"success": True, "conversations": [
                        {"id": item, "unread": True, "last_message_id": str(self.revision),
                         "subject": "synthetic private data"}
                        for item in ("match", "skip")
                    ]}

                def vertretungsplan_get_plan(self, _):
                    if not self.available:
                        return {"success": True, "available": False, "days": []}
                    return {"success": True, "days": [{"date": "2026-12-02", "substitutions": [
                        {"klasse": klass, "stunde": str(period), "fach": "synthetic private data"}
                        for klass in ("7B", "8A") for period in range(1, self.periods[klass] + 1)
                    ]}]}

                def benutzer_get_data(self):
                    return {"success": True, "data": {"klasse": "7B"}}

            portal = Portal()

            async def get_client(_):
                return SimpleNamespace(client=portal)

            user_id = HEAD["X-Session-Token"]
            await auth_db.save_notification_preferences(user_id, {"enabled": True, "vertretungsplan_enabled": True})
            prefs, = await auth_db.get_enabled_notification_users()
            assert prefs["mcp_events"] == {mcp_events.MESSAGE, mcp_events.TIMETABLE}
            day = datetime(2026, 12, 2, 10, tzinfo=ZoneInfo("Europe/Berlin"))
            async def dsb_plan(_):
                return time.time(), {"success": True, "tables": [{
                    "caption": "02.12.2026", "headers": ["Klasse", "Stunde", "Fach"],
                    "rows": [[klass, str(period), "synthetic private data"]
                             for klass in ("7B", "8A") for period in range(1, portal.periods[klass] + 1)],
                }]}

            from unittest.mock import AsyncMock
            invalidate = AsyncMock()

            async def poll(step):
                when = day + timedelta(minutes=step * 15)
                await notifications.check_user_messages(prefs, get_client, now=when, invalidate_cache=invalidate)
                await notifications.check_user_vertretungsplan(
                    prefs, get_client, now=when, get_dsb_plan=dsb_plan, invalidate_cache=invalidate,
                )

            # A stale polling snapshot must not override a preference change.
            async with store.database(True) as db:
                await db.execute("UPDATE notification_preferences SET messages_enabled=0, vertretungsplan_class_mode='all'")
            await poll(-1)
            async with store.database(True) as db:
                assert not await store.one(db, "SELECT 1 FROM mcp_event_checkpoints")
                await db.execute("UPDATE notification_preferences SET messages_enabled=1, vertretungsplan_class_mode='own'")
            # A delayed MCP-only header response must not undo newer reads,
            # even for the conversation outside the subscription filter.
            from api import message_read_state
            newer = portal.nachrichten_get_headers()
            for row in newer["conversations"]:
                row["last_message_id"] = "newer"
            await message_read_state.overlay_headers(user_id, newer, preserve=True)
            for row in newer["conversations"]:
                await message_read_state.mark_opened(user_id, row["id"])
            await poll(0)
            for row in newer["conversations"]:
                assert await message_read_state.current_activity(user_id, row["id"]) == message_read_state.signature(row)
            reread = await message_read_state.overlay_headers(user_id, newer, fresh=False)
            assert all(not row["unread"] for row in reread["conversations"])
            assert not await mcp_events.deliver_batch(limit=1)
            stale_start = time.time()
            await auth_db.save_notification_preferences(user_id, {"enabled": False})
            await auth_db.save_notification_preferences(user_id, {"enabled": True, "vertretungsplan_enabled": True})
            await mcp_events.record_poll(user_id, mcp_events.MESSAGE, "messages", {}, started_at=stale_start)
            await mcp_events.record_poll(user_id, mcp_events.TIMETABLE, "native", {}, started_at=stale_start)
            async with store.database() as db:
                assert not await store.one(db, "SELECT 1 FROM mcp_event_checkpoints")
            # A device was removed after the push consumer established its own baseline.
            scope = notifications._vertretungsplan_scope(prefs, "7B")
            old_plan = {"scope": scope, "entries": {}}
            push_time = day.isoformat()
            await auth_db.save_message_notification_state(user_id, {"conversations": {}, "checked_at": push_time})
            await auth_db.save_vertretungsplan_notification_state(
                user_id, {**old_plan, "dsb": old_plan, "checked_at": push_time}
            )
            portal.revision += 1
            portal.periods["7B"] += 1
            await poll(1)
            assert not await mcp_events.deliver_batch(limit=1)
            invalidate.assert_not_awaited()  # A silent baseline preserves cached bodies.
            portal.periods["8A"] += 1
            await poll(2)
            invalidate.assert_not_awaited()  # No new messages or own-class substitutions.
            assert not await mcp_events.deliver_batch(limit=1)
            day += timedelta(minutes=15)

            async with store.database(True) as db:
                await db.execute("""
                    CREATE TRIGGER test_fail_enqueue BEFORE INSERT ON mcp_event_outbox
                    BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END
                """)
            portal.revision += 1
            portal.periods["7B"] += 1
            await poll(2)
            assert not await mcp_events.deliver_batch(limit=1)
            async with store.database(True) as db:
                await db.execute("DROP TRIGGER test_fail_enqueue")
            # MCP must still see the changes after a failed enqueue.
            await poll(3)
            assert await mcp_events.deliver_batch(limit=1)
            assert callbacks[-1][0]["data"] == {"conversation_id": "match"}
            # Make the persisted retry due without sleeping.
            async with store.database(True) as db:
                await db.execute("UPDATE mcp_event_outbox SET due=0 WHERE attempts=1")
            first = callbacks[-1][0]
            assert await mcp_events.deliver_batch(limit=1)
            assert callbacks[-1][0] == first
            assert await mcp_events.deliver_batch(limit=1)
            assert callbacks[-1][0]["name"] == mcp_events.TIMETABLE
            assert callbacks[-1][1]["X-MCP-Subscription-Id"] == plan["id"]
            assert set(callbacks[-1][0]["data"]) == {"change_id"}
            native_change = callbacks[-1][0]
            async with store.database() as db:
                failed = await store.one(
                    db, "SELECT due, payload FROM mcp_event_outbox WHERE event_id=?",
                    (native_change["eventId"],),
                )
            assert failed is None
            assert await mcp_events.deliver_batch(limit=1)
            assert callbacks[-1][0]["name"] == mcp_events.TIMETABLE
            assert set(callbacks[-1][0]["data"]) == {"change_id"}
            assert callbacks[-1][0]["data"]["change_id"] != native_change["data"]["change_id"]
            first_timetable_ids = {
                payload["data"]["change_id"]: payload["eventId"]
                for payload, _ in callbacks if payload.get("name") == mcp_events.TIMETABLE
            }
            assert "synthetic private data" not in repr(callbacks)
            assert all(headers["X-MCP-Subscription-Id"] != other["id"]
                       for payload, headers in callbacks if "eventId" in payload)

            async def cancel_during_verify(url, body, headers, *, verification):
                assert verification and headers["X-MCP-Subscription-Id"] == other["id"]
                assert (await rpc("events/unsubscribe", message, auth=bob)).json()["result"] == {}
                return 200, json.dumps({"challenge": json.loads(body)["challenge"]}).encode()

            with monkeypatch.context() as pending:
                pending.setattr(event_webhooks, "post", cancel_during_verify)
                rotate = params(arguments={"conversation_id": "match"}, signing_secret=replacement)
                # Cancel both a refresh and a fresh attempt while verification is pending.
                for _ in range(2):
                    response = (await rpc("events/subscribe", rotate, auth=bob)).json()
                    assert response["error"]["message"] == "Subscription cancelled"
            async with store.database() as db:
                assert await store.one(
                    db, "SELECT id FROM mcp_event_subscriptions WHERE id=?", (other["id"],)
                ) is None
            assert (await rpc("events/unsubscribe", message, auth=bob)).json()["result"] == {}
            limit = store.rate_limit

            async def cancel_before_verify(key, *args, **kwargs):
                if key.startswith("mcp-events:") and kwargs.get("db") is None:
                    assert (await rpc("events/unsubscribe", message, auth=bob)).json()["result"] == {}
                return await limit(key, *args, **kwargs)

            with monkeypatch.context() as pending:
                pending.setattr(store, "rate_limit", cancel_before_verify)
                count = len(callbacks)
                response = (await rpc("events/subscribe", message, auth=bob)).json()
                assert response["error"]["message"] == "Subscription cancelled"
                assert len(callbacks) == count
            assert not await mcp_events.deliver_batch(limit=1)

            assert (await auth_db.get_message_notification_state(user_id))["conversations"] == {}
            saved = await auth_db.get_vertretungsplan_notification_state(user_id)
            assert saved["entries"] == {} and saved["dsb"] == old_plan
            portal.available = False
            await poll(4)
            portal.available = True
            # A rolled-back worker only reads checked_at. MCP polls must leave it untouched.
            when = day + timedelta(minutes=60)
            for load in (auth_db.get_message_notification_state, auth_db.get_vertretungsplan_notification_state):
                state = await load(user_id)
                assert state["checked_at"] == push_time
                assert not notifications._is_due(state, 15, when, mcp_only=True)
                assert notifications._is_due(state, 15, when)
            # Re-registering a device should deliver all three still-visible changes.
            with monkeypatch.context() as push:
                device = {"endpoint": "https://push.example/device"}
                send = AsyncMock(return_value={device["endpoint"]: "delivered"})
                push.setattr(notifications, "get_push_subscriptions", AsyncMock(return_value=[device]))
                push.setattr(notifications, "_send_push_payloads", send)
                prefs["mcp_only"] = False
                await poll(4)  # Same instant as the previous MCP-only poll.
                assert send.await_count == 3
                prefs["mcp_only"] = True
            assert not await mcp_events.deliver_batch(limit=1)
            portal.periods["7B"] -= 1
            await poll(6)
            assert not await mcp_events.deliver_batch(limit=1)
            portal.periods["7B"] += 1
            await poll(7)
            for _ in range(2):
                assert await mcp_events.deliver_batch(limit=1)
                payload = callbacks[-1][0]
                assert payload["eventId"] != first_timetable_ids[payload["data"]["change_id"]]
            assert not await mcp_events.deliver_batch(limit=1)

            # A still-authorized OAuth grant cannot bypass a removed school module.
            from api import agent_mcp
            portal.revision += 1
            portal.periods["7B"] += 1
            await poll(8)
            count = len(callbacks)
            with monkeypatch.context() as removed:
                removed.setattr(agent_mcp, "fetch_module_access", lambda _: {"success": True, "modules": []})
                assert await mcp_events.deliver_batch(limit=3)
                assert len(callbacks) == count
            assert not await mcp_events.deliver_batch()
            portal.revision += 1
            await notifications.check_user_messages(prefs, get_client, now=day + timedelta(hours=2, minutes=15))
            assert await mcp_events.deliver_batch(limit=1)  # 410 cancels the subscription
            portal.revision += 1
            await notifications.check_user_messages(prefs, get_client, now=day + timedelta(hours=3))
            assert not await mcp_events.deliver_batch(limit=1)

            grant = await agents.authenticate(bob)
            assert "result" in (await rpc("events/subscribe", message, auth=bob)).json()
            revoked = await c.post("/oauth/revoke", data={"token": bob, "client_id": grant["client_id"]})
            assert revoked.status_code == 200
            assert (await rpc("events/list", auth=bob)).status_code == 401

            alice_grant = await agents.authenticate(alice)
            grant_route = "/agents/" + alice_grant["id"]
            async with store.database(True) as db:
                await db.execute(
                    "INSERT INTO mcp_event_outbox (subscription_id,event_id,payload,due) VALUES (?,?,?,0)",
                    (plan["id"], "pending-plan-event", "{}"),
                )
            async def edit_during_verify(url, body, headers, *, verification):
                assert verification
                read = ["messages:read", "timetable:read"]
                remaining = read if keep_session else ["messages:read", "events:subscribe"]
                for scopes in (remaining, [*read, "events:subscribe"]):
                    update = await c.patch(grant_route, headers=HEAD, json={"name": "Agent", "scopes": scopes})
                    assert update.status_code == 200
                return 200, json.dumps({"challenge": json.loads(body)["challenge"]}).encode()

            with monkeypatch.context() as pending:
                pending.setattr(event_webhooks, "post", edit_during_verify)
                rotate = params(mcp_events.TIMETABLE, signing_secret=replacement)
                response = (await rpc("events/subscribe", rotate)).json()
                assert response["error"]["code"] == -32001
            async with store.database() as db:
                assert await store.one(
                    db, "SELECT id FROM mcp_event_subscriptions WHERE id=?", (plan["id"],)
                ) is None
                assert await store.one(
                    db, "SELECT event_id FROM mcp_event_outbox WHERE event_id='pending-plan-event'"
                ) is None
            # A queued snapshot must not fetch after the final grant edit and 410.
            stale_client = AsyncMock()
            stale_dsb = AsyncMock()
            when = day + timedelta(hours=4)
            await notifications.check_user_messages(prefs, stale_client, now=when)
            await notifications.check_user_vertretungsplan(prefs, stale_client, now=when, get_dsb_plan=stale_dsb)
            stale_client.assert_not_awaited()
            stale_dsb.assert_not_awaited()
            plan = (await rpc("events/subscribe", timetable)).json()["result"]
            async with store.database(True) as db:
                await db.execute("UPDATE mcp_event_subscriptions SET expires=0 WHERE id=?", (plan["id"],))
            assert not await mcp_events.deliver_batch(limit=1)
            async with store.database() as db:
                assert await store.one(db, "SELECT id FROM mcp_event_subscriptions") is None
                assert await store.one(db, "SELECT event_id FROM mcp_event_outbox") is None

            async def logout_during_verification(*args, **kwargs):
                reply = await receiver(*args, **kwargs)
                session = await auth_db.get_refresh_token_by_user_id(user_id)
                if keep_session:
                    await auth_db.store_refresh_token(user_id, "5201", "alice", "synthetic")
                await auth_db.delete_refresh_token_by_session_id(session["session_id"])
                if not keep_session:
                    await auth_db.store_refresh_token(user_id, "5201", "alice", "synthetic")
                return reply

            monkeypatch.setattr(event_webhooks, "post", logout_during_verification)
            response = (await rpc("events/subscribe", message)).json()
            if keep_session:
                assert response["result"]["id"]
            else:
                assert response["error"]["code"] == -32001
                async with store.database() as db:
                    assert not await store.one(db, "SELECT 1 FROM mcp_event_subscriptions")

    asyncio.run(scenario())


def test_mcp_event_delivery_ordering_with_grant_revocation(environment, monkeypatch):
    from contextvars import ContextVar

    from api import event_webhooks, mcp_events

    monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")
    # Other tests use separate asyncio.run() loops while production shares one.
    monkeypatch.setattr(auth_db, "_lock", asyncio.Lock())
    grant_lock = store.grant_lock
    revocation_context = ContextVar("revocation_context", default=False)
    waiting_to_revoke = asyncio.Event()
    entered_callback = asyncio.Event()
    other_callback = asyncio.Event()
    release_callback = asyncio.Event()

    @asynccontextmanager
    async def track_lock(grant_id):
        revoking = revocation_context.get()
        lock = grant_lock(grant_id)
        if revoking:
            waiting_to_revoke.set()
            assert lock.locked(), "Delivery must hold the grant when revocation begins"
        async with lock:
            if revoking:
                assert release_callback.is_set(), "Revocation acquired the grant during delivery"
                async with store.database() as db:
                    assert await store.one(db, "SELECT id FROM mcp_event_subscriptions WHERE id='sub'")
            yield

    async def receiver(url, body, headers, *, verification=False, expires=None):
        if headers["X-MCP-Subscription-Id"] == "other-sub":
            other_callback.set()
            return 204, b""
        if release_callback.is_set():
            pytest.fail("A callback began after the grant was revoked")
        entered_callback.set()
        await release_callback.wait()
        # Simulate another worker reclaiming the outbox lease while this
        # response is in flight. Its claim must outlive the stale 410.
        async with store.database(True) as db:
            await db.execute("UPDATE mcp_event_outbox SET attempts=attempts+1, due=0 WHERE subscription_id='sub'")
        return 410, b""

    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c, "messages:read events:subscribe")
            tokens = (await exchange(c, cid, code)).json()
            token = tokens["access_token"]
            grant = await agents.authenticate(token)
            other_cid, other_code, _ = await request_grant(c, "messages:read events:subscribe", owner_headers=BOB)
            other_token = (await exchange(c, other_cid, other_code)).json()["access_token"]
            other_grant = await agents.authenticate(other_token)
            callback_data = auth_db._encrypt_password(mcp_events.canonical({
                "url": "https://receiver.example/events",
                "secret": "whsec_" + base64.b64encode(b"a" * 32).decode(),
            }))
            async with store.database(True) as db:
                for subscription, owner in (("sub", grant), ("other-sub", other_grant)):
                    await db.execute(
                        "INSERT INTO mcp_event_subscriptions VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (subscription, owner["user_id"], owner["id"], mcp_events.MESSAGE, None,
                         "url", callback_data, 0, time.time() + 60, 0),
                    )
                    await db.execute(
                        "INSERT INTO mcp_event_outbox (subscription_id,event_id,payload,due) VALUES (?,?,?,0)",
                        (subscription, "event", "{}"),
                    )

            monkeypatch.setattr(store, "grant_lock", track_lock)
            monkeypatch.setattr(event_webhooks, "post", receiver)
            delivery = asyncio.create_task(mcp_events.deliver_batch())
            await asyncio.wait_for(entered_callback.wait(), 2)
            await asyncio.wait_for(other_callback.wait(), 2)
            refreshed = await asyncio.wait_for(c.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": cid, "refresh_token": tokens["refresh_token"],
            }), 2)
            assert refreshed.status_code == 200

            async def revoke_grant():
                revocation_context.set(True)
                return await c.post("/oauth/revoke", data={"token": token, "client_id": cid})

            revoke = asyncio.create_task(revoke_grant())
            try:
                await asyncio.wait_for(waiting_to_revoke.wait(), 2)
                assert not revoke.done()
                assert await agents.authenticate(token)
            finally:
                release_callback.set()
            assert await delivery
            assert (await revoke).status_code == 200
            assert await agents.authenticate(token) is None
            assert not await mcp_events.deliver_batch(limit=1)

    asyncio.run(scenario())

def test_idle_mcp_delivery_does_not_request_a_writer(environment):
    from api import mcp_events

    async def scenario():
        async with store.database(True):
            assert not await asyncio.wait_for(mcp_events.deliver_batch(), 2)

    asyncio.run(scenario())


@pytest.mark.parametrize("expire", [False, True])
def test_mcp_last_logout_cancels_pending_delivery(environment, expire):
    from api import mcp_events

    async def scenario():
        user = HEAD["X-Session-Token"]
        original = await auth_db.get_refresh_token_by_user_id(user)
        second = await auth_db.store_refresh_token(user, "5201", "alice", "fake-test-only")
        session = await auth_db.get_refresh_token(second)
        async with store.database(True) as db:
            await db.execute(
                "INSERT INTO mcp_event_subscriptions VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("sub", user, "grant", mcp_events.MESSAGE, None, "url", "callback", 0, time.time()+60, 0),
            )
            await db.executemany(
                "INSERT INTO mcp_event_outbox VALUES ('sub', ?, '{}', ?, ?)",
                [("pending", 1, time.time()+60), ("exhausted", mcp_events.MAX_ATTEMPTS, 0)],
            )
        await auth_db.delete_refresh_token_by_session_id(session["session_id"])
        assert not await mcp_events.deliver_batch()
        async with store.database() as db:
            assert await store.one(db, "SELECT 1 FROM mcp_event_outbox WHERE event_id='pending'")
            assert not await store.one(db, "SELECT 1 FROM mcp_event_outbox WHERE event_id='exhausted'")
        if expire:
            async with store.database(True) as db:
                await db.execute("UPDATE refresh_tokens SET expires_at='2000-01-01' WHERE user_id=?", (user,))
            await auth_db._revoke_expired_sessions()
        await auth_db.delete_refresh_token_by_session_id(original["session_id"])
        async with store.database() as db:
            assert not await store.one(db, "SELECT 1 FROM mcp_event_subscriptions")
            assert not await store.one(db, "SELECT 1 FROM mcp_event_outbox")

    asyncio.run(scenario())


def test_mcp_delivery_refills_before_slow_receiver_finishes(monkeypatch):
    from api import mcp_events

    async def scenario():
        released = asyncio.Event()
        waiting = ["slow", "fast", "next"]

        async def claim(limit, busy):
            if waiting == ["next"]:
                assert set(busy) == {"slow"}
            return [{"grant_id": waiting.pop(0)} for _ in range(min(limit, len(waiting)))]

        async def deliver(job):
            if job["grant_id"] == "slow":
                await asyncio.wait_for(released.wait(), 2)
            if job["grant_id"] == "next":
                released.set()

        monkeypatch.setattr(mcp_events, "claim_deliveries", claim)
        monkeypatch.setattr(mcp_events, "deliver_claim", deliver)
        assert await mcp_events.deliver_batch(limit=2, budget=3)
        assert released.is_set()

    asyncio.run(scenario())


def test_mcp_backlog_reconsiders_still_visible_changes(environment, monkeypatch):
    from api import mcp_events

    monkeypatch.setattr(mcp_events, "MAX_PENDING", 1)

    async def scenario():
        user = HEAD["X-Session-Token"]
        await auth_db.save_notification_preferences(user, {"enabled": True})
        async with client() as c:
            monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")
            cid, code, _ = await request_grant(c, "messages:read events:subscribe")
            grant = await agents.authenticate((await exchange(c, cid, code)).json()["access_token"])
        async with store.database(True) as db:
            await db.execute(
                "INSERT INTO mcp_event_subscriptions VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("sub", user, grant["id"], mcp_events.MESSAGE, None, "url", "callback", 0, time.time()+60, 0),
            )
        await mcp_events.record_poll(user, mcp_events.MESSAGE, "messages", {}, started_at=1)
        for step, expected in enumerate(["first", "second", None], 2):
            await mcp_events.record_poll(
                user, mcp_events.MESSAGE, "messages", {"first": "a", "second": "b"}, started_at=step,
            )
            async with store.database(True) as db:
                rows = await db.execute_fetchall("SELECT payload FROM mcp_event_outbox")
                assert len(rows) == int(expected is not None)
                if expected:
                    assert expected in rows[0]["payload"]
                await db.execute("DELETE FROM mcp_event_outbox")

    asyncio.run(scenario())


def test_replay_revokes_before_callback_drain_even_if_cancelled(environment, monkeypatch):
    async def scenario():
        async with client() as c:
            cid, code, _ = await request_grant(c)
            tokens = (await exchange(c, cid, code)).json()
            refresh = {"grant_type": "refresh_token", "client_id": cid,
                       "refresh_token": tokens["refresh_token"]}
            rotated = (await c.post("/oauth/token", data=refresh)).json()
            grant = await agents.authenticate(rotated["access_token"])
            lock = store.grant_lock(grant["id"])
            draining = asyncio.Event()

            def callback_lock(grant_id):
                assert grant_id == grant["id"]
                draining.set()
                return lock

            monkeypatch.setattr(store, "grant_lock", callback_lock)
            async with lock:
                replay = asyncio.create_task(c.post("/oauth/token", data=refresh))
                try:
                    await asyncio.wait_for(draining.wait(), 2)
                    assert not replay.done()
                    assert await agents.authenticate(rotated["access_token"]) is None
                    fresh = {**refresh, "refresh_token": rotated["refresh_token"]}
                    assert (await c.post("/oauth/token", data=fresh)).json()["error"] == "invalid_grant"
                finally:
                    replay.cancel()
                    await asyncio.gather(replay, return_exceptions=True)
            assert await agents.authenticate(rotated["access_token"]) is None

    asyncio.run(scenario())


def test_unchanged_native_push_poll_keeps_cache_without_mcp_subscription(environment, monkeypatch):
    from api import message_notifications as notifications

    monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")

    async def scenario():
        user = HEAD["X-Session-Token"]
        cache = api_module.AuthManager()
        await cache.set_cache(user, "/vertretungsplan", "cached")
        scope = {"mode": "own", "classes": ["7a"]}
        entries = {"existing": ""}
        await notifications._deliver_plan_updates(
            user, {"scope": scope, "entries": entries}, scope, entries, {},
            [{"endpoint": "https://push.example/device"}],
            event_poll_started=time.time(), invalidate_cache=cache.invalidate_endpoint_cache,
        )
        assert await cache.get_cached(user, "/vertretungsplan") == "cached"

    asyncio.run(scenario())


@pytest.mark.parametrize("status, during_verify", [(401, False), (410, False), (401, True), (403, True)])
@pytest.mark.parametrize("last_attempt", [False, True])
def test_mcp_retries_event_after_callback_rotation(environment, monkeypatch, status, during_verify, last_attempt):
    import hmac
    import json

    from api import event_webhooks, mcp_events

    async def scenario():
        async with client() as c:
            monkeypatch.setenv("LANIS_MCP_EVENTS_ENABLED", "1")
            cid, code, _ = await request_grant(c, "messages:read events:subscribe")
            grant = await agents.authenticate((await exchange(c, cid, code)).json()["access_token"])
        delivery = {"mode": "webhook", "url": "https://receiver.example/events",
                    "secret": "whsec_" + base64.b64encode(b"a" * 32).decode()}
        params = {"name": mcp_events.MESSAGE, "delivery": delivery}
        attempts = []
        verifying = asyncio.Event()
        finish = asyncio.Event()
        refresh = None

        async def receiver(url, body, headers, *, verification=False, expires=None):
            nonlocal refresh
            if verification:
                if during_verify and len(attempts) == 1:
                    verifying.set()
                    await finish.wait()
                return 200, json.dumps({"challenge": json.loads(body)["challenge"]}).encode()
            assert json.loads(body) == {}
            attempts.append(headers["webhook-id"])
            if len(attempts) == 1:
                delivery["secret"] = "whsec_" + base64.b64encode(b"b" * 32).decode()
                rotation = mcp_events.change_subscription(grant, "events/subscribe", params)
                if during_verify:
                    refresh = asyncio.create_task(rotation)
                    await asyncio.wait_for(verifying.wait(), 2)
                else:
                    await rotation
                return status, b""
            signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + body
            expected = [
                "v1," + base64.b64encode(hmac.digest(key, signed, "sha256")).decode()
                for key in (b"a" * 32, b"b" * 32)
            ]
            assert sorted(headers["webhook-signature"].split()) == sorted(expected)
            if last_attempt:
                # A second rotation cannot keep extending the retry budget.
                delivery["secret"] = "whsec_" + base64.b64encode(b"c" * 32).decode()
                await mcp_events.change_subscription(grant, "events/subscribe", params)
                return status, b""
            return 204, b""

        monkeypatch.setattr(event_webhooks, "post", receiver)
        sub = await mcp_events.change_subscription(grant, "events/subscribe", params)
        prior = mcp_events.MAX_ATTEMPTS - 1 if last_attempt else 0
        async with store.database(True) as db:
            await db.execute(
                "INSERT INTO mcp_event_outbox (subscription_id,event_id,payload,due,attempts) VALUES (?, 'event', '{}', 0, ?)",
                (sub["id"], prior),
            )
        assert await mcp_events.deliver_batch(limit=1)
        if refresh:
            finish.set()
            await refresh
        async with store.database(True) as db:
            await db.execute("UPDATE mcp_event_outbox SET due=0 WHERE attempts=?", (prior + 1,))
        assert await mcp_events.deliver_batch(limit=1)
        assert attempts == ["event", "event"]
        async with store.database() as db:
            assert await store.one(db, "SELECT 1 FROM mcp_event_subscriptions WHERE id=?", (sub["id"],))
            assert not await store.one(db, "SELECT 1 FROM mcp_event_outbox")

    asyncio.run(scenario())


def test_stale_delivery_cleanup_preserves_subscription_after_login(environment, monkeypatch):
    from api import mcp_events

    async def scenario():
        user = HEAD["X-Session-Token"]
        original = await auth_db.get_refresh_token_by_user_id(user)
        await auth_db.delete_refresh_token_by_session_id(original["session_id"])
        lookup = auth_db.get_refresh_token_by_user_id

        async def sign_in_after_lookup(user_id):
            assert await lookup(user_id) is None
            await auth_db.store_refresh_token(user_id, "5201", "alice", "synthetic")
            async with store.database(True) as db:
                await db.execute(
                    "INSERT INTO mcp_event_subscriptions VALUES (?,?,?,?,?,?,?,?,?,?)",
                    ("sub", user_id, "grant", mcp_events.MESSAGE, None, "url", "callback", 0, time.time()+60, 0),
                )
                await db.execute("INSERT INTO mcp_event_outbox VALUES ('sub', 'new', '{}', 0, 0)")
            return None

        async def unavailable(*args):
            return False

        monkeypatch.setattr(mcp_events, "delivery_module_allowed", unavailable)
        monkeypatch.setattr(auth_db, "get_refresh_token_by_user_id", sign_in_after_lookup)
        await mcp_events.deliver_claim({
            "subscription_id": "sub", "event_id": "old", "attempts": 0,
            "grant_id": "grant", "user_id": user, "payload": "{}",
        })
        async with store.database() as db:
            assert await store.one(db, "SELECT 1 FROM mcp_event_outbox WHERE event_id='new'")

    asyncio.run(scenario())

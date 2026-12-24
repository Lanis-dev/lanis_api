from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from api.app_launch import browser_launch_url


def response(location=None):
    return SimpleNamespace(
        is_redirect=location is not None,
        headers={"Location": location} if location else {},
        raise_for_status=Mock(), close=Mock(),
    )


def test_oauth_starts_in_browser_not_backend():
    first = response('vidis.php?tool=t108-1')
    second = response('https://school.bettermarks.com/auth/vidis/DE_vidis')
    client = SimpleNamespace(session=SimpleNamespace(get=Mock(side_effect=[first, second])))
    assert browser_launch_url(client, 'https://start.schulportal.hessen.de/index.php?a=f&e=t108-1') == 'https://school.bettermarks.com/auth/vidis/DE_vidis'
    assert client.session.get.call_count == 2
    first.close.assert_called_once()
    second.close.assert_called_once()


@pytest.mark.parametrize('destination', ['javascript:alert(1)', 'http://example.com', 'https://user:password@example.com'])
def test_rejects_invalid_destinations(destination):
    client = SimpleNamespace(session=SimpleNamespace(get=Mock(return_value=response(destination))))
    with pytest.raises(ValueError):
        browser_launch_url(client, 'https://start.schulportal.hessen.de/index.php')


def test_does_not_treat_upstream_login_page_as_success():
    client = SimpleNamespace(session=SimpleNamespace(get=Mock(return_value=response())))
    with pytest.raises(ValueError):
        browser_launch_url(client, 'https://start.schulportal.hessen.de/index.php')


def test_launch_route_uses_raw_catalog_and_returns_browser_redirect(monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock
    import api.api as routes
    from starlette.requests import Request

    client = SimpleNamespace(
        BASE_START_URL='https://start.schulportal.hessen.de',
        get_apps=Mock(return_value={'success': True, 'data': {'entrys': [
            {'Name': 'bettermarks', 'link': 'index.php?a=f&e=t108-1'},
        ]}}),
        session=SimpleNamespace(get=Mock(side_effect=[
            response('vidis.php?tool=t108-1'),
            response('https://school.bettermarks.com/auth/vidis/DE_vidis'),
        ])),
    )
    monkeypatch.setattr(routes, 'local_auth_dependency', AsyncMock(return_value=SimpleNamespace(user_id='test')))
    monkeypatch.setattr(routes.sessions, '_get_or_create_schulportal_client', AsyncMock(return_value=SimpleNamespace(client=client, school_id='test', username='test')))
    monkeypatch.setattr(routes.user_metrics_db, 'record_module_open', AsyncMock())
    result = asyncio.run(routes.app_launch('bettermarks', Request({'type': 'http'}), token='test', x_session_token=None))
    assert result.status_code == 303
    assert result.headers['location'] == 'https://school.bettermarks.com/auth/vidis/DE_vidis'
    assert result.headers['cache-control'] == 'no-store'
    assert result.headers['referrer-policy'] == 'no-referrer'


def test_module_listing_does_not_consume_oauth_flow():
    from schulportal_hessen import SchulportalHessenAPI
    client = SchulportalHessenAPI()
    client.session.get = Mock(return_value=SimpleNamespace(
        status_code=302, headers={'Location': 'vidis.php?tool=t108-1'}, close=Mock(),
    ))
    original = 'https://start.schulportal.hessen.de/index.php?a=f&e=t108-1'
    assert client._resolve_direct_url(original) == original
    assert client.session.get.call_count == 1


def make_android_client():
    from requests import Session

    client = SimpleNamespace(session=Session())
    for name, domain, options in [
        ("sid", ".schulportal.hessen.de", {}),
        ("i", "start.schulportal.hessen.de", {}),
        ("SPH-Session", ".hessen.de", {"rest": {"SameSite": "None"}}),
        ("sph-login-upstream", ".hessen.de", {}),
        ("sid", ".example.com", {}),
        ("arbitrary", ".hessen.de", {}),
        ("sid", ".schulportal.hessen.de", {"path": "/private"}),
    ]:
        client.session.cookies.set(name, "value", domain=domain, secure=True, **options)
    return client


def test_android_launch_scopes_sph_cookies_to_the_hosts_that_need_them():
    from api.app_launch import android_launch_session

    client = make_android_client()
    url = "https://start.schulportal.hessen.de/index.php?a=f&e=t108-1"
    result = android_launch_session(client, url)
    assert result["url"] == url
    assert {(c["name"], c["origin"], c["same_site"]) for c in result["cookies"]} == {
        ("sid", "https://start.schulportal.hessen.de", "Lax"),
        ("i", "https://start.schulportal.hessen.de", "Lax"),
        ("SPH-Session", "https://login.schulportal.hessen.de", "None"),
        ("sph-login-upstream", "https://login.schulportal.hessen.de", "Lax"),
    }


@pytest.mark.parametrize("url", [
    "https://start.schulportal.hessen.de.example.com/",
    "https://user@start.schulportal.hessen.de/",
    "http://start.schulportal.hessen.de/",
    "https://start.schulportal.hessen.de:8443/",
])
def test_android_launch_rejects_non_portal_url(url):
    from api.app_launch import android_launch_session

    with pytest.raises(ValueError, match="Invalid portal launch URL"):
        android_launch_session(make_android_client(), url)


def test_android_launch_rejects_expired_and_malformed_session_cookies():
    from requests import Session
    from api.app_launch import android_launch_session

    session = Session()
    session.cookies.set("sid", "expired", domain=".schulportal.hessen.de", secure=True, expires=1)
    session.cookies.set("SPH-Session", "bad; Domain=hessen.de", domain=".hessen.de", secure=True)
    with pytest.raises(ValueError, match="No active portal session cookies"):
        android_launch_session(
            SimpleNamespace(session=session), "https://start.schulportal.hessen.de/"
        )


def test_android_route_requires_app_origin_and_returns_uncached_json(monkeypatch):
    import asyncio
    import json
    from unittest.mock import AsyncMock
    from fastapi import HTTPException
    from starlette.requests import Request
    import api.api as routes

    client = make_android_client()
    client.BASE_START_URL = "https://start.schulportal.hessen.de"
    client.get_apps = Mock(return_value={"success": True, "data": {"entrys": [
        {"Name": "bettermarks", "link": "index.php?a=f&e=t108-1"},
    ]}})
    client.session.get = Mock(side_effect=AssertionError("OAuth must run in WebView"))
    session = SimpleNamespace(client=client, school_id="test", username="test")
    auth = AsyncMock(return_value=session)
    metrics = AsyncMock()
    monkeypatch.setattr(routes, "client_dependency", auth)
    monkeypatch.setattr(routes.user_metrics_db, "record_module_open", metrics)
    payload = routes.AndroidAppLaunchRequest(name="Bettermarks")
    browser = Request({"type": "http", "headers": [(b"origin", b"https://lanis.arg-server.de")]})
    with pytest.raises(HTTPException) as error:
        asyncio.run(routes.android_app_launch(payload, browser, "test"))
    assert error.value.status_code == 403
    auth.assert_not_called()

    android = Request({"type": "http", "headers": [(b"origin", b"https://localhost")]})
    result = asyncio.run(routes.android_app_launch(payload, android, "test"))
    auth.assert_awaited_once_with(android, "test")
    metrics.assert_awaited_once_with("test", "test", "bettermarks")
    assert result.headers["cache-control"] == "private, no-store"
    assert result.headers["referrer-policy"] == "no-referrer"
    assert json.loads(result.body)["url"] == "https://start.schulportal.hessen.de/index.php?a=f&e=t108-1"
    client.session.get.assert_not_called()

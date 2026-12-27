"""Start portal-owned app launches in the client that will complete OAuth."""
import re
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

PORTAL_HOSTS = {"start.schulportal.hessen.de", "login.schulportal.hessen.de"}

# Narrow the upstream cookie domains to the hosts that use them during SSO.
# Never hand off vendor cookies or the rest of the backend's cookie jar.
_ANDROID_COOKIES = {
    ("sid", "schulportal.hessen.de"): "start.schulportal.hessen.de",
    ("i", "start.schulportal.hessen.de"): "start.schulportal.hessen.de",
    ("SPH-Session", "hessen.de"): "login.schulportal.hessen.de",
    ("sph-login-upstream", "hessen.de"): "login.schulportal.hessen.de",
}
_COOKIE_VALUE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")


class ExpiredLaunchSession(ValueError):
    """The portal or identity-provider session needs a new login."""


def check_android_sso(launch: dict, school_id: str) -> None:
    """Check the exact login cookies Android will receive, without starting OAuth."""
    cookies = {c["name"]: c["value"] for c in launch["cookies"]
               if c["origin"] == "https://login.schulportal.hessen.de"}
    # A cached dashboard sid can outlive central SSO. Keep this probe isolated
    # so a login form cannot change the shared client's cookie jar.
    with requests.get(
        "https://login.schulportal.hessen.de/", params={"i": school_id},
        cookies=cookies, allow_redirects=False, timeout=(3, 5), stream=True,
    ) as response:
        if response.status_code == 401 or (
            response.status_code == 200
            and BeautifulSoup(response.content, "html.parser").select_one("input[type=password]")
        ):
            raise ExpiredLaunchSession("Central sign-in expired")
        location = urlparse(response.headers.get("Location", ""))
        if not (response.is_redirect and location.scheme == "https"
                and location.netloc == "connect.schulportal.hessen.de"):
            raise requests.RequestException("Unexpected portal sign-in response")


def android_launch_session(client, portal_url: str) -> dict:
    parsed = urlparse(portal_url)
    if parsed.scheme != "https" or parsed.netloc not in PORTAL_HOSTS:
        raise ValueError("Invalid portal launch URL")

    cookies = []
    for cookie in client.session.cookies:
        host = _ANDROID_COOKIES.get((cookie.name, cookie.domain.lstrip(".")))
        if not (
            host and cookie.secure and cookie.path == "/" and not cookie.is_expired()
            and _COOKIE_VALUE.fullmatch(cookie.value or "")
        ):
            continue
        same_site = next(
            (str(value).lower() for name, value in cookie._rest.items() if name.lower() == "samesite"),
            "",
        )
        cookies.append({
            "origin": f"https://{host}",
            "name": cookie.name,
            "value": cookie.value,
            "same_site": {"strict": "Strict", "lax": "Lax", "none": "None"}.get(same_site, "Lax"),
        })

    if not {"sid", "SPH-Session"}.issubset(cookie["name"] for cookie in cookies):
        raise ExpiredLaunchSession("No active portal session cookies")
    return {"url": portal_url, "cookies": cookies}


def browser_launch_url(client, portal_url: str) -> str:
    current = portal_url
    for _ in range(10):
        parsed = urlparse(current)
        if parsed.scheme != "https" or parsed.hostname not in PORTAL_HOSTS:
            raise ValueError("Invalid portal launch URL")
        response = client.session.get(
            current, allow_redirects=False, timeout=15, stream=True,
        )
        try:
            response.raise_for_status()
            if not response.is_redirect:
                raise ValueError("Portal did not provide an external app destination")
            location = response.headers.get("Location")
            if not location:
                raise ValueError("Portal redirect has no destination")
            destination = urljoin(current, location)
        finally:
            response.close()
        target = urlparse(destination)
        if target.scheme != "https" or not target.hostname or target.username or target.password:
            raise ValueError("Invalid app destination")
        if target.hostname not in PORTAL_HOSTS:
            return destination
        current = destination
    raise ValueError("Too many portal redirects")

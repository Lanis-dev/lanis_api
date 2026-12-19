"""Standard Webhooks signing and public-HTTPS-only callback transport."""

import asyncio
import base64
import hmac
import ipaddress
import json
import socket
import time
from urllib.parse import urlsplit

import httpx

# Include transition and special-purpose networks even on older Python versions.
SPECIAL_NETWORKS = tuple(
    map(
        ipaddress.ip_network,
        (
            "192.0.0.0/24",
            "192.88.99.0/24",
            "2001::/23",
            "2002::/16",
            "3fff::/20",
        ),
    )
)
PUBLIC_IPV6 = ipaddress.ip_network("2000::/3")


class CallbackError(Exception):
    pass


def target_url(value):
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 2048
        or any(ord(char) < 33 or ord(char) > 126 for char in value)
        or "#" in value
        or "\\" in value
    ):
        raise CallbackError("invalid_url")
    try:
        split = urlsplit(value)
        target = httpx.URL(value)
        if (
            split.scheme == "https"
            and target.host
            and split.hostname
            and split.username is None
            and split.password is None
            and split.port in (None, 443)
            and "%" not in split.netloc
        ):
            return target
    except (ValueError, httpx.InvalidURL):
        pass
    raise CallbackError("invalid_url")


def signing_key(secret):
    if (
        not isinstance(secret, str)
        or len(secret) > 94
        or not secret.startswith("whsec_")
    ):
        raise ValueError("Invalid signing secret")
    key = base64.b64decode(secret[6:], validate=True)
    if not 24 <= len(key) <= 64:
        raise ValueError("Invalid signing secret")
    return key


def signed_post(event_id, subscription_id, payload, secrets):
    body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()
    timestamp = str(int(time.time()))
    signed = f"{event_id}.{timestamp}.".encode() + body
    signatures = [
        "v1,"
        + base64.b64encode(hmac.digest(signing_key(secret), signed, "sha256")).decode()
        for secret in secrets
    ]
    return body, {
        "Content-Type": "application/json",
        "webhook-id": event_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": " ".join(signatures),
        "X-MCP-Subscription-Id": subscription_id,
    }


def public_address(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped or address
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and (address.version == 4 or address in PUBLIC_IPV6)
        and not any(address in network for network in SPECIAL_NETWORKS)
    )


async def post(url, body, headers, *, verification=False, expires=None):
    target = target_url(url)
    timeout = 10 if expires is None else min(10, expires - time.time())
    if timeout <= 0:
        raise CallbackError("expired")
    try:
        return await asyncio.wait_for(
            _post(target, body, headers, verification=verification, expires=expires), timeout=timeout
        )
    except (asyncio.TimeoutError, httpx.TimeoutException):
        raise CallbackError("timeout") from None
    except (OSError, httpx.HTTPError):
        raise CallbackError("connection_failed") from None


async def _post(target, body, headers, *, verification, expires):
    records = await asyncio.get_running_loop().getaddrinfo(
        target.raw_host.decode("ascii").strip("[]"),
        443,
        type=socket.SOCK_STREAM,
    )
    addresses = list(dict.fromkeys(record[4][0] for record in records))
    if not addresses or not all(public_address(address) for address in addresses):
        raise CallbackError("unsafe_address")
    # Use a direct transport. It never follows redirects and avoids
    # the HTTPX client's request URL logs, which could expose hook tokens.
    async with httpx.AsyncHTTPTransport(trust_env=False) as transport:
        for index, address in enumerate(addresses):
            request = httpx.Request(
                "POST",
                target.copy_with(host=address),
                content=body,
                headers={**headers, "Host": target.netloc.decode("ascii")},
                # httpcore uses this for TLS hostname verification.
                extensions={
                    "sni_hostname": target.host,
                    # Leave room for another vetted address under the overall deadline.
                    "timeout": {"connect": 3.0},
                },
            )
            try:
                if expires is not None and time.time() >= expires:
                    raise CallbackError("expired")
                response = await transport.handle_async_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if index == len(addresses) - 1:
                    raise
                continue
            try:
                if not verification or not response.is_success:
                    return response.status_code, b""
                raw = bytearray()
                async for chunk in response.aiter_raw():
                    raw.extend(chunk)
                    if len(raw) > 4096:
                        raise CallbackError("challenge_failed")
                return response.status_code, bytes(raw)
            finally:
                await response.aclose()

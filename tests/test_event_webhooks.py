import asyncio
import socket

import httpx
import pytest

from api import event_webhooks


@pytest.mark.parametrize(
    "value",
    [
        "http://example.test/",
        "https://user:pass@example.test/",
        "https://example.test/#other",
        "https://example.test:8443/",
        "https://example.test\\@other.test/",
    ],
)
def test_callback_rejects_unsafe_urls(value):
    with pytest.raises(event_webhooks.CallbackError, match="invalid_url"):
        event_webhooks.target_url(value)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.0.2.1",
        "224.1.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "2002:7f00:1::1",
        "3fff::1",
    ],
)
def test_callback_rejects_nonpublic_addresses(address):
    assert not event_webhooks.public_address(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "2606:4700::1111"])
def test_callback_pins_destination_and_refuses_redirects(monkeypatch, address):
    requests = []

    def receiver(request):
        requests.append(request)
        return httpx.Response(302, headers={"Location": "https://127.0.0.1/"})

    def transport(**kwargs):
        assert kwargs == {"trust_env": False}
        return httpx.MockTransport(receiver)

    monkeypatch.setattr(event_webhooks.httpx, "AsyncHTTPTransport", transport)

    async def scenario():
        loop = asyncio.get_running_loop()
        answers = [address]

        async def resolve(host, port, *, type):
            assert (
                host == "receiver.example"
                and port == 443
                and type == socket.SOCK_STREAM
            )
            return [(None, None, None, None, (entry, port)) for entry in answers]

        monkeypatch.setattr(loop, "getaddrinfo", resolve)
        url = "https://receiver.example/hook?a=b"
        assert await event_webhooks.post(url, b"{}", {}, verification=True) == (
            302,
            b"",
        )
        assert len(requests) == 1
        request = requests[0]
        assert request.url.host == address
        assert request.url.raw_path == b"/hook?a=b"
        assert request.headers["Host"] == "receiver.example"
        assert request.extensions["sni_hostname"] == "receiver.example"

        answers.append("127.0.0.1")
        with pytest.raises(event_webhooks.CallbackError, match="unsafe_address"):
            await event_webhooks.post(url, b"{}", {})
        assert len(requests) == 1

    asyncio.run(scenario())


def test_callback_verification_reads_only_a_small_response(monkeypatch):
    class ResponseBody(httpx.AsyncByteStream):
        def __init__(self, fragments):
            self.fragments = fragments

        async def __aiter__(self):
            for fragment in self.fragments:
                yield fragment

    async def scenario():
        loop = asyncio.get_running_loop()
        replies = iter([[b'{"challenge":', b'"test"}'], [b"x" * 4096, b"x"]])

        async def resolve(*args, **kwargs):
            return [(None, None, None, None, ("1.1.1.1", 443))]

        def receiver(request):
            return httpx.Response(200, stream=ResponseBody(next(replies)))

        monkeypatch.setattr(loop, "getaddrinfo", resolve)
        monkeypatch.setattr(
            event_webhooks.httpx,
            "AsyncHTTPTransport",
            lambda **kwargs: httpx.MockTransport(receiver),
        )
        url = "https://receiver.example/hook"
        assert await event_webhooks.post(url, b"{}", {}, verification=True) == (
            200,
            b'{"challenge":"test"}',
        )
        with pytest.raises(event_webhooks.CallbackError, match="challenge_failed"):
            await event_webhooks.post(url, b"{}", {}, verification=True)

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "error, expected_hosts",
    [
        (httpx.ConnectTimeout, ["1.1.1.1", "8.8.8.8"]),
        (httpx.ReadTimeout, ["1.1.1.1"]),
    ],
)
def test_callback_falls_back_only_when_connection_fails(
    monkeypatch, error, expected_hosts
):
    hosts = []

    async def scenario():
        async def resolve(*args, **kwargs):
            return [
                (None, None, None, None, (address, 443))
                for address in ("1.1.1.1", "8.8.8.8")
            ]

        def receiver(request):
            hosts.append(request.url.host)
            assert request.extensions["timeout"]["connect"] < 10
            if len(hosts) == 1:
                raise error("synthetic timeout")
            return httpx.Response(204)

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        monkeypatch.setattr(
            event_webhooks.httpx,
            "AsyncHTTPTransport",
            lambda **kwargs: httpx.MockTransport(receiver),
        )
        url = "https://receiver.example/hook"
        if error is httpx.ReadTimeout:
            with pytest.raises(event_webhooks.CallbackError, match="timeout"):
                await event_webhooks.post(url, b"{}", {})
        else:
            assert await event_webhooks.post(url, b"{}", {}) == (204, b"")
        assert hosts == expected_hosts

    asyncio.run(scenario())


def test_expiry_during_dns_prevents_post(monkeypatch):
    async def scenario():
        clock = iter((1.0, 3.0))
        monkeypatch.setattr(event_webhooks, "time", type("Clock", (), {"time": lambda: next(clock)}))

        async def resolve(*args, **kwargs):
            return [(None, None, None, None, ("1.1.1.1", 443))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        monkeypatch.setattr(
            event_webhooks.httpx, "AsyncHTTPTransport",
            lambda **kwargs: httpx.MockTransport(lambda request: pytest.fail("expired POST")),
        )
        with pytest.raises(event_webhooks.CallbackError, match="expired"):
            await event_webhooks.post("https://receiver.example/hook", b"{}", {}, expires=2.0)

    asyncio.run(scenario())

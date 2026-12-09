"""Test the CryptPad WebSocket ticket that stands in for mTLS on the socket."""

from typing import Any

import pytest
from async_asgi_testclient import TestClient  # type: ignore[import-untyped]
from cryptography import x509
from cryptography.x509 import ocsp
from multikeyjwt import Issuer, Verifier

from rasenmaeher_api.cert.cert_manager.ocsp.status import CertStatusResult
from rasenmaeher_api.web.api.internal import cryptpad_ws
from tests.test_callsign_validity import make_cert

TICKET = "/api/v1/internal/cryptpad-ws/ticket"
CHECK = "/api/v1/internal/cryptpad-ws/check"
STATUS = "/api/v1/internal/cryptpad-ws/status"
ORIGIN = "https://cryptpad.example.fi"
GOOD = CertStatusResult(status=ocsp.OCSPCertStatus.GOOD)
REVOKED = CertStatusResult(status=ocsp.OCSPCertStatus.REVOKED)


def patch_status(monkeypatch: pytest.MonkeyPatch, result: Any) -> None:
    """Replace the DB lookup"""

    async def fake_lookup(serial: int) -> Any:  # pylint: disable=unused-argument
        return result

    monkeypatch.setattr(cryptpad_ws, "lookup_status", fake_lookup)


def ticket(lifetime: int = 60, **overrides: Any) -> str:
    """A ticket JWT like the ticket endpoint issues"""
    claims = {"sub": "ALPHA01", "serial": str(0x4242), "aud": "cryptpad-ws", "dom": "example.fi"} | overrides
    return Issuer.singleton().issue(claims, lifetime=lifetime)


async def check_response(client: TestClient, token: str | None, origin: str = ORIGIN) -> Any:
    """A check request's response; 403 never carries the socket headers"""
    # explicit cookies keep the session client's cookie jar out of it
    resp = await client.get(CHECK, headers={"Origin": origin}, cookies={} if token is None else {"od_cpws": token})
    assert resp.content == b""
    if resp.status_code != 200:
        assert "x-cryptpad-ws-serial" not in resp.headers
        assert "x-cryptpad-ws-not-after" not in resp.headers
    return resp


async def check(client: TestClient, token: str | None, origin: str = ORIGIN) -> int:
    """Status of a check request"""
    return int((await check_response(client, token, origin)).status_code)


@pytest.mark.asyncio(loop_scope="session")
async def test_ticket_sets_cookie_that_passes_check(
    unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A GOOD certificate gets the cookie, and the cookie opens the socket"""
    patch_status(monkeypatch, GOOD)
    cert = make_cert()
    resp = await unauth_client_session.get(
        TICKET,
        headers={"X-Forwarded-Tls-Client-Cert": cert, "X-Forwarded-Host": "cryptpad.example.fi"},
        cookies={},
    )
    assert resp.status_code == 200
    cookie = resp.headers["set-cookie"]
    for attr in ("Domain=example.fi", "Path=/cryptpad_websocket", "Secure", "HttpOnly", "Max-Age=86400"):
        assert attr in cookie
    assert "samesite=strict" in cookie.lower()
    token = cookie.split(";", 1)[0].removeprefix("od_cpws=")
    not_after = int(x509.load_pem_x509_certificate(cert.encode()).not_valid_after_utc.timestamp())
    assert Verifier.singleton().decode(token, audience="cryptpad-ws")["na"] == not_after
    resp = await check_response(unauth_client_session, token)
    assert resp.status_code == 200
    assert resp.headers["x-cryptpad-ws-serial"] == str(0x4242)
    assert resp.headers["x-cryptpad-ws-not-after"] == str(not_after)


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("host", [None, "localhost", "cryptpad.example.fi; Domain=evil.example"])
async def test_ticket_needs_a_domain(
    unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch, host: str | None
) -> None:
    """No usable X-Forwarded-Host, no cookie"""
    patch_status(monkeypatch, GOOD)
    headers = {"X-Forwarded-Tls-Client-Cert": make_cert()}
    if host is not None:
        headers["X-Forwarded-Host"] = host
    resp = await unauth_client_session.get(TICKET, headers=headers, cookies={})
    assert resp.status_code == 403
    assert "set-cookie" not in resp.headers


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("cert,status", [("", GOOD), ("garbage", GOOD), (None, REVOKED)])
async def test_ticket_needs_a_good_cert(
    unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch, cert: str | None, status: Any
) -> None:
    """Missing, unparseable or revoked certificate, no cookie"""
    patch_status(monkeypatch, status)
    headers = {"X-Forwarded-Tls-Client-Cert": make_cert() if cert is None else cert}
    headers["X-Forwarded-Host"] = "cryptpad.example.fi"
    resp = await unauth_client_session.get(TICKET, headers=headers, cookies={})
    assert resp.status_code == 403
    assert "set-cookie" not in resp.headers


@pytest.mark.asyncio(loop_scope="session")
async def test_check_valid(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid ticket, right Origin, GOOD serial; the headers let CryptPad recheck the socket"""
    patch_status(monkeypatch, GOOD)
    resp = await check_response(unauth_client_session, ticket(na=1767225600))
    assert resp.status_code == 200
    assert resp.headers["x-cryptpad-ws-serial"] == str(0x4242)
    assert resp.headers["x-cryptpad-ws-not-after"] == "1767225600"


@pytest.mark.asyncio(loop_scope="session")
async def test_check_ticket_without_na(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """A ticket issued before "na" existed still passes, without the Not-After header"""
    patch_status(monkeypatch, GOOD)
    resp = await check_response(unauth_client_session, ticket())
    assert resp.status_code == 200
    assert resp.headers["x-cryptpad-ws-serial"] == str(0x4242)
    assert "x-cryptpad-ws-not-after" not in resp.headers


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("serial,status,expected", [(str(0x4242), GOOD, 200), (str(0x4242), REVOKED, 403)])
async def test_status(
    unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch, serial: str, status: Any, expected: int
) -> None:
    """The CryptPad server rechecks an open socket's serial"""
    patch_status(monkeypatch, status)
    resp = await unauth_client_session.get(f"{STATUS}/{serial}", cookies={})
    assert resp.status_code == expected
    assert resp.content == b""


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("serial", ["abc", "-1", "0x4242", "1_000", "%201", "1" * 50, "9" * 5000, "%D9%A1"])
async def test_status_garbage(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch, serial: str) -> None:
    """Non-decimal or absurd serials are a 403, never a 500"""
    patch_status(monkeypatch, GOOD)
    resp = await unauth_client_session.get(f"{STATUS}/{serial}", cookies={})
    assert resp.status_code == 403


@pytest.mark.asyncio(loop_scope="session")
async def test_check_expired(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """exp in the past"""
    patch_status(monkeypatch, GOOD)
    assert await check(unauth_client_session, ticket(lifetime=-10)) == 403


@pytest.mark.asyncio(loop_scope="session")
async def test_check_wrong_aud(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Another token from the same issuer is not a ticket"""
    patch_status(monkeypatch, GOOD)
    assert await check(unauth_client_session, ticket(aud="something-else")) == 403
    assert await check(unauth_client_session, Issuer.singleton().issue({"sub": "ALPHA01"})) == 403


@pytest.mark.asyncio(loop_scope="session")
async def test_check_bad_signature(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tampered signature"""
    patch_status(monkeypatch, GOOD)
    header, payload, signature = ticket().split(".")
    tampered = signature[:10] + ("A" if signature[10] != "A" else "B") + signature[11:]
    assert await check(unauth_client_session, f"{header}.{payload}.{tampered}") == 403


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("origin", ["https://evil.example", "http://cryptpad.example.fi", "https://example.fi", ""])
async def test_check_wrong_origin(
    unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch, origin: str
) -> None:
    """Only the CryptPad host of the ticket's domain may open the socket"""
    patch_status(monkeypatch, GOOD)
    assert await check(unauth_client_session, ticket(), origin) == 403


@pytest.mark.asyncio(loop_scope="session")
async def test_check_revoked(unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """A revoked certificate loses the socket even with a valid ticket"""
    patch_status(monkeypatch, REVOKED)
    assert await check(unauth_client_session, ticket()) == 403


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("token", [None, "", "not-a-jwt"])
async def test_check_missing_cookie(
    unauth_client_session: TestClient, monkeypatch: pytest.MonkeyPatch, token: str | None
) -> None:
    """No or garbage cookie is a 403, never a 500"""
    patch_status(monkeypatch, GOOD)
    assert await check(unauth_client_session, token) == 403

"""CryptPad WebSocket ticket, for Traefik's ``forwardAuth`` middlewares.

WebKitGTK drops the client certificate request on a WebSocket, so the socket is
served on ``<domain>`` without mTLS. ``ticket`` runs behind mTLS on
``cryptpad.<domain>/api/config`` and sets a short-lived JWT cookie; ``check``
guards ``<domain>/cryptpad_websocket`` with that cookie and re-checks the
certificate status on every connect. ``status`` lets the CryptPad server recheck
an open socket's certificate by serial.

SECURITY: as in :mod:`callsign_validity`, the certificate header is trustworthy only
because Traefik strips it on the entrypoint and sets it from the verified connection.
"""

import logging
import re

from cryptography.x509 import ocsp
from fastapi import APIRouter, Cookie, Header, Response
from multikeyjwt import Issuer, Verifier

from ....cert.cert_manager.ocsp.status import lookup_status
from .callsign_validity import CERT_HEADER, common_name, parse_leaf

LOGGER = logging.getLogger(__name__)
router = APIRouter()

COOKIE_NAME = "od_cpws"
COOKIE_PATH = "/cryptpad_websocket"
AUDIENCE = "cryptpad-ws"
LIFETIME = 86400
DOMAIN_RE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
SERIAL_RE = re.compile(r"[0-9]{1,49}")  # X.509 serials are at most 20 octets


async def _is_good(serial: int) -> bool:
    try:
        return (await lookup_status(serial)).status == ocsp.OCSPCertStatus.GOOD
    except Exception:  # pylint: disable=broad-except
        LOGGER.exception("cryptpad-ws status lookup failed for serial %x", serial)
        return False


@router.get("/ticket")
async def cryptpad_ws_ticket(
    client_cert: str | None = Header(default=None, alias=CERT_HEADER),
    forwarded_host: str | None = Header(default=None, alias="X-Forwarded-Host"),
) -> Response:
    """Set the WebSocket ticket cookie for a GOOD client certificate, else 403"""
    # cryptpad.<domain> -> <domain>; the regex also keeps ';' etc. out of Set-Cookie
    domain = (forwarded_host or "").strip().lower().partition(".")[2]
    if not DOMAIN_RE.fullmatch(domain):
        return Response(status_code=403)
    leaf = parse_leaf(client_cert or "")
    callsign = common_name(leaf) if leaf else ""
    if leaf is None or not callsign or not await _is_good(leaf.serial_number):
        return Response(status_code=403)

    claims = {
        "sub": callsign,
        "serial": str(leaf.serial_number),
        "aud": AUDIENCE,
        "dom": domain,
        "na": int(leaf.not_valid_after_utc.timestamp()),
    }
    token = Issuer.singleton().issue(claims, lifetime=LIFETIME)
    response = Response(status_code=200)
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=LIFETIME,
        path=COOKIE_PATH,
        domain=domain,
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return response


@router.get("/check")
async def cryptpad_ws_check(
    ticket: str | None = Cookie(default=None, alias=COOKIE_NAME),
    origin: str | None = Header(default=None),
) -> Response:
    """200 for a valid ticket from the right Origin whose certificate is still GOOD, else 403"""
    if not ticket:
        return Response(status_code=403)
    try:
        claims = Verifier.singleton().decode(ticket, audience=AUDIENCE)
        serial = int(claims["serial"])
        domain = str(claims["dom"])
        # tickets issued before "na" existed have none
        not_after = int(claims["na"]) if "na" in claims else None
    except Exception:  # pylint: disable=broad-except
        LOGGER.info("cryptpad-ws ticket rejected", exc_info=True)
        return Response(status_code=403)
    if origin != f"https://cryptpad.{domain}" or not await _is_good(serial):
        return Response(status_code=403)
    # CryptPad rechecks open sockets with these instead of reconnecting them
    headers = {"X-Cryptpad-Ws-Serial": str(serial)}
    if not_after is not None:
        headers["X-Cryptpad-Ws-Not-After"] = str(not_after)
    return Response(status_code=200, headers=headers)


@router.get("/status/{serial}")
async def cryptpad_ws_status(serial: str) -> Response:
    """200 if the certificate with this decimal serial is still GOOD, else 403"""
    if not SERIAL_RE.fullmatch(serial) or not await _is_good(int(serial)):
        return Response(status_code=403)
    return Response(status_code=200)

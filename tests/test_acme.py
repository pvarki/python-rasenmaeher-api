"""Exercise the Apple ACME flow through the public API and the configured CA."""

import asyncio
import datetime
import json
import plistlib
import secrets
import time
import uuid
from typing import Any
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

import httpx
import pytest
from async_asgi_testclient import TestClient  # type: ignore[import-untyped]
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi import FastAPI
from libadvian.tasks import TaskMaster
from libpvarki.schemas.generic import OperationResultResponse
from pydantic import BaseModel
from sqlmodel import select

from rasenmaeher_api import productapihelpers
from rasenmaeher_api.cert import attestation
from rasenmaeher_api.cert.acme import ACMEError, acme_account_actor, b64url, decode_b64url
from rasenmaeher_api.cert.backend import sign_csr
from rasenmaeher_api.cert.errors import CertError
from rasenmaeher_api.db import EngineWrapper, Enrollment, EnrollmentState, Person, acme
from rasenmaeher_api.db import people as people_db
from rasenmaeher_api.db.enrollments import (
    ACME_AUTHORIZATION_LIFETIME,
    ACME_CLIENT_IDENTIFIER_KEY,
    ACME_OPERATION_KEY,
    ACME_ORDER_KEY,
    ACME_PROVISIONING_KEY,
)
from rasenmaeher_api.db.errors import BackendError, NotFound
from rasenmaeher_api.db.nonces import SeenToken
from rasenmaeher_api.kchelpers import KCClient, KCUserData
from rasenmaeher_api.rmsettings import RMSettings
from tests.cert.test_attestation import AttestationCA

ORIGIN = "https://localmaeher.dev.pvarki.fi"


class ACMEClient:
    """Generate the same ES256 flattened JWS requests used by the Apple client."""

    def __init__(self, client: httpx.AsyncClient, directory: dict[str, str], nonce: str) -> None:
        self.client = client
        self.directory = directory
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.nonce = nonce
        self.account: str | None = None

    async def send(
        self,
        url: str,
        payload: dict[str, Any] | bytes | None = None,
        *,
        nonce: str | None = None,
        signed_url: str | None = None,
    ) -> httpx.Response:
        protected = {"alg": "ES256", "url": signed_url or url, "nonce": nonce or self.nonce}
        public = self.key.public_key().public_numbers()
        identity = (
            {"kid": self.account}
            if self.account and url != self.directory["newAccount"]
            else {
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": b64url(public.x.to_bytes(32)),
                    "y": b64url(public.y.to_bytes(32)),
                }
            }
        )
        encoded_header = b64url(json.dumps({**protected, **identity}).encode())
        if isinstance(payload, dict):
            payload = json.dumps(payload).encode()
        encoded_payload = b64url(payload or b"")
        signature = self.key.sign(f"{encoded_header}.{encoded_payload}".encode(), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(signature)
        response = await self.client.post(
            urlsplit(url).path,
            json={
                "protected": encoded_header,
                "payload": encoded_payload,
                "signature": b64url(r.to_bytes(32) + s.to_bytes(32)),
            },
            headers={"Content-Type": "application/jose+json"},
        )
        self.nonce = response.headers["Replay-Nonce"]
        assert b64url(decode_b64url(self.nonce)) == self.nonce
        return response

    async def register(self) -> httpx.Response:
        response = await self.send(self.directory["newAccount"], {"termsOfServiceAgreed": True})
        response.raise_for_status()
        self.account = response.headers["Location"]
        return response


async def drain_background_tasks(timeout: float = 15) -> None:
    """Wait until TaskMaster has no background tasks left.

    TaskMaster.wait_all() loops on gather() without yielding when a task has finished but its done callback has not
    run yet. On Python 3.12 that spins forever and starves the event loop, so yield between rounds instead.
    """
    async with asyncio.timeout(timeout):
        while await TaskMaster.singleton().wait_current():
            await asyncio.sleep(0)


def csr(callsign: str, key: ec.EllipticCurvePrivateKey, san: x509.GeneralName | None = None) -> dict[str, str]:
    """Build the profile's device CSR with an optional alternate name."""
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, callsign)]))
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([san]), critical=False)
    return {"csr": b64url(builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))}


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
@pytest.mark.parametrize("app_instance", ["RSA"], indirect=True)
async def test_acme_nonce_cleanup(app_instance: FastAPI, monkeypatch: pytest.MonkeyPatch) -> None:
    """POST errors prune expired nonces without deleting accounts or other replay records."""
    expired = datetime.datetime.now(datetime.UTC) - acme.NONCE_LIFETIME - datetime.timedelta(seconds=1)
    suffix = str(uuid.uuid4())
    expired_nonce = f"{acme.NONCE_PREFIX}expired-{suffix}"
    remaining = (f"{acme.NONCE_PREFIX}live-{suffix}", f"{acme.ACCOUNT_PREFIX}{suffix}", f"other-{suffix}")
    tokens = [
        SeenToken(token=expired_nonce, created=expired),
        SeenToken(token=remaining[0]),
        SeenToken(token=remaining[1], created=expired),
        SeenToken(token=remaining[2], created=expired),
    ]
    with EngineWrapper.get_session() as session:
        session.add_all(tokens)
        session.commit()

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_instance), base_url=ORIGIN) as client:
        # This suffix exposes the old concatenated nonce's nonzero base64 padding bits.
        with monkeypatch.context() as patch:
            patch.setattr(secrets, "token_urlsafe", lambda _: "B" * 32)
            patch.setattr(secrets, "token_bytes", lambda _: b"\x01" * 32)
            response = await client.post(
                "/api/v1/acme/new-account", content=b"invalid", headers={"Content-Type": "application/jose+json"}
            )
        assert response.status_code == 400
        nonce = response.headers["Replay-Nonce"]
        assert b64url(decode_b64url(nonce)) == nonce
        assert len(nonce) == 43
        with pytest.raises(NotFound):
            await SeenToken.by_token(expired_nonce)
        for token in remaining:
            assert (await SeenToken.by_token(token)).token == token

        acme.consume_nonce(nonce)
        with pytest.raises(ACMEError, match="Unknown, expired, or already used"):
            acme.consume_nonce(nonce)

        for method in ("GET", "HEAD"):
            response = await client.request(method, "/api/v1/acme/new-nonce")
            nonce = response.headers["Replay-Nonce"]
            assert b64url(decode_b64url(nonce)) == nonce


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
async def test_acme_account_retention(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only unused ACME accounts expire, including at the first-order binding boundary."""
    now = datetime.datetime.now(datetime.UTC)
    cutoff = now - acme.ACCOUNT_LIFETIME
    expired, fresh, active, renewed, other = (uuid.uuid4().hex for _ in range(5))
    enrollment = Enrollment(
        approvecode=uuid.uuid4().hex,
        callsign=uuid.uuid4().hex,
        state=EnrollmentState.AWAITING_ACME,
        decided_on=now,
        extra={ACME_CLIENT_IDENTIFIER_KEY: uuid.uuid4().hex},
    )
    with EngineWrapper.get_session() as session:
        session.add_all(
            [
                SeenToken(token=f"{acme.ACCOUNT_PREFIX}{expired}", created=cutoff),
                SeenToken(token=f"{acme.ACCOUNT_PREFIX}{fresh}", created=cutoff + datetime.timedelta(milliseconds=1)),
                SeenToken(token=f"{acme.ACCOUNT_PREFIX}{active}", created=now),
                SeenToken(token=f"{acme.ACCOUNT_PREFIX}{renewed}", created=cutoff),
                SeenToken(token=other, created=cutoff),
                enrollment,
            ]
        )
        session.commit()
        session.refresh(enrollment)

    identifier = enrollment.acme_client_identifier
    assert identifier is not None
    monkeypatch.setattr(acme, "_account_cutoff", lambda: cutoff)
    assert not acme.account_exists(expired)
    with pytest.raises(ACMEError, match="Unknown ACME account"):
        acme.new_order(identifier, expired)
    assert acme.new_order(identifier, active).pk == enrollment.pk
    assert (await SeenToken.by_token(f"{acme.ACCOUNT_PREFIX}{active}")).auditmeta["active"] is True
    assert acme.register_account(renewed)
    assert not acme.register_account(renewed)
    acme.issue_nonce()

    with pytest.raises(NotFound):
        await SeenToken.by_token(f"{acme.ACCOUNT_PREFIX}{expired}")
    assert acme.account_exists(fresh)
    assert acme.account_exists(renewed)
    assert (await SeenToken.by_token(other)).token == other

    monkeypatch.setattr(acme, "_account_cutoff", lambda: now)
    acme.issue_nonce()
    assert acme.account_exists(active)
    assert acme.list_orders(active) == [enrollment.pk]


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
@pytest.mark.parametrize("app_instance", ["RSA"], indirect=True)
@pytest.mark.parametrize("payload", [{}, {"attObj": "opaque", "extra": True}], ids=["empty", "optional-evidence"])
async def test_acme_issues_without_required_attestation(
    app_instance: FastAPI,
    tilauspalvelu_jwt_admin_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    payload: dict[str, Any],
) -> None:
    """The default enrollment still requires its bound account and a valid device CSR."""
    settings = RMSettings.singleton()
    assert settings.acme_require_apple_attestation is False
    caplog.set_level("AUDIT")
    monkeypatch.setattr(acme, "_start_provisioning", AsyncMock())
    admin = tilauspalvelu_jwt_admin_client
    invite = await admin.post("/api/v1/enrollment/invitecode/create")
    invite.raise_for_status()
    callsign = f"PhoneAcme{secrets.token_hex(4)}"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_instance), base_url=ORIGIN) as client:
        enrollment = await client.post(
            "/api/v1/enrollment/invitecode/enroll",
            json={"invite_code": invite.json()["invite_code"], "callsign": callsign, "acme": True},
        )
        enrollment.raise_for_status()
        (
            await admin.post(
                "/api/v1/enrollment/accept",
                json={"callsign": callsign, "approvecode": enrollment.json()["approvecode"]},
            )
        ).raise_for_status()
        record = await Enrollment.by_callsign(callsign)
        directory = (await client.get("/api/v1/acme/directory")).json()
        apple = ACMEClient(
            client, directory, (await client.head(urlsplit(directory["newNonce"]).path)).headers["Replay-Nonce"]
        )
        await apple.register()
        order = await apple.send(
            directory["newOrder"],
            {"identifiers": [{"type": "permanent-identifier", "value": record.acme_client_identifier}]},
        )
        order.raise_for_status()
        assert acme.order_data(await Enrollment.by_callsign(callsign))["require_attestation"] is False
        monkeypatch.setattr(settings, "acme_require_apple_attestation", True)

        finalize = order.json()["finalize"]
        device_key = ec.generate_private_key(ec.SECP256R1())
        device_csr = csr(callsign, device_key)
        assert (await apple.send(finalize, device_csr)).json()["type"].endswith(":orderNotReady")
        authorization = await apple.send(order.json()["authorizations"][0])
        challenge = authorization.json()["challenges"][0]["url"]
        other_nonce = (await client.head(urlsplit(directory["newNonce"]).path)).headers["Replay-Nonce"]
        other = ACMEClient(client, directory, other_nonce)
        await other.register()
        assert (await other.send(challenge, payload)).status_code == 403
        assert (await apple.send(order.headers["Location"])).json()["status"] == "pending"
        assert (await apple.send(challenge, payload)).json()["status"] == "valid"
        assert (await apple.send(challenge, payload)).json()["status"] == "valid"
        assert (await apple.send(order.headers["Location"])).json()["status"] == "ready"
        assert (await apple.send(finalize, csr("differentcallsign", device_key))).json()["type"].endswith(":badCSR")
        assert (await apple.send(finalize, csr(callsign, device_key, x509.DNSName("other.example")))).status_code == 400
        assert (await apple.send(finalize, device_csr)).json()["status"] == "valid"
        assert "attested_key" not in acme.order_data(await Enrollment.by_callsign(callsign))
        # Do not let background provisioning run into the next test's patched backends.
        await drain_background_tasks()

    actions = [
        vars(entry).get("event.action")
        for entry in caplog.records
        if vars(entry).get("enrollment_id") == str(record.pk)
    ]
    assert actions.count("acme_challenge_accepted") == 1
    assert "acme_attestation_verified" not in actions
    assert actions.count("acme_certificate_issued") == 1


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
@pytest.mark.parametrize("app_instance", ["RSA"], indirect=True)
async def test_apple_acme_issuance(
    app_instance: FastAPI,
    tilauspalvelu_jwt_admin_client: TestClient,
    tilauspalvelu_jwt_user_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Issue once for an approved profile and recover from signer and provisioning failures."""
    caplog.set_level("WARNING")
    settings = RMSettings.singleton()
    monkeypatch.setattr(settings, "acme_require_apple_attestation", True)
    admin = tilauspalvelu_jwt_admin_client
    invite = await admin.post("/api/v1/enrollment/invitecode/create")
    invite.raise_for_status()
    invite_code = invite.json()["invite_code"]
    callsign = f"PHONEACME{secrets.token_hex(4).upper()}"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_instance), base_url=ORIGIN) as client:
        directory_response = await client.get("/api/v1/acme/directory", headers={"Host": "other.example.test"})
        directory_response.raise_for_status()
        directory = directory_response.json()
        assert directory["newOrder"] == f"{ORIGIN}/api/v1/acme/new-order"
        nonce_response = await client.head(urlsplit(directory["newNonce"]).path)
        assert nonce_response.status_code == 200
        assert nonce_response.content == b""
        nonce = nonce_response.headers["Replay-Nonce"]
        apple = ACMEClient(client, directory, nonce)
        registered = await apple.register()
        assert registered.status_code == 201
        assert apple.account is not None
        account = apple.account.rsplit("/", 1)[-1]
        assert (await apple.send(directory["newAccount"], {"onlyReturnExisting": True})).status_code == 200
        assert (await apple.register()).status_code == 200
        registration_logs = [
            vars(entry) for entry in caplog.records if vars(entry).get("event.action") == "p256_acme_account_registered"
        ]
        assert sorted(event["levelname"] for event in registration_logs) == ["AUDIT", "WARNING"]
        for event in registration_logs:
            assert event["key_curve"] == "secp256r1"
            assert event["user.name"] == acme_account_actor(account)
        assert account not in repr(registration_logs)
        assert (await apple.send(apple.account)).json() == registered.json()
        invalid_path = await apple.send(f"{ORIGIN}/api/v1/acme/order/invalid-id")
        assert invalid_path.status_code == 400
        assert invalid_path.headers["Content-Type"] == "application/problem+json"
        assert invalid_path.json()["type"].endswith(":malformed")
        replay = await apple.send(directory["newOrder"], {"identifiers": []}, nonce=nonce)
        assert replay.status_code == 400
        assert replay.json()["type"].endswith(":badNonce")
        mismatched = await apple.send(directory["newOrder"], {}, signed_url=directory["newAccount"])
        assert mismatched.status_code == 400
        second_nonce = await client.get(urlsplit(directory["newNonce"]).path)
        assert second_nonce.status_code == 204
        other = ACMEClient(client, directory, second_nonce.headers["Replay-Nonce"])
        assert (await other.register()).status_code == 201
        second_account = other.account
        other.account = apple.account
        assert (await other.send(apple.account)).json()["type"].endswith(":unauthorized")
        other.account = second_account
        assert (await other.send(apple.account)).status_code == 403

        invited = await client.post(
            "/api/v1/enrollment/invitecode/enroll",
            json={"invite_code": invite_code, "callsign": callsign, "acme": True},
        )
        invited.raise_for_status()
        auth = {"Authorization": f"Bearer {invited.json()['jwt']}"}
        approval = {"callsign": callsign, "approvecode": invited.json()["approvecode"]}
        record = await Enrollment.by_callsign(callsign)
        identifier = {"identifiers": [{"type": "permanent-identifier", "value": record.acme_client_identifier}]}
        assert (await apple.send(directory["newOrder"], identifier)).status_code == 403
        (await admin.post("/api/v1/enrollment/accept", json=approval)).raise_for_status()
        assert (await apple.send(directory["newOrder"], b"\xff")).json()["type"].endswith(":malformed")
        profile = await client.get("/api/v1/enrollment/acme-profile", headers=auth)
        profile.raise_for_status()
        identity = plistlib.loads(profile.content)["PayloadContent"][0]
        assert identity["DirectoryURL"] == f"{ORIGIN}/api/v1/acme/directory"
        assert identity["ClientIdentifier"] == record.acme_client_identifier
        assert identity["Attest"] is True

        order = await apple.send(directory["newOrder"], identifier)
        assert order.status_code == 201
        assert order.json()["status"] == "pending"
        order_url = order.headers["Location"]
        finalize = order.json()["finalize"]
        assert (await apple.send(registered.json()["orders"])).json() == {"orders": [order_url]}
        assert (await apple.send(directory["newOrder"], identifier)).headers["Location"] == order_url
        assert (await other.send(directory["newOrder"], identifier)).status_code == 403
        assert (await other.send(order_url)).status_code == 403

        device_key = ec.generate_private_key(ec.SECP256R1())
        request = csr(callsign, device_key)
        assert (await apple.send(finalize, request)).json()["type"].endswith(":orderNotReady")
        authorization = await apple.send(order.json()["authorizations"][0])
        assert authorization.json()["status"] == "pending"
        challenge = authorization.json()["challenges"][0]
        assert challenge["type"] == "device-attest-01"
        assert (await apple.send(challenge["url"])).json() == challenge
        assert challenge["status"] == "pending"
        assert (await other.send(challenge["url"], {"attObj": "opaque"})).status_code == 403
        ca = AttestationCA()
        monkeypatch.setattr(attestation, "APPLE_ATTESTATION_ROOT", ca.root)
        monkeypatch.setattr(settings, "acme_require_apple_attestation", False)
        refused = await apple.send(challenge["url"], {})
        assert refused.json()["type"].endswith(":badAttestationStatement")
        strict_order = await Enrollment.by_callsign(callsign)
        strict_meta = dict(acme.order_data(strict_order))
        assert strict_meta.pop("require_attestation") is True
        with EngineWrapper.get_session() as session:
            strict_order.extra = {**strict_order.extra, ACME_ORDER_KEY: strict_meta}
            session.add(strict_order)
            session.commit()
        for payload in ({}, {"attObj": "opaque"}, {"attObj": ca.issue("another-token", device_key)}, b"invalid"):
            assert (await apple.send(challenge["url"], payload)).status_code == 400
        assert (await apple.send(order_url)).json()["status"] == "pending"
        evidence = {"attObj": ca.issue(challenge["token"], device_key)}
        nonce = apple.nonce
        assert (await apple.send(challenge["url"], evidence)).json()["status"] == "valid"
        assert (await apple.send(challenge["url"], evidence, nonce=nonce)).json()["type"].endswith(":badNonce")
        assert (await apple.send(challenge["url"], evidence)).json()["status"] == "valid"
        another_key = ec.generate_private_key(ec.SECP256R1())
        other_evidence = {"attObj": ca.issue(challenge["token"], another_key)}
        assert (await apple.send(challenge["url"], other_evidence)).status_code == 400
        assert (await apple.send(order_url)).json()["status"] == "ready"
        assert (await apple.send(finalize, csr(callsign, another_key))).json()["type"].endswith(":badCSR")
        assert (await apple.send(finalize, csr("differentcallsign", device_key))).json()["type"].endswith(":badCSR")
        assert (await apple.send(finalize, csr(callsign, device_key, x509.DNSName("other.example")))).status_code == 400

        signing_calls = 0

        async def fail_once(pem: str) -> str:
            nonlocal signing_calls
            signing_calls += 1
            if signing_calls == 1:
                raise CertError("Signer temporarily unavailable")
            return await sign_csr(pem)

        attempts: list[str] = []
        keycloak_calls = 0
        first_retry_started = asyncio.Event()
        release_first_retry = asyncio.Event()
        original_product = productapihelpers._method_to_product

        async def provision_product(
            product: str, method: str, url: str, data: dict[str, Any] | None, schema: type[BaseModel]
        ) -> BaseModel | None:
            if data is None or data.get("callsign") != callsign or url != "api/v1/users/created":
                return await original_product(product, method, url, data, schema)
            assert method == "post"
            assert schema is OperationResultResponse
            attempts.append(product)
            # Undelivered product notifications must not leave provisioning incomplete.
            if product == "fake":
                return None
            return OperationResultResponse(success=product != "nonexistent")

        original_create_kc_user = acme.KCClient.create_kc_user

        async def provision_keycloak(kc: KCClient, user: KCUserData, *, resume: bool = False) -> KCUserData | None:
            nonlocal keycloak_calls
            if user.productdata.callsign != callsign:
                return await original_create_kc_user(kc, user, resume=resume)
            assert resume
            keycloak_calls += 1
            if keycloak_calls == 1:
                raise RuntimeError("Keycloak temporarily unavailable")
            if keycloak_calls == 2:
                first_retry_started.set()
                await asyncio.wait_for(release_first_retry.wait(), timeout=30)
            return None

        retry_url = f"/api/v1/enrollment/{callsign}/retry-provisioning"
        assert (await admin.post(retry_url)).status_code == 404
        monkeypatch.setattr(productapihelpers, "_method_to_product", provision_product)
        monkeypatch.setattr(acme.KCClient, "create_kc_user", provision_keycloak)
        monkeypatch.setattr(people_db, "sign_csr", fail_once)
        assert (await apple.send(finalize, request)).status_code == 503
        with pytest.raises(NotFound):
            await Person.by_callsign(callsign)
        record = await Enrollment.by_callsign(callsign)
        with EngineWrapper.get_session() as session:
            record.decided_on = datetime.datetime.now(datetime.UTC) - ACME_AUTHORIZATION_LIFETIME
            session.add(record)
            session.commit()
        assert (await apple.send(finalize, request)).status_code == 403
        (await admin.post("/api/v1/enrollment/accept", json=approval)).raise_for_status()
        assert (await apple.send(directory["newOrder"], identifier)).headers["Location"] == order_url
        assert (await other.send(order_url)).status_code == 403
        replacement = csr(callsign, ec.generate_private_key(ec.SECP256R1()))
        assert (await apple.send(finalize, replacement)).status_code == 400
        finalized = await apple.send(finalize, request)
        finalized.raise_for_status()
        assert finalized.json()["status"] == "valid"
        assert (await apple.send(finalize, request)).json() == finalized.json()
        assert signing_calls == 2

        package = await apple.send(finalized.json()["certificate"])
        package.raise_for_status()
        assert package.headers["Content-Type"] == "application/pem-certificate-chain"
        leaf, issuer, *_ = x509.load_pem_x509_certificates(package.content)
        leaf.verify_directly_issued_by(issuer)
        assert leaf.subject == x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, callsign)])
        assert leaf.public_key() == device_key.public_key()
        person = await Person.by_callsign(callsign)
        assert person.cert_serial == str(leaf.serial_number)
        issuance_logs = [
            vars(entry)
            for entry in caplog.records
            if vars(entry).get("event.action") == "p256_certificate_issued"
            and vars(entry).get("destination.user.name") == callsign
        ]
        assert sorted(event["levelname"] for event in issuance_logs) == ["AUDIT", "WARNING"]
        for event in issuance_logs:
            assert event["key_curve"] == "secp256r1"
            assert event["certificate_serial"] == str(leaf.serial_number)
        compressed_key = b64url(
            device_key.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
            )
        )
        assert "-----BEGIN" not in repr(issuance_logs)
        assert compressed_key not in repr(issuance_logs)
        assert not person.privkeyfile.exists()
        assert (await other.send(finalized.json()["certificate"])).status_code == 403
        status = await client.get(f"/api/v1/enrollment/status?callsign={callsign}", headers=auth)
        assert status.json()["status"] == EnrollmentState.APPROVED

        await drain_background_tasks()
        assert keycloak_calls == 1
        assert attempts == []
        assert (await client.post(retry_url)).status_code == 403
        assert (await tilauspalvelu_jwt_user_client.post(retry_url)).status_code == 403
        product_headers = {"X-ClientCert-DN": f"CN=fake.{urlsplit(ORIGIN).hostname},O=N/A"}
        assert (await client.post(retry_url, headers=product_headers)).status_code == 403
        listing = "/api/v1/enrollment/list"
        product_list = await client.get(listing, headers=product_headers)
        product_list.raise_for_status()
        assert all("provisioning_status" not in row for row in product_list.json()["callsign_list"])
        response = await admin.get(listing)
        response.raise_for_status()
        assert (
            next(row for row in response.json()["callsign_list"] if row["callsign"] == callsign)["provisioning_status"]
            == "failed"
        )

        issued = await Enrollment.by_callsign(callsign)
        assert issued.has_live_acme_operation()
        assert (await admin.post(retry_url)).status_code == 503
        issued_id = issued.pk
        with EngineWrapper.get_session() as session:
            order_meta = acme.order_data(issued)
            order_meta[ACME_PROVISIONING_KEY]["status"] = "pending"
            issued.extra = {
                **issued.extra,
                ACME_ORDER_KEY: {
                    **order_meta,
                    ACME_OPERATION_KEY: {"owner": "abandoned", "expires_at": time.time() - 1},
                },
            }
            session.add(issued)
            session.commit()
        list_item_url = f"{listing}?code={approval['approvecode']}"
        assert (await admin.get(list_item_url)).json()["callsign_list"][0]["provisioning_status"] == "stale"

        def read_with_locks() -> dict[str, Any]:
            with EngineWrapper.get_session() as session:
                Person.lock_provisioning(session, person.pk)
                locked = session.exec(
                    select(Enrollment).where(Enrollment.pk == issued_id).with_for_update(nowait=True)
                ).one()
                return acme.order_data(locked)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_instance), base_url=ORIGIN, headers=admin.headers
        ) as admin_http:
            retry = asyncio.create_task(admin_http.post(retry_url))
            try:
                await asyncio.wait_for(first_retry_started.wait(), timeout=10)
                progress = read_with_locks()
                assert progress[ACME_PROVISIONING_KEY]["status"] == "pending"
                assert progress[ACME_OPERATION_KEY]["owner"] != "abandoned"
                with pytest.raises(BackendError, match="lease expired"):
                    acme._save_provisioning(issued_id, person.pk, "abandoned", [], status=None, release=True)
                assert (await admin_http.post(retry_url)).status_code == 503
                assert (await admin_http.delete(f"/api/v1/people/{callsign}")).status_code == 409
            finally:
                release_first_retry.set()
                (await retry).raise_for_status()
        (await admin.post(retry_url)).raise_for_status()
        assert keycloak_calls == 2
        assert sorted(attempts) == ["fake", "interoptest", "nonexistent"]
        response = await admin.get(list_item_url)
        response.raise_for_status()
        assert "provisioning_status" not in response.json()["callsign_list"][0]
        assert signing_calls == 2
        assert (await apple.send(finalized.json()["certificate"])).content == package.content

        issued = await Enrollment.by_callsign(callsign)
        with EngineWrapper.get_session() as session:
            issued.extra = {
                **issued.extra,
                ACME_ORDER_KEY: {**acme.order_data(issued), ACME_PROVISIONING_KEY: {"status": "failed", "done": []}},
            }
            session.add(issued)
            session.commit()
        revoke = AsyncMock(side_effect=[CertError("CA temporarily unavailable"), None])

        async def verify_keycloak_delete(_user: Any, *, resume: bool) -> bool:
            assert resume
            state = read_with_locks()
            assert ACME_OPERATION_KEY in state
            assert ACME_PROVISIONING_KEY not in state
            return True

        delete_kc_user = AsyncMock(side_effect=verify_keycloak_delete)
        monkeypatch.setattr(people_db, "revoke_pem", revoke)
        monkeypatch.setattr(people_db.KCClient, "delete_kc_user", delete_kc_user)
        notify_products = AsyncMock(side_effect=[{"fake": OperationResultResponse(success=True)}, {}])
        monkeypatch.setattr(people_db, "post_to_all_products", notify_products)
        response = await admin.delete(f"/api/v1/people/{callsign}")
        response.raise_for_status()
        assert response.json()["success"] is False
        # The CA failure does not keep the Keycloak account open.
        delete_kc_user.assert_awaited_once()
        assert ACME_PROVISIONING_KEY not in acme.order_data(await Enrollment.by_callsign(callsign))
        assert (await admin.post(retry_url)).status_code == 404
        assert (await apple.send(finalized.json()["certificate"])).status_code == 403
        assert await person.revoke(x509.ReasonFlags.privilege_withdrawn)
        assert revoke.await_count == 2
        delete_kc_user.assert_awaited_once()
        assert notify_products.await_args_list[-1].kwargs["exclude"] == {"fake"}
        assert people_db.REVOCATION_KEY not in (await Person.by_pk(person.pk, allow_deleted=True)).extra

        audits = [vars(entry) for entry in caplog.records if vars(entry).get("enrollment_id") == str(issued_id)]
        for action, state, outcome, count in (
            ("acme_order_bound", "awaiting_acme", "success", 1),
            ("acme_attestation_verified", "awaiting_acme", "success", 1),
            ("acme_csr_pinned", "awaiting_acme", "success", 1),
            ("acme_certificate_issued", "approved", "success", 1),
            ("acme_provisioning_started", "approved", "success", 2),
            ("acme_provisioning_step", "approved", "success", 2),
            ("acme_provisioning_failed", "approved", "failure", 1),
            ("acme_provisioning_completed", "approved", "success", 1),
            ("acme_provisioning_cancelled", "approved", "success", 1),
        ):
            matches = [event for event in audits if event["event.action"] == action]
            assert len(matches) == count, action
            for event in matches:
                assert event["destination.user.name"] == callsign
                assert event["enrollment_state"] == state
                assert event["event.outcome"] == outcome
        assert sorted(
            event["provisioning_step"] for event in audits if event["event.action"] == "acme_provisioning_step"
        ) == ["keycloak", "pfx"]
        failures = {
            (event["event.action"], event.get("error_code")) for event in audits if event["event.outcome"] == "failure"
        }
        assert {("acme_challenge", "badAttestationStatement"), ("acme_finalize", "serverInternal")} <= failures
        sensitive = (
            invite_code,
            approval["approvecode"],
            invited.json()["jwt"],
            identity["ClientIdentifier"],
            apple.account.rsplit("/", 1)[-1],
            nonce,
            challenge["token"],
            evidence["attObj"],
            request["csr"],
        )
        assert not any(secret in repr(audits) for secret in sensitive)

        stale = f"acme{secrets.token_hex(4)}"
        expired = await client.post(
            "/api/v1/enrollment/invitecode/enroll", json={"invite_code": invite_code, "callsign": stale, "acme": True}
        )
        expired.raise_for_status()
        (
            await admin.post(
                "/api/v1/enrollment/accept", json={"callsign": stale, "approvecode": expired.json()["approvecode"]}
            )
        ).raise_for_status()
        stale_record = await Enrollment.by_callsign(stale)
        with EngineWrapper.get_session() as session:
            stale_record.decided_on = datetime.datetime.now(datetime.UTC) - ACME_AUTHORIZATION_LIFETIME
            session.add(stale_record)
            session.commit()
            session.refresh(stale_record)
        stale_id = {"identifiers": [{"type": "permanent-identifier", "value": stale_record.acme_client_identifier}]}
        assert (await apple.send(directory["newOrder"], stale_id)).status_code == 403

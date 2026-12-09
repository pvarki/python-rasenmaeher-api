"""Federation Hub routes: only the orchestrator key, the exact body, and one fixed product call."""

import hashlib
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from multikeyjwt import Issuer, Verifier

from rasenmaeher_api.rmsettings import RMSettings
from rasenmaeher_api.web.api.federation import views
from rasenmaeher_api.web.api.middleware import federation as middleware
from rasenmaeher_api.web.api.middleware.federation import orchestrator_verifier
from tests.conftest import JWT_PATH

from .test_authorization import LOCAL, REMOTE, claims, sign
from .test_dispatch import success

DATA: dict[str, Any] = json.loads(
    (Path(__file__).parent.parent / "data" / "federation" / "hub_fixtures.json").read_text(encoding="utf-8")
)
OPS: dict[str, dict[str, Any]] = {k: v for k, v in DATA.items() if isinstance(v, dict) and "token_claims" in v}
MOTHER = OPS["hub_trust"]["target"]


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def hub_claims(name: str, **overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    return {
        "iss": "orchestrator",
        "sub": "orchestrator",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "nonce": str(uuid4()),
        **OPS[name]["token_claims"],
        **overrides,
    }


@pytest.fixture
def hub(client: TestClient, consume: AsyncMock, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    client.app.include_router(views.router, prefix="/api/v1/federation")
    RMSettings.singleton().kraftwerk_manifest_dict["products"] = {
        "tak": {"api": "https://tak.local.example:4626/"},
        "fedhub": {"api": "https://fedhub.local.example:4626/"},
    }
    monkeypatch.setattr(middleware, "orchestrator_verifier", lambda: Verifier(pubkeypath=JWT_PATH / "cl_jwtRS256.pub"))
    return client


@pytest.fixture
def product(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    session = MagicMock()
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=False)
    response = MagicMock(status=200)
    response.json = AsyncMock()
    session.response = response
    for method in (session.get, session.post, session.put):
        method.return_value.__aenter__ = AsyncMock(return_value=response)
        method.return_value.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(views, "get_session_winit", AsyncMock(return_value=session))
    return session


def call(
    hub: TestClient, issuer: Issuer, name: str, *, claims: dict[str, Any] | None = None, raw: bytes | None = None
) -> httpx.Response:
    op = OPS[name]
    RMSettings.singleton().kraftwerk_manifest_dict["dns"] = op["target"]
    token = sign(issuer, claims or hub_claims(name))
    return hub.request(
        op["method"],
        op["path"],
        content=op["body_raw"].encode() if raw is None else raw,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )


@pytest.mark.parametrize("name", sorted(OPS))
def test_fixture_operation(
    hub: TestClient, product: MagicMock, consume: AsyncMock, issuer_cl: Issuer, name: str
) -> None:
    op = OPS[name]
    product.response.json.return_value = op["response"]
    response = call(hub, issuer_cl, name)
    assert response.status_code == 200, response.text
    assert response.json() == op["response"]
    method = getattr(product, op["method"].lower())
    url = method.call_args.args[0]
    assert url == f"https://{op['path'].split('/')[-2]}.local.example:4626/api/v1/federation/{name}"
    assert method.call_args.kwargs["json"] == op["request"]
    assert method.call_args.kwargs["allow_redirects"] is False
    consume.assert_awaited_once()
    assert consume.await_args.args[1]["body_sha256"] == op["token_claims"]["body_sha256"]


def test_body_hash_binds_exact_bytes(
    hub: TestClient, product: MagicMock, consume: AsyncMock, issuer_cl: Issuer
) -> None:
    # Same JSON, different bytes: the signature covers the raw body, not its meaning.
    raw = json.dumps(OPS["hub_trust"]["request"]).encode()
    assert raw.decode() != OPS["hub_trust"]["body_raw"]
    assert call(hub, issuer_cl, "hub_trust", raw=raw).status_code == 403
    consume.assert_not_called()
    product.post.assert_not_called()


@pytest.mark.parametrize(
    ("name", "overrides", "dropped"),
    [
        ("hub_trust", {}, "body_sha256"),
        ("hub_trust", {}, "remote_base"),
        ("hub_trust", {"remote_base": "other.example.org"}, None),
        ("hub_trust", {"federation_direction": "BOTH"}, None),
        ("hub_restart", {"remote_base": MOTHER}, None),
        ("hub_restart", {"policy_version": 42}, None),
        ("hub_policy", {"policy_version": 41}, None),
        ("hub_policy", {"policy_version": "42"}, None),
        ("hub_policy", {}, "policy_version"),
        ("state", {"body_sha256": sha256(b"{}")}, None),
    ],
)
def test_invalid_hub_claims(
    hub: TestClient,
    product: MagicMock,
    consume: AsyncMock,
    issuer_cl: Issuer,
    name: str,
    overrides: dict[str, Any],
    dropped: str | None,
) -> None:
    claims = hub_claims(name, **overrides)
    if dropped:
        del claims[dropped]
    response = call(hub, issuer_cl, name, claims=claims)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "invalid_federation_claims"
    consume.assert_not_called()


def test_only_orchestrator_key(
    hub: TestClient,
    product: MagicMock,
    consume: AsyncMock,
    issuer_cl: Issuer,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    other = tmp_path / "external.pub"
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    other.write_bytes(key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(middleware, "orchestrator_verifier", lambda: Verifier(pubkeypath=other))
    response = call(hub, issuer_cl, "hub_restart")
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "invalid_federation_token"
    consume.assert_not_called()
    # The direct TAK routes keep trusting every key in the key folder.
    product.response.json.return_value = success("trust")
    RMSettings.singleton().kraftwerk_manifest_dict["dns"] = LOCAL
    legacy = hub.post(
        "/api/v1/federation/tak/trust",
        json={"remote_base": REMOTE},
        headers={"Authorization": f"Bearer {sign(issuer_cl, claims())}"},
    )
    assert legacy.status_code == 200


def test_real_orchestrator_verifier(
    hub: TestClient,
    product: MagicMock,
    consume: AsyncMock,
    issuer_cl: Issuer,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(middleware, "orchestrator_verifier", orchestrator_verifier)
    monkeypatch.setenv("JWT_PUBKEY_PATH", str(tmp_path))
    response = call(hub, issuer_cl, "hub_restart")
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "trusted_keys_unavailable"
    (tmp_path / "external.pub").write_bytes((JWT_PATH / "cl_jwtRS256.pub").read_bytes())
    product.response.json.return_value = OPS["hub_restart"]["response"]
    assert call(hub, issuer_cl, "hub_restart").status_code == 200


def policy_raw(mutate: Any) -> bytes:
    body = json.loads(OPS["hub_policy"]["body_raw"])
    mutate(body)
    return json.dumps(body).encode()


def test_group_lists_not_supported(hub: TestClient, product: MagicMock, consume: AsyncMock, issuer_cl: Issuer) -> None:
    raw = policy_raw(lambda body: body["edges"][0].update(groups=["alas"]))
    response = call(hub, issuer_cl, "hub_policy", claims=hub_claims("hub_policy", body_sha256=sha256(raw)), raw=raw)
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "groups_not_supported"
    consume.assert_not_called()
    product.put.assert_not_called()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda body: body["nodes"].append(dict(body["nodes"][0])),
        lambda body: body["edges"].append({"from": "1k", "to": "missing", "groups": "all"}),
        lambda body: body["edges"].append({"from": "pst", "to": "pst", "groups": "all"}),
        lambda body: body["edges"].append(dict(body["edges"][0])),
        lambda body: body["nodes"][0].update(id="PST"),
        lambda body: body.update(policy_version="42"),
        lambda body: body.update(policy_version=0),
        lambda body: body.update(name="custom"),
    ],
)
def test_invalid_policy(
    hub: TestClient, product: MagicMock, consume: AsyncMock, issuer_cl: Issuer, mutate: Any
) -> None:
    raw = policy_raw(mutate)
    response = call(hub, issuer_cl, "hub_policy", claims=hub_claims("hub_policy", body_sha256=sha256(raw)), raw=raw)
    assert response.status_code == 422
    consume.assert_not_called()


def test_fedhub_not_installed(hub: TestClient, product: MagicMock, issuer_cl: Issuer) -> None:
    del RMSettings.singleton().kraftwerk_manifest_dict["products"]["fedhub"]
    response = call(hub, issuer_cl, "hub_restart")
    assert response.status_code == 404
    assert response.json()["detail"] == DATA["errors"]["fedhub_missing"]["detail"]


def test_hub_deployment_joins_itself(hub: TestClient, product: MagicMock, issuer_cl: Issuer) -> None:
    raw = json.dumps({"remote_base": MOTHER}).encode()
    product.response.json.return_value = {**OPS["hub_trust"]["response"], "remote_base": MOTHER}
    claims = hub_claims("hub_trust", remote_base=MOTHER, body_sha256=sha256(raw))
    assert call(hub, issuer_cl, "hub_trust", claims=claims, raw=raw).status_code == 200


@pytest.mark.parametrize(
    ("name", "override"),
    [
        ("hub_outgoing", {"address": "fedhub.other.example.org"}),
        ("hub_outgoing", {"hub_ca_fingerprint": ":".join(["AB"] * 32)}),
        ("hub_outgoing", {"port": 9001}),
        ("hub_trust", {"remote_base": "other.example.org"}),
        ("hub_policy", {"policy_version": 41}),
        ("hub_state", {"policy_version": "42"}),
        ("hub_untrust", {"operation": "hub_disconnect"}),
        ("state", {"unexpected": True}),
    ],
)
def test_wrong_readback(
    hub: TestClient, product: MagicMock, issuer_cl: Issuer, name: str, override: dict[str, Any]
) -> None:
    product.response.json.return_value = {**OPS[name]["response"], **override}
    response = call(hub, issuer_cl, name)
    assert response.status_code == 502
    assert response.json()["detail"]["code"] == f"invalid_{OPS[name]['path'].split('/')[-2]}_response"


def test_product_error_passthrough(hub: TestClient, product: MagicMock, issuer_cl: Issuer) -> None:
    error = DATA["errors"]["hub_policy_unknown_ca"]
    product.response.status = error["status"]
    product.response.json.return_value = {"detail": error["detail"]}
    response = call(hub, issuer_cl, "hub_policy")
    assert response.status_code == 409
    detail = response.json()["detail"]
    assert (detail["code"], detail["stage"], detail["may_have_changed"]) == ("ca_not_trusted", "validate", False)
    assert detail["message"] == "Hub federation prerequisites or settings conflict"


def test_hub_audit(
    hub: TestClient, product: MagicMock, consume: AsyncMock, issuer_cl: Issuer, caplog: pytest.LogCaptureFixture
) -> None:
    product.response.json.return_value = OPS["hub_policy"]["response"]
    with caplog.at_level("AUDIT"):
        assert call(hub, issuer_cl, "hub_policy").status_code == 200
    record = [r for r in caplog.records if r.message == "TAK federation request"][-1]
    assert record.__dict__["event.action"] == "fedhub_federation_hub_policy"
    assert record.__dict__["event.outcome"] == "success"
    assert record.policy_version == 42
    assert record.body_sha256 == OPS["hub_policy"]["token_claims"]["body_sha256"]
    assert consume.await_args.args[1]["policy_version"] == 42
    assert "remote_base" not in consume.await_args.args[1]

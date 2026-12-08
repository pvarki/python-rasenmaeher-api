"""Test service users (admin-created accounts without enrollment)"""

import asyncio
import logging
import uuid

import pytest
from async_asgi_testclient import TestClient  # type: ignore[import-untyped]

from rasenmaeher_api.db import Person
from rasenmaeher_api.rmsettings import RMSettings

from .conftest import tms_wait

LOGGER = logging.getLogger(__name__)


def _svc_callsign() -> str:
    """Random valid service callsign"""
    return f"svc{uuid.uuid4().hex[:12]}"


async def _create(client: TestClient, callsign: str, description: str = "test service") -> dict[str, str]:
    resp = await client.post("/api/v1/people/service", json={"callsign": callsign, "description": description})
    assert resp.status_code == 200, resp.text
    try:
        await asyncio.wait_for(tms_wait(), timeout=10.0)
    except TimeoutError:
        LOGGER.warning("Taskmaster wait timed out")
    return dict(resp.json())


@pytest.mark.asyncio(loop_scope="session")
async def test_create_and_list(user_mtls_admin_client: TestClient) -> None:
    """Create a service user and see it listed"""
    callsign = _svc_callsign()
    payload = await _create(user_mtls_admin_client, callsign, "video relay")
    assert payload["callsign"] == callsign
    assert payload["description"] == "video relay"
    assert payload["created_by"]

    person = await Person.by_callsign(callsign)
    assert await person.is_service_user()
    assert not await person.has_role("admin")

    resp = await user_mtls_admin_client.get("/api/v1/people/service")
    assert resp.status_code == 200
    listed = {item["callsign"]: item for item in resp.json()["service_users"]}
    assert callsign in listed
    assert listed[callsign]["description"] == "video relay"

    # Also visible in the generic people list with the service role so UIs can tell them apart
    resp = await user_mtls_admin_client.get("/api/v1/people/list")
    assert resp.status_code == 200
    people = {item["callsign"]: item for item in resp.json()["callsign_list"]}
    assert "service" in people[callsign]["roles"]


@pytest.mark.asyncio(loop_scope="session")
async def test_create_duplicate(user_mtls_admin_client: TestClient) -> None:
    """Callsign collisions give 409"""
    callsign = _svc_callsign()
    await _create(user_mtls_admin_client, callsign)
    resp = await user_mtls_admin_client.post("/api/v1/people/service", json={"callsign": callsign})
    assert resp.status_code == 409
    resp = await user_mtls_admin_client.post("/api/v1/people/service", json={"callsign": callsign.upper()})
    assert resp.status_code == 409


@pytest.mark.parametrize(
    "callsign", ["ab", "has space", "-leading", "trailing_", "x" * 31, "fake.localmaeher.dev.pvarki.fi"]
)
@pytest.mark.asyncio(loop_scope="session")
async def test_create_invalid_callsign(user_mtls_admin_client: TestClient, callsign: str) -> None:
    """Callsigns are validated with the same rule as enrollment"""
    resp = await user_mtls_admin_client.post("/api/v1/people/service", json={"callsign": callsign})
    assert resp.status_code == 422


@pytest.mark.asyncio(loop_scope="session")
async def test_create_reserved_callsign(user_mtls_admin_client: TestClient) -> None:
    """Service CNs (eg. rasenmaeher's own) can not be used as callsigns"""
    callsign = RMSettings.singleton().mtls_client_cert_cn
    resp = await user_mtls_admin_client.post("/api/v1/people/service", json={"callsign": callsign})
    assert resp.status_code == 409


@pytest.mark.asyncio(loop_scope="session")
async def test_create_dashed_callsign(user_mtls_admin_client: TestClient) -> None:
    """Dashes and underscores are allowed inside the callsign like for enrollment"""
    callsign = f"svc-{uuid.uuid4().hex[:8]}_x"
    payload = await _create(user_mtls_admin_client, callsign)
    assert payload["callsign"] == callsign


@pytest.mark.asyncio(loop_scope="session")
async def test_non_admin_forbidden(user_mtls_client: TestClient) -> None:
    """Normal users can not touch service users"""
    resp = await user_mtls_client.post("/api/v1/people/service", json={"callsign": _svc_callsign()})
    assert resp.status_code == 403
    resp = await user_mtls_client.get("/api/v1/people/service")
    assert resp.status_code == 403
    resp = await user_mtls_client.get("/api/v1/product/proxy-as/whoever/fake/api/v1/healthcheck")
    assert resp.status_code == 403


@pytest.mark.asyncio(loop_scope="session")
async def test_proxy_as(user_mtls_admin_client: TestClient) -> None:
    """Admin can proxy to product as a service user"""
    callsign = _svc_callsign()
    await _create(user_mtls_admin_client, callsign)
    resp = await user_mtls_admin_client.get(f"/api/v1/product/proxy-as/{callsign}/fake/api/v1/healthcheck")
    assert resp.status_code == 200
    resp = await user_mtls_admin_client.get(f"/api/v1/product/proxy-as/{callsign}/fake/api/v1/users/created")
    assert resp.status_code == 403
    resp = await user_mtls_admin_client.get(f"/api/v1/product/proxy-as/{callsign}/nosuchproduct/api/v1/healthcheck")
    assert resp.status_code == 404


@pytest.mark.asyncio(loop_scope="session")
async def test_proxy_as_human_refused(user_mtls_admin_client: TestClient, user_mtls_client: TestClient) -> None:
    """Admins can not impersonate normal users"""
    human = user_mtls_client.headers["X-ClientCert-DN"].split(",")[0].removeprefix("CN=")
    resp = await user_mtls_admin_client.get(f"/api/v1/product/proxy-as/{human}/fake/api/v1/healthcheck")
    assert resp.status_code == 404
    resp = await user_mtls_admin_client.get(f"/api/v1/people/service/{human}/pfx")
    assert resp.status_code == 404
    resp = await user_mtls_admin_client.get("/api/v1/product/proxy-as/nosuchuser/fake/api/v1/healthcheck")
    assert resp.status_code == 404


@pytest.mark.asyncio(loop_scope="session")
async def test_pfx_download(user_mtls_admin_client: TestClient) -> None:
    """Admin can download the service user PFX"""
    callsign = _svc_callsign()
    await _create(user_mtls_admin_client, callsign)
    resp = await user_mtls_admin_client.get(f"/api/v1/people/service/{callsign}/pfx")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/x-pkcs12"
    assert len(resp.content) > 100


@pytest.mark.asyncio(loop_scope="session")
async def test_promote_refused(user_mtls_admin_client: TestClient) -> None:
    """Service users can not be made admins"""
    callsign = _svc_callsign()
    await _create(user_mtls_admin_client, callsign)
    resp = await user_mtls_admin_client.post("/api/v1/enrollment/promote", json={"callsign": callsign})
    assert resp.status_code == 400
    assert not await (await Person.by_callsign(callsign)).has_role("admin")


@pytest.mark.asyncio(loop_scope="session")
async def test_revoke(user_mtls_admin_client: TestClient) -> None:
    """Revoking uses the normal people DELETE and removes from list and proxy-as"""
    callsign = _svc_callsign()
    await _create(user_mtls_admin_client, callsign)
    resp = await user_mtls_admin_client.delete(f"/api/v1/people/{callsign}")
    assert resp.status_code == 200
    assert resp.json()["success"]

    resp = await user_mtls_admin_client.get("/api/v1/people/service")
    assert callsign not in {item["callsign"] for item in resp.json()["service_users"]}
    resp = await user_mtls_admin_client.get(f"/api/v1/product/proxy-as/{callsign}/fake/api/v1/healthcheck")
    assert resp.status_code == 404
    # Revoked callsigns stay reserved
    resp = await user_mtls_admin_client.post("/api/v1/people/service", json={"callsign": callsign})
    assert resp.status_code == 409

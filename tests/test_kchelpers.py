"""Keycloak helper tests"""

from unittest.mock import AsyncMock, MagicMock

import pytest
from keycloak.exceptions import KeycloakDeleteError  # type: ignore[import-untyped]
from libpvarki.schemas.product import UserCRUDRequest

from rasenmaeher_api.kchelpers import KCClient, KCUserData
from rasenmaeher_api.rmsettings import RMSettings


@pytest.mark.asyncio
async def test_client_access_token_outlives_registration() -> None:
    """The initial access token must stay valid long enough to register a client"""
    kcadmin = MagicMock()
    kcadmin.a_create_initial_access_token = AsyncMock(return_value={"token": "x"})
    assert await KCClient(kcadmin).client_access_token() == {"token": "x"}
    kcadmin.a_create_initial_access_token.assert_awaited_once_with(count=1, expiration=60)


@pytest.mark.asyncio
async def test_keycloak_resumes_only_the_issued_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed group assignment can be retried without creating or adopting another account."""
    settings = RMSettings.singleton()
    monkeypatch.setattr(settings, "kc_enabled", True)
    monkeypatch.setitem(settings.kraftwerk_manifest_dict, "deployment", "testdeployment")
    product = UserCRUDRequest(uuid="identity", callsign="testcallsign", x509cert="issued certificate")
    kc = KCClient(MagicMock())
    email = kc.user_kc_email(KCUserData(productdata=product))
    existing = {"id": "kc-user-id", "email": email, "username": product.callsign}
    unrelated = {**existing, "email": f"other-{email}"}
    kc.kcadmin.a_get_users = AsyncMock(side_effect=[[], [existing], [unrelated], [existing]])
    kc.kcadmin.a_delete_user = AsyncMock()
    kc.kcadmin.a_create_user = AsyncMock(return_value=existing["id"])
    kc.kcadmin.a_get_user = AsyncMock(return_value=existing)
    groups = AsyncMock(side_effect=[RuntimeError("Keycloak group assignment failed"), True])
    monkeypatch.setattr(kc, "user_initial_groups", groups)
    monkeypatch.setattr(kc, "check_user_roles", AsyncMock(return_value=True))

    with pytest.raises(RuntimeError, match="group assignment failed"):
        await kc.create_kc_user(KCUserData(productdata=product), resume=True)
    resumed = await kc.create_kc_user(KCUserData(productdata=product), resume=True)
    assert resumed is not None and resumed.kc_id == existing["id"]
    with pytest.raises(ValueError, match="does not match the issued identity"):
        await kc.create_kc_user(KCUserData(productdata=product), resume=True)
    kc.kcadmin.a_create_user.assert_awaited_once()
    assert groups.await_count == 2
    assert await kc.delete_kc_user(KCUserData(productdata=product), resume=True)
    kc.kcadmin.a_delete_user.assert_awaited_once_with(existing["id"])


@pytest.mark.asyncio
async def test_delete_kc_user_accepts_already_deleted(monkeypatch: pytest.MonkeyPatch) -> None:
    """A retried revocation treats a missing Keycloak user as deleted, but not other errors."""
    monkeypatch.setattr(RMSettings.singleton(), "kc_enabled", True)
    product = UserCRUDRequest(uuid="identity", callsign="testcallsign", x509cert="issued certificate")
    kc = KCClient(MagicMock())
    kc.kcadmin.a_delete_user = AsyncMock(
        side_effect=[KeycloakDeleteError("User not found", response_code=404), KeycloakDeleteError("Boom", 500)]
    )
    user = KCUserData(productdata=product, kc_id="kc-user-id")
    assert await kc.delete_kc_user(user)
    with pytest.raises(KeycloakDeleteError):
        await kc.delete_kc_user(user)

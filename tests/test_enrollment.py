"""Test enrollment endpoint"""

import datetime
import logging
import plistlib
import secrets
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import cryptography.hazmat.primitives.serialization.pkcs12
import pytest
from async_asgi_testclient import TestClient  # type: ignore[import-untyped]
from cryptography import x509
from libpvarki.mtlshelp.csr import async_create_client_csr, async_create_keypair
from multikeyjwt import Issuer
from pydantic import BaseModel, ValidationError

from rasenmaeher_api.db import (
    EngineWrapper,
    Enrollment,
    EnrollmentPool,
    EnrollmentState,
    Person,
    enrollments,
)
from rasenmaeher_api.db.enrollments import ACME_AUTHORIZATION_LIFETIME
from rasenmaeher_api.rmsettings import RMSettings
from rasenmaeher_api.web.api.enrollment.schema import EnrollmentInitIn, EnrollmentInviteCodeEnrollIn
from rasenmaeher_api.web.api.firstuser.schema import FirstuserAddAdminIn
from tests.cert.helpers import CsrFactory, invalidate_signature

LOGGER = logging.getLogger(__name__)

CALLSIGN_STYLES = ["PhoneAcme", "PHONEACME", "phoneacme", "pHONE9aCME", "Phone_ACME", "phone-ACME"]


def unique_callsign(style: str) -> str:
    """Add a random suffix that keeps an all-uppercase style all uppercase."""
    suffix = secrets.token_hex(4)
    return style + (suffix.upper() if style.isupper() else suffix)


def assert_enrollment_audits(
    caplog: pytest.LogCaptureFixture,
    enrollment: Enrollment,
    expected: dict[str, tuple[str, str | None]],
    *sensitive: str,
) -> None:
    """Check committed audit events, including their order and safe fields."""
    events = [
        vars(record)
        for record in caplog.records
        if vars(record).get("enrollment_id") == str(enrollment.pk) and vars(record).get("event.action") in expected
    ]
    assert [event["event.action"] for event in events] == list(expected)
    for event in events:
        state, actor = expected[event["event.action"]]
        assert event["destination.user.name"] == enrollment.callsign
        assert event["event.outcome"] == "success"
        assert event["enrollment_state"] == state
        if actor is not None:
            assert event["user.name"] == actor
    assert not any(secret in repr(events) for secret in sensitive)


def test_enrollment_commit_failure_has_no_transition_audit(caplog: pytest.LogCaptureFixture) -> None:
    """A rolled-back decision must never appear as an approved enrollment in the audit trail."""
    enrollment = Enrollment(callsign="audit-test", approvecode="unused", state=EnrollmentState.APPROVED)
    session = Mock()
    session.commit.side_effect = RuntimeError("commit failed")
    with caplog.at_level(logging.INFO), pytest.raises(RuntimeError, match="commit failed"):
        enrollment.commit_with_audit(session, "enrollment_approved")
    assert all(vars(record).get("enrollment_id") != str(enrollment.pk) for record in caplog.records)


# GENERATE VERIFICATEION CODE
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_enroll_verif_code(
    tilauspalvelu_jwt_admin_client: TestClient,
    test_user_secrets: tuple[list[str], list[str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Test - verification code should succeed
    """
    with caplog.at_level("AUDIT"):
        resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/generate-verification-code")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)

    assert resp.status_code == 200
    enrollment = await Enrollment.by_callsign(test_user_secrets[0][0])
    assert_enrollment_audits(
        caplog, enrollment, {"enrollment_code_reset": ("approved", None)}, resp_dict["verification_code"]
    )


# GENERATE VERIFICATEION CODE - NO JWT - FAIL
@pytest.mark.asyncio(loop_scope="session")
async def test_enroll_verif_code_fail_no_jwt(unauth_client_session: TestClient) -> None:
    """
    Test - No JWT --> fail
    """

    resp = await unauth_client_session.post("/api/v1/enrollment/generate-verification-code")

    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code != 200


# SHOW VERIFICATION CODE INFO
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_enroll_show_verif_code(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - show verification code info
    """
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/generate-verification-code")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    _code: str = resp_dict["verification_code"]

    resp = await tilauspalvelu_jwt_admin_client.get(
        f"/api/v1/enrollment/show-verification-code-info?verification_code={_code}"
    )
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)

    assert resp.status_code == 200
    assert resp_dict["callsign"] != ""


# SHOW VERIFICATION CODE INFO - BAD CODE
# SHOW VERIFICATION CODE INFO - CODE EMPTY
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_enroll_show_verifcode_bad_code(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - show verification code info
    """
    resp = await tilauspalvelu_jwt_admin_client.get(
        "/api/v1/enrollment/show-verification-code-info?verification_code=nosuchcode"
    )
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)

    assert resp.status_code == 404
    assert resp_dict["detail"] != ""

    resp = await tilauspalvelu_jwt_admin_client.get("/api/v1/enrollment/show-verification-code-info?verification_code=")
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)

    assert resp.status_code == 400
    assert resp_dict["detail"] != ""


# SHOW VERIFICATION CODE INFO - NO JWT
@pytest.mark.asyncio(loop_scope="session")
async def test_show_verifcode_no_jwt(unauth_client_session: TestClient) -> None:
    """
    Test - no JWT, should fail
    """
    unauth_client_session.headers.clear()
    resp = await unauth_client_session.get(
        "/api/v1/enrollment/show-verification-code-info?verification_code=nosuchcode"
    )
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# SHOW VERIFICATION CODE INFO - NO PERMISSION
@pytest.mark.asyncio(loop_scope="session")
async def test_show_verifcode_no_permission(tilauspalvelu_jwt_user_client: TestClient) -> None:
    """
    Test - no such code --> fail
    """
    resp = await tilauspalvelu_jwt_user_client.get(
        "/api/v1/enrollment/show-verification-code-info?verification_code=nosuchcode"
    )
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# SHOW VERIFICATION CODE INFO - JWT SUB CANNOT BE FOUND
@pytest.mark.asyncio(loop_scope="session")
async def test_show_verifcode_sub_is_bonkers(tilauspalvelu_jwt_without_proper_user_client: TestClient) -> None:
    """
    Test - sub in JWT cannot be found
    """
    resp = await tilauspalvelu_jwt_without_proper_user_client.get(
        "/api/v1/enrollment/show-verification-code-info?verification_code=nosuchcode"
    )
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# HAVE I BEEN ACCEPTED - YES
@pytest.mark.asyncio(loop_scope="session")
async def test_have_i_been_accepted_yes(tilauspalvelu_jwt_user_client: TestClient) -> None:
    """
    Test - have i been accepted, yes
    """
    resp = await tilauspalvelu_jwt_user_client.get("/api/v1/enrollment/have-i-been-accepted")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["have_i_been_accepted"] is True
    assert resp.status_code == 200


# HAVE I BEEN ACCEPTED - NO
@pytest.mark.asyncio(loop_scope="session")
async def test_have_i_been_accepted_no(tilauspalvelu_jwt_user_koira_client: TestClient) -> None:
    """
    Test - have i been accepted, no
    """
    resp = await tilauspalvelu_jwt_user_koira_client.get("/api/v1/enrollment/have-i-been-accepted")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["have_i_been_accepted"] is False
    assert resp.status_code == 200


# HAVE I BEEN ACCEPTED - NO - NO JWT
@pytest.mark.asyncio(loop_scope="session")
async def test_have_i_been_accepted_no_jwt(unauth_client_session: TestClient) -> None:
    """
    Test - have i been - no JWt
    """
    unauth_client_session.headers.clear()
    resp = await unauth_client_session.get("/api/v1/enrollment/have-i-been-accepted")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize(("decision", "accepted"), [("accept", True), ("lock", False)])
async def test_have_i_been_accepted_after_decision(
    tilauspalvelu_jwt_admin_client: TestClient, unauth_client: TestClient, decision: str, accepted: bool
) -> None:
    """Only an approved enrollment counts as accepted, a rejected one does not"""
    admin = tilauspalvelu_jwt_admin_client
    invite = await admin.post("/api/v1/enrollment/invitecode/create")
    invite.raise_for_status()
    callsign = f"Accepted_{decision}_{secrets.token_hex(4)}"
    enrollment = await unauth_client.post(
        "/api/v1/enrollment/invitecode/enroll",
        json={"invite_code": invite.json()["invite_code"], "callsign": callsign},
    )
    enrollment.raise_for_status()
    auth_header = {"Authorization": f"Bearer {enrollment.json()['jwt']}"}
    url = "/api/v1/enrollment/have-i-been-accepted"

    assert (await unauth_client.get(url, headers=auth_header)).json()["have_i_been_accepted"] is False
    body = (
        {"callsign": callsign, "approvecode": enrollment.json()["approvecode"]}
        if decision == "accept"
        else {"callsign": callsign, "lock_reason": "test"}
    )
    (await admin.post(f"/api/v1/enrollment/{decision}", json=body)).raise_for_status()
    assert (await unauth_client.get(url, headers=auth_header)).json()["have_i_been_accepted"] is accepted


# STATUS USER FOUND
@pytest.mark.asyncio(loop_scope="session")
async def test_status_koira(
    tilauspalvelu_jwt_admin_client: TestClient, test_user_secrets: tuple[list[str], list[str]]
) -> None:
    """
    Test - get status
    """
    work_ids, _ = test_user_secrets
    koira_id = work_ids[3]
    resp = await tilauspalvelu_jwt_admin_client.get(f"/api/v1/enrollment/status?callsign={koira_id}")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200


# STATUS USER NOT FOUND
@pytest.mark.asyncio(loop_scope="session")
async def test_status_not_found(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - no such status
    """
    resp = await tilauspalvelu_jwt_admin_client.get("/api/v1/enrollment/status?callsign=ponikadoksissa")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)

    assert resp.status_code == 200


# LIST AS ADMIN USER
@pytest.mark.asyncio(loop_scope="session")
async def test_list_as_adm(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - list enrollments
    """
    resp = await tilauspalvelu_jwt_admin_client.get("/api/v1/enrollment/list")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["callsign_list"] is not None
    assert resp_dict["callsign_list"][0]["callsign"]
    assert not resp_dict["callsign_list"][0]["approvecode"]
    assert resp.status_code == 200


# LIST AS NORMAL USER
@pytest.mark.asyncio(loop_scope="session")
async def test_list_as_usr(tilauspalvelu_jwt_user_client: TestClient) -> None:
    """
    Test - list enrollments as normal user
    """
    resp = await tilauspalvelu_jwt_user_client.get("/api/v1/enrollment/list")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# INIT NEW USER
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_post_init(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - init new user
    """
    superjuusto = f"superjuusto_{secrets.token_hex(4)}"
    json_dict: dict[Any, Any] = {"callsign": superjuusto}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/init", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200
    assert resp_dict["callsign"] != ""

    ## INIT USER ALREADY FOUND
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/init", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# INIT AS NORMAL USER
@pytest.mark.asyncio(loop_scope="session")
async def test_init_as_usr(tilauspalvelu_jwt_user_client: TestClient) -> None:
    """
    Test - init as normal user --> fail
    """
    superkayra = f"superkayra_{secrets.token_hex(4)}"
    json_dict: dict[Any, Any] = {"callsign": superkayra}
    resp = await tilauspalvelu_jwt_user_client.post("/api/v1/enrollment/list", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 405


# PROMOTE NORMAL USER
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_promote_demote(
    tilauspalvelu_jwt_admin_client: TestClient, test_user_secrets: tuple[list[str], list[str]]
) -> None:
    """
    Test - promote user
    """
    work_ids, _ = test_user_secrets
    kissa_id = work_ids[2]
    json_dict: dict[Any, Any] = {"callsign": kissa_id}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/promote", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # DEMOTE NORMAL USER
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/demote", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # PROMOTE USER - ALREADY ADMIN
    secondadmin = work_ids[1]
    json_dict = {"callsign": secondadmin}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/promote", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 400


# PROMOTE AS NORMAL USER - NO PERMISSION
# DEMOTE AS NORMAL USER - NO PERMISSION
@pytest.mark.asyncio(loop_scope="session")
async def test_promote_as_usr(
    tilauspalvelu_jwt_user_client: TestClient, test_user_secrets: tuple[list[str], list[str]]
) -> None:
    """
    Test - promote user, no permissions
    """
    work_ids, _ = test_user_secrets
    kissa_id = work_ids[2]
    json_dict: dict[Any, Any] = {"callsign": kissa_id}
    resp = await tilauspalvelu_jwt_user_client.post("/api/v1/enrollment/promote", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# LOCK USER
@pytest.mark.xfail(reason="TODO: Figure out why only these two started failing")
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_lock(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - lock
    """
    lockme = f"lockme_{secrets.token_hex(4)}"
    json_dict: dict[Any, Any] = {"callsign": lockme}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/init", json=json_dict)
    assert resp.status_code == 200

    json_dict = {"callsign": lockme, "lock_reason": "pytest"}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/lock", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200


# LOCK USER - NO PERMISSION
@pytest.mark.asyncio(loop_scope="session")
async def test_lock_as_usr(
    tilauspalvelu_jwt_user_client: TestClient, test_user_secrets: tuple[list[str], list[str]]
) -> None:
    """
    Test - lock as normal use
    """
    work_ids, _ = test_user_secrets
    kissa_id = work_ids[2]
    json_dict: dict[Any, Any] = {"callsign": kissa_id}
    resp = await tilauspalvelu_jwt_user_client.post("/api/v1/enrollment/lock", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# ACCEPT
@pytest.mark.xfail(reason="TODO: Figure out why only these two started failing")
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_accept(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - accept enrollment
    """
    acceptme = f"acceptme_{secrets.token_hex(4)}"
    json_dict: dict[Any, Any] = {"callsign": acceptme}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/init", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200
    assert "approvecode" in resp_dict

    json_dict = {"callsign": acceptme, "approvecode": resp_dict["approvecode"]}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/accept", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # ACCEPT - ALREADY ACCEPTED
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/accept", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 403


# ACCEPT - NO PERMISSIONS
@pytest.mark.asyncio(loop_scope="session")
async def test_accept_as_usr(
    tilauspalvelu_jwt_user_client: TestClient, test_user_secrets: tuple[list[str], list[str]]
) -> None:
    """
    Test - accept, no permissions -> fail
    """
    work_ids, _ = test_user_secrets
    kissa_id = work_ids[2]
    json_dict: dict[Any, Any] = {"callsign": kissa_id, "approvecode": "nocode"}
    resp = await tilauspalvelu_jwt_user_client.post("/api/v1/enrollment/accept", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# ACCEPT - NO SUCH USER
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_accept_no_such_user(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - accept a ghost
    """
    json_dict: dict[Any, Any] = {"callsign": "duhnosuchuser", "approvecode": "nosuchcode"}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/accept", json=json_dict)
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 404
    assert resp_dict["detail"] != ""


# CREATE INVITE CODE
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_invitecode_create(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - create invite code
    """
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    _inv_code = resp_dict["invite_code"]
    assert resp.status_code == 200
    assert _inv_code != ""

    # INVITE CODE SHOULD CHANGE
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict = resp.json()
    assert resp.status_code == 200
    assert _inv_code != resp_dict["invite_code"]


# CREATE INVITE - NO RIGHTS
@pytest.mark.asyncio(loop_scope="session")
async def test_create_as_usr(tilauspalvelu_jwt_user_client: TestClient) -> None:
    """
    Test - normal user create invite code --> fail
    """
    resp = await tilauspalvelu_jwt_user_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["detail"] != ""
    assert resp.status_code == 403


# INVITE CODE DEACTIVATE
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_invitecode_deactivate(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - deactivate invite code
    """
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    _inv_code = resp_dict["invite_code"]
    assert resp.status_code == 200
    assert _inv_code != ""

    json_dict: dict[Any, Any] = {"invite_code": _inv_code}
    resp = await tilauspalvelu_jwt_admin_client.put("/api/v1/enrollment/invitecode/deactivate", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # INVITE CODE DEACTIVATE - ALREADY DEACTIVATED
    json_dict = {"invite_code": _inv_code}
    resp = await tilauspalvelu_jwt_admin_client.put("/api/v1/enrollment/invitecode/deactivate", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200


# INVITE CODE ACTIVATE
@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("tilauspalvelu_jwt_admin_client", [{"test": "value", "xclientcert": False}], indirect=True)
async def test_invitecode_activate(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - activate invite code
    """
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    _inv_code = resp_dict["invite_code"]
    assert resp.status_code == 200
    assert _inv_code != ""

    json_dict: dict[Any, Any] = {"invite_code": _inv_code}
    resp = await tilauspalvelu_jwt_admin_client.put("/api/v1/enrollment/invitecode/activate", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # INVITE CODE ACTIVATE - ALREADY ACTIVE
    json_dict = {"invite_code": _inv_code}
    resp = await tilauspalvelu_jwt_admin_client.put("/api/v1/enrollment/invitecode/activate", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200


# CHECK INVITE CODE
@pytest.mark.asyncio(loop_scope="session")
async def test_invite_code(tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """
    Test - check invite code
    """
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    _inv_code = resp_dict["invite_code"]
    assert resp.status_code == 200
    assert _inv_code != ""

    resp = await tilauspalvelu_jwt_admin_client.get(f"/api/v1/enrollment/invitecode?invitecode={_inv_code}")
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["invitecode_is_active"] is True
    assert resp.status_code == 200

    # CHECK INVITE CODE - NOT FOUND
    resp = await tilauspalvelu_jwt_admin_client.get("/api/v1/enrollment/invitecode?invitecode=qweewqioweqioweq")
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp_dict["invitecode_is_active"] is False
    assert resp.status_code == 200


# ENROLL WITH INVITE CODE
@pytest.mark.asyncio(loop_scope="session")
async def test_enroll_with_invite_code(
    tilauspalvelu_jwt_admin_client: TestClient,
    unauth_client_session: TestClient,
    test_user_secrets: tuple[list[str], list[str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Test - enroll with invite code
    """
    caplog.set_level("AUDIT")
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    _inv_code = resp_dict["invite_code"]
    assert resp.status_code == 200
    assert _inv_code != ""

    enrollenrique = f"enrollenrique_{secrets.token_hex(4)}"
    json_dict: dict[Any, Any] = {"invite_code": _inv_code, "callsign": enrollenrique}
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200
    assert resp_dict["jwt"] != ""
    assert resp_dict["approvecode"] != ""
    enrique_jwt = resp_dict["jwt"]
    enrique_ac = resp_dict["approvecode"]

    # list enrollments filter by code
    resp = await tilauspalvelu_jwt_admin_client.get(f"/api/v1/enrollment/list?code={enrique_ac}")
    resp_dict = resp.json()
    assert resp_dict["callsign_list"] is not None
    assert resp_dict["callsign_list"][0]["callsign"] == enrollenrique
    assert resp_dict["callsign_list"][0]["approvecode"] == enrique_ac

    # ENROLL WITH INVITE CODE - BAD CODE
    json_dict = {"invite_code": "nosuchcode123", "callsign": "asdasds"}
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 404
    assert resp_dict["detail"] != ""

    # ENROLL WITH INVITE CODE - USERNAME TAKEN
    json_dict = {"invite_code": _inv_code, "callsign": enrollenrique}
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 400
    assert "taken" in resp_dict["detail"]

    # ENROLL WITH INVITE CODE - SERVICE CN AS CALLSIGN
    json_dict = {"invite_code": _inv_code, "callsign": "RasenMaeher"}
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 400
    assert resp_dict["detail"] == "Callsign reserved"

    # ENROLL WITH INVITE CODE - CODE IS LOCKED
    json_dict = {"invite_code": _inv_code}
    resp = await tilauspalvelu_jwt_admin_client.put("/api/v1/enrollment/invitecode/deactivate", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    enriquescousin = f"enriquescousin_{secrets.token_hex(4)}"
    json_dict = {"invite_code": _inv_code, "callsign": enriquescousin}
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 400
    assert "disabled" in resp_dict["detail"]

    # Accept the enrollment
    json_dict = {"callsign": enrollenrique, "approvecode": enrique_ac}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/accept", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # Fetch the PFX
    unauth_client_session.headers.clear()
    unauth_client_session.headers.update({"Authorization": f"Bearer {enrique_jwt}"})
    resp = await unauth_client_session.get(f"/api/v1/enduserpfx/{enrollenrique}")
    resp.raise_for_status()
    pfxdata = cryptography.hazmat.primitives.serialization.pkcs12.load_pkcs12(
        resp.content, enrollenrique.encode("ascii")
    )
    assert pfxdata.key
    assert pfxdata.cert

    # Fetch also with alternative URLs
    pfxurl = f"/api/v1/enduserpfx/{enrollenrique}.pfx"
    LOGGER.debug(f"Trying: {pfxurl}")
    unauth_client_session.headers.update({"Authorization": f"Bearer {enrique_jwt}"})
    resp = await unauth_client_session.get(pfxurl)
    resp.raise_for_status()
    pfxurl2 = f"/api/v1/enduserpfx/{enrollenrique}_{RMSettings.singleton().deployment_name}.pfx"
    LOGGER.debug(f"Trying: {pfxurl2}")
    unauth_client_session.headers.update({"Authorization": f"Bearer {enrique_jwt}"})
    resp = await unauth_client_session.get(
        pfxurl2,
    )
    resp.raise_for_status()

    del unauth_client_session.headers["Authorization"]
    enrollment = await Enrollment.by_callsign(enrollenrique)
    assert_enrollment_audits(
        caplog,
        enrollment,
        {"enrollment_created": ("pending", None), "enrollment_approved": ("approved", test_user_secrets[0][0])},
        _inv_code,
        enrique_ac,
        enrique_jwt,
    )


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
@pytest.mark.parametrize("app_instance", ["RSA"], indirect=True)
async def test_acme_invite_enrollment(
    tilauspalvelu_jwt_admin_client: TestClient,
    tilauspalvelu_jwt_user_client: TestClient,
    unauth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    test_user_secrets: tuple[list[str], list[str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Approve a device enrollment, then verify only an admin can renew its expired approval."""
    caplog.set_level("AUDIT")
    admin = tilauspalvelu_jwt_admin_client
    invite = await admin.post("/api/v1/enrollment/invitecode/create")
    invite.raise_for_status()
    callsign = unique_callsign("PHONEACME")
    enroll_url = "/api/v1/enrollment/invitecode/enroll"
    profile_url = "/api/v1/enrollment/acme-profile"
    enrollment_request = {"invite_code": invite.json()["invite_code"], "callsign": callsign, "acme": True}

    assert (await unauth_client.get(profile_url)).status_code == 403
    assert (await unauth_client.post(enroll_url, json={**enrollment_request, "csr": "device-csr"})).status_code == 422
    assert (
        await unauth_client.post(enroll_url, json={**enrollment_request, "callsign": "Phone.Acme"})
    ).status_code == 422
    enrollment = await unauth_client.post(enroll_url, json=enrollment_request)
    enrollment.raise_for_status()
    assert (await unauth_client.post(enroll_url, json=enrollment_request)).status_code == 400

    auth_header = {"Authorization": f"Bearer {enrollment.json()['jwt']}"}
    accept_url = "/api/v1/enrollment/accept"
    accept_request = {"callsign": callsign, "approvecode": enrollment.json()["approvecode"]}
    assert (await unauth_client.get(profile_url, headers=auth_header)).status_code == 409
    assert (await admin.post(accept_url, json={**accept_request, "approvecode": "invalid"})).status_code == 403
    approved = await admin.post(accept_url, json=accept_request)
    approved.raise_for_status()
    assert (await admin.post(accept_url, json=accept_request)).status_code == 409

    status_url = f"/api/v1/enrollment/status?callsign={callsign}"
    list_url = f"/api/v1/enrollment/list?code={accept_request['approvecode']}"
    status = await unauth_client.get(status_url, headers=auth_header)
    assert status.json()["callsign"] == callsign
    assert status.json()["status"] == EnrollmentState.AWAITING_ACME
    accepted = await unauth_client.get("/api/v1/enrollment/have-i-been-accepted", headers=auth_header)
    assert accepted.json()["have_i_been_accepted"] is False
    record = await Enrollment.by_callsign(callsign)
    assert record.person is None
    assert record.csr is None
    assert record.decided_on is not None
    assert record.acme_authorization_expires_at == record.decided_on + datetime.timedelta(hours=1)
    assert datetime.datetime.fromisoformat(status.json()["acme_authorization_expires_at"]) == (
        record.acme_authorization_expires_at
    )

    assert (await admin.get(profile_url)).status_code == 403
    other_jwt = Issuer().issue({"sub": callsign, "enrollment_id": str(uuid.uuid4())})
    assert (await unauth_client.get(profile_url, headers={"Authorization": f"Bearer {other_jwt}"})).status_code == 403
    profile = await unauth_client.get(profile_url, headers={**auth_header, "Host": "other.example.test:8443"})
    profile.raise_for_status()
    assert profile.headers["content-type"] == "application/x-apple-aspen-config"
    assert profile.headers["cache-control"] == "no-store"
    payload = plistlib.loads(profile.content)["PayloadContent"][0]
    assert payload["PayloadType"] == "com.apple.security.acme"
    assert payload["DirectoryURL"] == "https://localmaeher.dev.pvarki.fi/api/v1/acme/directory"
    assert payload["Subject"] == [[["CN", callsign]]]
    assert payload["ClientIdentifier"] == record.acme_client_identifier
    assert payload["ClientIdentifier"] != callsign
    assert payload["Attest"] is False
    assert payload["HardwareBound"] is True
    assert payload["KeySize"] == 256
    assert payload["UsageFlags"] == 1
    assert payload["ExtendedKeyUsage"] == ["1.3.6.1.5.5.7.3.2"]
    assert (await unauth_client.get(profile_url, headers=auth_header)).content == profile.content

    deadline = datetime.datetime.now(datetime.UTC)
    with EngineWrapper.get_session() as session:
        record.decided_on = deadline - ACME_AUTHORIZATION_LIFETIME
        session.add(record)
        session.commit()
    assert (await unauth_client.get(profile_url, headers=auth_header)).status_code == 410
    expired = (await unauth_client.get(status_url, headers=auth_header)).json()
    assert datetime.datetime.fromisoformat(expired["acme_authorization_expires_at"]) == deadline
    expired_row = (await admin.get(list_url)).json()["callsign_list"][0]
    assert datetime.datetime.fromisoformat(expired_row["acme_authorization_expires_at"]) == deadline
    assert (await unauth_client.post(accept_url, json=accept_request, headers=auth_header)).status_code == 403
    assert (await tilauspalvelu_jwt_user_client.post(accept_url, json=accept_request)).status_code == 403
    assert (await admin.post(accept_url, json={**accept_request, "approvecode": "invalid"})).status_code == 403
    with monkeypatch.context() as patch:
        clock = Mock(wraps=datetime)
        patch.setattr(enrollments, "datetime", clock)
        clock.datetime.now.return_value = deadline - datetime.timedelta(microseconds=1)
        assert (await admin.post(accept_url, json=accept_request)).status_code == 409
        clock.datetime.now.return_value = deadline
        (await admin.post(accept_url, json=accept_request)).raise_for_status()
    assert (await unauth_client.get(profile_url, headers=auth_header)).content == profile.content
    assert (await admin.post(accept_url, json=accept_request)).status_code == 409
    renewed_row = (await admin.get(list_url)).json()["callsign_list"][0]
    assert datetime.datetime.fromisoformat(renewed_row["acme_authorization_expires_at"]) == (
        deadline + ACME_AUTHORIZATION_LIFETIME
    )

    locked = await admin.post("/api/v1/enrollment/lock", json={"callsign": callsign, "lock_reason": "Revoked approval"})
    locked.raise_for_status()
    assert (await admin.post(accept_url, json=accept_request)).status_code == 409
    assert (await unauth_client.get(profile_url, headers=auth_header)).status_code == 409
    actor = test_user_secrets[0][0]
    assert_enrollment_audits(
        caplog,
        await Enrollment.by_callsign(callsign),
        {
            "enrollment_created": ("pending", None),
            "enrollment_acme_approved": ("awaiting_acme", actor),
            "enrollment_acme_reapproved": ("awaiting_acme", actor),
            "enrollment_rejected": ("rejected", actor),
        },
        enrollment_request["invite_code"],
        accept_request["approvecode"],
        enrollment.json()["jwt"],
        payload["ClientIdentifier"],
    )


# ENROLL WITH CSR (and invite-code
@pytest.mark.asyncio(loop_scope="session")
async def test_enroll_with_csr(
    tilauspalvelu_jwt_admin_client: TestClient, unauth_client_session: TestClient, nice_tmpdir: str
) -> None:
    """test enrolling with CSR"""
    tempdir = Path(nice_tmpdir)
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    resp_dict: dict[Any, Any] = resp.json()
    LOGGER.debug(resp_dict)
    inv_code = resp_dict["invite_code"]
    assert resp.status_code == 200
    assert inv_code != ""

    callsign = f"Csr_Roller_{secrets.token_hex(4)}"
    privkeyfile = Path(tempdir) / "user.key"
    pubkeyfile = Path(tempdir) / "user.pub"
    csrfile = Path(tempdir) / "user.csr"
    ckp = await async_create_keypair(privkeyfile, pubkeyfile)
    csrpem = await async_create_client_csr(ckp, csrfile, {"CN": callsign})

    json_dict: dict[Any, Any] = {"invite_code": inv_code, "callsign": callsign, "csr": csrpem}
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200
    assert resp_dict["jwt"] != ""
    assert resp_dict["approvecode"] != ""
    user_jwt = resp_dict["jwt"]
    user_ac = resp_dict["approvecode"]

    # Accept the enrollment
    json_dict = {"callsign": callsign, "approvecode": user_ac}
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/accept", json=json_dict)
    resp_dict = resp.json()
    LOGGER.debug(resp_dict)
    assert resp.status_code == 200

    # Fetch the PFX
    unauth_client_session.headers.clear()
    unauth_client_session.headers.update({"Authorization": f"Bearer {user_jwt}"})
    resp = await unauth_client_session.get(f"/api/v1/enduserpfx/{callsign}.pfx")
    resp.raise_for_status()
    pfxdata = cryptography.hazmat.primitives.serialization.pkcs12.load_pkcs12(resp.content, callsign.encode("utf-8"))
    assert not pfxdata.key
    assert pfxdata.additional_certs[0]
    cert = pfxdata.additional_certs[0]
    assert cert.friendly_name
    assert cert.friendly_name.decode("utf-8") == callsign
    # TODO: check extensions

    # Fetch PEM cert
    resp = await unauth_client_session.get(f"/api/v1/enduserpfx/{callsign}.pem")
    resp.raise_for_status()
    certs = x509.load_pem_x509_certificates(resp.content)
    assert certs
    dn = certs[0].subject.rfc4514_string()
    LOGGER.debug(f"DN={dn} callsign={callsign}")
    assert f"CN={callsign}" in dn
    # TODO: check extensions


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("broken", ["invalid-signature", "not-a-csr"])
async def test_enroll_rejects_invalid_csr(
    tilauspalvelu_jwt_admin_client: TestClient, unauth_client_session: TestClient, mint_csr: CsrFactory, broken: str
) -> None:
    """Malformed or invalidly signed CSRs are client errors"""
    resp = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
    assert resp.status_code == 200
    callsign = f"csr_signature_{secrets.token_hex(4)}"
    csrpem = invalidate_signature(mint_csr(callsign)) if broken == "invalid-signature" else "not a CSR"
    json_dict = {"invite_code": resp.json()["invite_code"], "callsign": callsign, "csr": csrpem}
    unauth_client_session.headers.clear()
    resp = await unauth_client_session.post("/api/v1/enrollment/invitecode/enroll", json=json_dict)
    assert resp.status_code == 400
    assert resp.json()["detail"] == "CSR subject or key usages not allowed for callsign"


@pytest.mark.asyncio(loop_scope="session")
async def test_enrollmentpools_revoked_creator(dbinit_func, tilauspalvelu_jwt_admin_client: TestClient) -> None:
    """Test that pools list does not die if creator is revoked"""
    _ = dbinit_func
    invitecode = str(uuid.uuid4())
    toberevoked = f"toberevoked_{secrets.token_hex(4)}"
    person = await Person.create_with_cert(toberevoked)
    with EngineWrapper.singleton().get_session() as session:
        pool = EnrollmentPool(owner=person.pk, invitecode=invitecode)
        session.add(pool)
        session.commit()
        session.refresh(pool)
    await person.revoke("key_compromise")
    resp = await tilauspalvelu_jwt_admin_client.get("/api/v1/enrollment/pools")
    resp.raise_for_status()
    resp_dict = resp.json()
    assert "pools" in resp_dict
    found = False
    for pool in resp_dict["pools"]:
        if pool["invitecode"] == invitecode:
            found = True
            break
    assert found


@pytest.mark.parametrize("model", [EnrollmentInitIn, EnrollmentInviteCodeEnrollIn, FirstuserAddAdminIn])
@pytest.mark.parametrize(
    ("callsign", "valid"),
    [(style, True) for style in [*CALLSIGN_STYLES, "a1B", "A" * 30, "a_b", "a-b", "a-_9", "007", "9Lives"]]
    + [
        (invalid, False)
        for invalid in [
            "",
            "aB",
            "A" * 31,
            "_abc",
            "-abc",
            "abc_",
            "abc-",
            "Phone.Acme",
            "Phone Acme",
            "Ääkkönen",
            "PhoneAcme\n",
        ]
    ],
)
def test_callsign_rule_is_shared(model: type[BaseModel], callsign: str, valid: bool) -> None:
    """Every enrollment request accepts the same callsigns, in any letter case"""
    data = {"callsign": callsign} | ({"invite_code": "unused"} if "invite_code" in model.model_fields else {})
    if valid:
        assert model.model_validate(data).model_dump()["callsign"] == callsign
        return
    with pytest.raises(ValidationError) as excinfo:
        model.model_validate(data)
    assert [error["loc"] for error in excinfo.value.errors()] == [("callsign",)]


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize("style", CALLSIGN_STYLES)
@pytest.mark.parametrize(
    "path", ["init", "init_csr", "invite", "invite_csr", "invite_acme", "firstuser", "firstuser_csr"]
)
async def test_enrollment_keeps_callsign_case(
    tilauspalvelu_jwt_admin_client: TestClient,
    tilauspalvelu_jwt_client: TestClient,
    unauth_client: TestClient,
    mint_csr: CsrFactory,
    path: str,
    style: str,
) -> None:
    """Every enrollment path accepts any letter case, keeps it and treats case variants as one callsign"""
    callsign = unique_callsign(style)
    body: dict[str, Any] = {"callsign": callsign}
    if path.startswith("init"):
        client, url = tilauspalvelu_jwt_admin_client, "/api/v1/enrollment/init"
    elif path.startswith("firstuser"):
        client, url = tilauspalvelu_jwt_client, "/api/v1/firstuser/add-admin"
    else:
        client, url = unauth_client, "/api/v1/enrollment/invitecode/enroll"
        invite = await tilauspalvelu_jwt_admin_client.post("/api/v1/enrollment/invitecode/create")
        body |= {"invite_code": invite.json()["invite_code"], "acme": path == "invite_acme"}
    csr = {"csr": mint_csr(callsign)} if path.endswith("_csr") else {}

    resp = await client.post(url, json=body | csr)
    assert resp.status_code == 200, resp.text
    assert (await Enrollment.by_callsign(callsign)).callsign == callsign
    if path.startswith("firstuser"):
        assert (await Person.by_callsign(callsign)).callsign == callsign

    resp = await client.post(url, json=body | {"callsign": callsign.swapcase()})
    assert resp.status_code in (400, 403), resp.text
    assert (await Enrollment.by_callsign(callsign.swapcase())).callsign == callsign

    # An invalid format has its own error, apart from the one for a callsign that is taken.
    resp = await client.post(url, json=body | {"callsign": f"-{callsign}"})
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"][0]["msg"].endswith("start and end with a letter or digit")

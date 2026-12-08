"""People API views."""

import logging
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from libpvarki.schemas.generic import OperationResultResponse

from ....db import Enrollment, Person
from ....db.errors import BackendError, CallsignReserved, NotFound
from ....db.people import SERVICE_EXTRA_KEY
from ....rmsettings import RMSettings
from ..middleware.mtls import MTLSorJWT
from ..middleware.user import ValidUser
from ..utils.auditcontext import build_audit_extra
from .schema import (
    CallSignPerson,
    PeopleListOut,
    ServiceUserCreateIn,
    ServiceUserListOut,
    ServiceUserOut,
)

LOGGER = logging.getLogger(__name__)

router = APIRouter(dependencies=[Depends(MTLSorJWT(auto_error=True))])


@router.get(
    "/list", response_model=PeopleListOut, dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))]
)
async def request_people_list(revoked: bool = False) -> PeopleListOut:
    """
    /list
    Return people/list.
    Returns a list of dicts, callsign_list = [ {  "callsign":'x', "roles": ["str"] 'extra':'x' } ]

    if revoked is given will list *also* revoked users.
    """

    result_list: list[CallSignPerson] = []
    async for dbperson in Person.list(include_deleted=revoked):
        if dbperson.callsign == "anon_admin":
            # Skip the "dummy" user for anon_admin
            continue
        roles = await dbperson.roles_set()
        revoked_date: str | None = None
        if dbperson.deleted:
            revoked_date = dbperson.deleted.isoformat()
        listitem = CallSignPerson(
            callsign=dbperson.callsign, roles=list(roles), extra=dbperson.extra, revoked=revoked_date
        )
        result_list.append(listitem)

    return PeopleListOut(callsign_list=result_list)


@router.get(
    "/list/revoked",
    response_model=PeopleListOut,
    dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))],
)
async def request_people_list_onlydeleted() -> PeopleListOut:
    """
    /list/revoked
    Return list of deleted/revoked users
    Returns a list of dicts, callsign_list = [ {  "callsign":'x', "roles": ["str"] 'extra':'x' } ]

    """

    result_list: list[CallSignPerson] = []
    async for dbperson in Person.list(only_deleted=True):
        if dbperson.callsign == "anon_admin":
            # Skip the "dummy" user for anon_admin, this should never be revoked though...
            continue
        if dbperson.deleted is None:
            raise RuntimeError("Deleted user found without deleted timestamp")
        listitem = CallSignPerson(
            callsign=dbperson.callsign, roles=[], extra=dbperson.extra, revoked=dbperson.deleted.isoformat()
        )
        result_list.append(listitem)

    return PeopleListOut(callsign_list=result_list)


@router.get(
    "/list/{role}",
    response_model=PeopleListOut,
    dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))],
)
async def request_people_list_byrole(role: str) -> PeopleListOut:
    """
    /list/{role}
    Return people list by roles
    Returns a list of dicts, callsign_list = [ {  "callsign":'x', "roles": ["str"] 'extra':'x' } ]

    """

    result_list: list[CallSignPerson] = []
    async for dbperson in Person.by_role(role):
        if dbperson.callsign == "anon_admin":
            # Skip the "dummy" user for anon_admin
            continue
        roles = await dbperson.roles_set()
        listitem = CallSignPerson(callsign=dbperson.callsign, roles=list(roles), extra=dbperson.extra, revoked=None)
        result_list.append(listitem)

    return PeopleListOut(callsign_list=result_list)


@router.delete(
    "/{callsign}",
    response_model=OperationResultResponse,
    dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))],
)
async def delete_person(request: Request, callsign: str) -> OperationResultResponse:
    """delete==revoke a callsign"""

    try:
        person = await Person.by_callsign(callsign)
    except NotFound as exc:
        LOGGER.audit(  # type: ignore[attr-defined]
            "User revocation failed - user not found",
            extra=build_audit_extra(
                action="user_revoke",
                outcome="failure",
                target=callsign,
                request=request,
                error_code="USER_NOT_FOUND",
            ),
        )
        raise HTTPException(status_code=404, detail="User not found") from exc
    try:
        deleted = await person.delete()
        if deleted:
            LOGGER.audit(  # type: ignore[attr-defined]
                "User revoked",
                extra=build_audit_extra(
                    action="user_revoke",
                    outcome="success",
                    target=callsign,
                    request=request,
                ),
            )
        else:
            LOGGER.audit(  # type: ignore[attr-defined]
                "User revocation returned false",
                extra=build_audit_extra(
                    action="user_revoke",
                    outcome="failure",
                    target=callsign,
                    request=request,
                    error_code="DELETE_RETURNED_FALSE",
                ),
            )
        return OperationResultResponse(success=deleted)
    except BackendError as exc:
        LOGGER.audit(  # type: ignore[attr-defined]
            "User revocation failed - backend error",
            extra=build_audit_extra(
                action="user_revoke",
                outcome="failure",
                target=callsign,
                request=request,
                error_code="BACKEND_ERROR",
                error_message=str(exc),
            ),
        )
        LOGGER.error(f"Backend failure: {exc}")
        return OperationResultResponse(success=False, error=str(exc))


def _service_user_out(person: Person) -> ServiceUserOut:
    """Map DB person to API schema"""
    info = (person.extra or {}).get(SERVICE_EXTRA_KEY) or {}
    return ServiceUserOut(
        callsign=person.callsign,
        description=person.service_description,
        created=person.created.isoformat() if person.created else None,
        created_by=info.get("created_by"),
    )


async def _get_service_user(request: Request, callsign: str, action: str) -> Person:
    """Get an active service user or raise 404 (also for normal users so we do not leak who exists)"""
    try:
        person = await Person.by_callsign(callsign)
        if await person.is_service_user():
            return person
    except NotFound:
        pass
    LOGGER.audit(  # type: ignore[attr-defined]
        "Service user not found",
        extra=build_audit_extra(
            action=action,
            outcome="failure",
            target=callsign,
            request=request,
            error_code="SERVICE_USER_NOT_FOUND",
        ),
    )
    raise HTTPException(status_code=404, detail="Service user not found")


@router.get(
    "/service",
    response_model=ServiceUserListOut,
    dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))],
)
async def list_service_users() -> ServiceUserListOut:
    """List active service users"""
    return ServiceUserListOut(service_users=[_service_user_out(person) async for person in Person.list_service_users()])


@router.post(
    "/service",
    response_model=ServiceUserOut,
    dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))],
)
async def create_service_user(request: Request, request_in: ServiceUserCreateIn) -> ServiceUserOut:
    """Create a service user directly, without enrollment or approval.

    The account gets a certificate and is announced to all products like any other user, so
    product bundles (eg. TAK packages) can be downloaded for it by admins via /product/proxy-as/.
    """
    admin = cast(Person | None, request.state.person)
    callsign = request_in.callsign

    def audit_fail(error_code: str, error_message: str | None = None) -> None:
        LOGGER.audit(  # type: ignore[attr-defined]
            "Service user creation failed",
            extra=build_audit_extra(
                action="service_user_create",
                outcome="failure",
                target=callsign,
                request=request,
                error_code=error_code,
                error_message=error_message,
            ),
        )

    # Check all the places a callsign can be taken so we give a clean error instead of a DB constraint error
    taken = False
    try:
        await Person.by_callsign(callsign, allow_deleted=True)
        taken = True
    except NotFound:
        pass
    try:
        await Enrollment.by_callsign(callsign)
        taken = True
    except NotFound:
        pass
    if taken:
        audit_fail("CALLSIGN_TAKEN")
        raise HTTPException(status_code=409, detail="Callsign is already in use")

    try:
        person = await Person.create_service_user(
            callsign, description=request_in.description, created_by=admin.callsign if admin else None
        )
    except CallsignReserved as exc:
        audit_fail("CALLSIGN_RESERVED", str(exc.detail))
        raise HTTPException(status_code=409, detail="Callsign is reserved") from exc
    except BackendError as exc:
        audit_fail("BACKEND_ERROR", str(exc))
        LOGGER.error(f"Backend failure: {exc}")
        raise HTTPException(status_code=500, detail="Could not create service user") from exc

    LOGGER.audit(  # type: ignore[attr-defined]
        "Service user created",
        extra=build_audit_extra(
            action="service_user_create",
            outcome="success",
            target=callsign,
            request=request,
        ),
    )
    return _service_user_out(person)


@router.get(
    "/service/{callsign}/pfx",
    dependencies=[Depends(ValidUser(auto_error=True, require_roles=["admin"]))],
)
async def get_service_user_pfx(request: Request, callsign: str) -> FileResponse:
    """Download the service user's certificate and key as PKCS12 (password is the callsign)"""
    person = await _get_service_user(request, callsign, "certificate_download")
    await person.create_pfx()
    LOGGER.audit(  # type: ignore[attr-defined]
        "Service user certificate downloaded",
        extra=build_audit_extra(
            action="certificate_download",
            outcome="success",
            target=person.callsign,
            request=request,
            certificate_type="pfx",
            service_user=True,
        ),
    )
    return FileResponse(
        path=person.pfxfile,
        media_type="application/x-pkcs12",
        filename=f"{person.callsign}_{RMSettings.singleton().deployment_name}.pfx",
    )

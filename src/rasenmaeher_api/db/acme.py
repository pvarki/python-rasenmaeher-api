"""Persist ACME accounts, replay nonces, and the single order on each approved enrollment."""

import asyncio
import datetime
import hashlib
import logging
import secrets
import time
import uuid
from typing import Any

from libadvian.tasks import TaskMaster
from libpvarki.schemas.generic import OperationResultResponse
from sqlalchemy import ColumnElement, and_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, col, delete, select, update
from sqlmodel.sql.expression import SelectOfScalar

from ..cert.acme import ACMEError, acme_account_actor, b64url, validate_device_csr
from ..cert.attestation import verify_attestation
from ..kchelpers import KCClient, KCUserData
from ..productapihelpers import post_to_all_products
from ..rmsettings import RMSettings
from .engine import EngineWrapper
from .enrollments import (
    ACME_CLIENT_IDENTIFIER_KEY,
    ACME_OPERATION_KEY,
    ACME_ORDER_KEY,
    ACME_PROVISIONING_KEY,
    Enrollment,
    EnrollmentState,
)
from .errors import BackendError, CallsignReserved, NotFound
from .nonces import ACCOUNT_PREFIX, ACME_NONCE, ACME_UNUSED_ACCOUNT, NONCE_PREFIX, SeenToken
from .people import Person

LOGGER = logging.getLogger(__name__)
NONCE_LIFETIME = datetime.timedelta(minutes=10)
ACCOUNT_LIFETIME = datetime.timedelta(hours=24)


def _account_cutoff() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC) - ACCOUNT_LIFETIME


def _expired_account(cutoff: datetime.datetime) -> ColumnElement[bool]:
    return and_(col(SeenToken.created) <= cutoff, ACME_UNUSED_ACCOUNT)


def issue_nonce() -> str:
    """Mint a nonce and discard expired ACME nonces and unused accounts."""
    nonce = b64url(secrets.token_bytes(32))
    cutoff = datetime.datetime.now(datetime.UTC) - NONCE_LIFETIME
    with EngineWrapper.get_session() as session:
        session.exec(delete(SeenToken).where(ACME_NONCE, col(SeenToken.created) <= cutoff))
        session.exec(delete(SeenToken).where(_expired_account(_account_cutoff())))
        session.add(SeenToken(token=f"{NONCE_PREFIX}{nonce}"))
        session.commit()
    return nonce


def consume_nonce(nonce: str) -> None:
    """Remove an unexpired nonce atomically, allowing its use just once."""
    cutoff = datetime.datetime.now(datetime.UTC) - NONCE_LIFETIME
    with EngineWrapper.get_session() as session:
        used = session.exec(
            delete(SeenToken)
            .where(col(SeenToken.token) == f"{NONCE_PREFIX}{nonce}", col(SeenToken.created) > cutoff)
            .returning(col(SeenToken.pk))
        ).first()
        session.commit()
    if used is None:
        raise ACMEError("badNonce", "Unknown, expired, or already used nonce")


def account_exists(account: str) -> bool:
    """Check whether a public account key was registered."""
    with EngineWrapper.get_session() as session:
        return (
            session.exec(
                select(SeenToken.pk).where(
                    SeenToken.token == f"{ACCOUNT_PREFIX}{account}", ~_expired_account(_account_cutoff())
                )
            ).first()
            is not None
        )


def register_account(account: str) -> bool:
    """Register a new or expired public key once across concurrent requests."""
    now = datetime.datetime.now(datetime.UTC)
    with EngineWrapper.get_session() as session:
        created = session.exec(
            insert(SeenToken)
            .values(pk=uuid.uuid4(), token=f"{ACCOUNT_PREFIX}{account}", auditmeta={}, created=now)
            .on_conflict_do_update(
                index_elements=[col(SeenToken.token)],
                set_={"created": now},
                where=_expired_account(now - ACCOUNT_LIFETIME),
            )
            .returning(col(SeenToken.pk))
        ).first()
        session.commit()
    return created is not None


def order_data(enrollment: Enrollment) -> dict[str, Any]:
    """Read ACME's metadata from the enrollment that owns the order."""
    data = enrollment.extra.get(ACME_ORDER_KEY)
    return data if isinstance(data, dict) else {}


def requires_attestation(enrollment: Enrollment) -> bool:
    """Use the order's policy, treating orders created before the flag as strict."""
    data = order_data(enrollment)
    if data:
        return data.get("require_attestation") is not False
    return RMSettings.singleton().acme_require_apple_attestation


def challenge_valid(enrollment: Enrollment) -> bool:
    """Check that the challenge met the order's attestation policy."""
    data = order_data(enrollment)
    if not data.get("validated"):
        return False
    if not requires_attestation(enrollment):
        return True
    fingerprint = data.get("attested_key")
    return isinstance(fingerprint, str) and bool(fingerprint)


def _locked(session: Session, query: SelectOfScalar[Enrollment]) -> Enrollment | None:
    # A concurrent finalization can hold the row while awaiting the signer.
    # NOWAIT keeps a synchronous database call from blocking the event loop.
    try:
        return session.exec(query.with_for_update(nowait=True)).first()
    except OperationalError as exc:
        if getattr(exc.orig, "pgcode", None) != "55P03":  # lock_not_available
            raise
        raise ACMEError("serverInternal", "Order is being updated. Retry shortly.", 503) from exc


def _check_approval(enrollment: Enrollment) -> None:
    expires_at = enrollment.acme_authorization_expires_at
    if enrollment.deleted is not None or expires_at is None or datetime.datetime.now(datetime.UTC) >= expires_at:
        raise ACMEError("unauthorized", "Enrollment is no longer authorized for ACME issuance", 403)


def _check_order(enrollment: Enrollment | None, account: str) -> Enrollment:
    if enrollment is None or order_data(enrollment).get("account") != account:
        raise ACMEError("unauthorized", "Order is unavailable to this account", 403)
    if enrollment.state != EnrollmentState.APPROVED or enrollment.person is None or enrollment.deleted is not None:
        _check_approval(enrollment)
    return enrollment


def new_order(identifier: str, account: str) -> Enrollment:
    """Consume the enrollment identifier by binding it to exactly one account and order."""
    with EngineWrapper.get_session() as session:
        enrollment = _locked(
            session,
            select(Enrollment).where(col(Enrollment.extra)[ACME_CLIENT_IDENTIFIER_KEY].as_string() == identifier),
        )
        if enrollment is None:
            raise ACMEError("rejectedIdentifier", "Identifier does not belong to an approved enrollment")
        if order_data(enrollment):
            return _check_order(enrollment, account)
        _check_approval(enrollment)
        # Updating the account row makes cleanup recheck the activation marker after a concurrent bind.
        activated = session.exec(
            update(SeenToken)
            .where(col(SeenToken.token) == f"{ACCOUNT_PREFIX}{account}", ~_expired_account(_account_cutoff()))
            .values(auditmeta=col(SeenToken.auditmeta).concat({"active": True}))
            .returning(col(SeenToken.pk))
        ).first()
        if activated is None:
            raise ACMEError("accountDoesNotExist", "Unknown ACME account")
        enrollment.extra = {
            **enrollment.extra,
            ACME_ORDER_KEY: {
                "account": account,
                "token": secrets.token_urlsafe(32),
                "require_attestation": requires_attestation(enrollment),
            },
        }
        session.add(enrollment)
        enrollment.commit_with_audit(session, "acme_order_bound", actor=acme_account_actor(account))
        session.refresh(enrollment)
        return enrollment


def list_orders(account: str) -> list[uuid.UUID]:
    """List order IDs bound to this account."""
    with EngineWrapper.get_session() as session:
        return list(
            session.exec(
                select(Enrollment.pk).where(col(Enrollment.extra)[ACME_ORDER_KEY]["account"].as_string() == account)
            )
        )


def get_order(order_id: uuid.UUID, account: str) -> Enrollment:
    """Read an order for its owning account."""
    with EngineWrapper.get_session() as session:
        return _check_order(session.get(Enrollment, order_id), account)


def accept_challenge(order_id: uuid.UUID, account: str, payload: dict[str, Any]) -> Enrollment:
    """Acknowledge this challenge and verify Apple attestation when required."""
    with EngineWrapper.get_session() as session:
        enrollment = _check_order(_locked(session, select(Enrollment).where(Enrollment.pk == order_id)), account)
        data = order_data(enrollment)
        action = "acme_challenge_accepted"
        if requires_attestation(enrollment):
            evidence = payload.get("attObj")
            if not isinstance(evidence, str) or not evidence:
                raise ACMEError("badAttestationStatement", "Apple device attestation is required")
            fingerprint = verify_attestation(evidence, data["token"])
            if fingerprint != data.get("attested_key", fingerprint):
                raise ACMEError("badAttestationStatement", "Order already bound to another device key")
            data = {**data, "attested_key": fingerprint}
            action = "acme_attestation_verified"
        if not challenge_valid(enrollment):
            data = {**data, "validated": datetime.datetime.now(datetime.UTC).isoformat()}
            enrollment.extra = {**enrollment.extra, ACME_ORDER_KEY: data}
            session.add(enrollment)
            enrollment.commit_with_audit(session, action, actor=acme_account_actor(account))
            session.refresh(enrollment)
        return enrollment


async def finalize_order(order_id: uuid.UUID, account: str, csr_der: bytes) -> Enrollment:
    """Pin the CSR before calling the signer and commit the certificate with its enrollment."""
    digest = hashlib.sha256(csr_der).hexdigest()
    query = select(Enrollment).where(Enrollment.pk == order_id)
    with EngineWrapper.get_session() as session:
        enrollment = _check_order(_locked(session, query), account)
        data = order_data(enrollment)
        if not challenge_valid(enrollment):
            raise ACMEError("orderNotReady", "Complete the challenge before finalizing", 403)
        if data.get("csr_digest", digest) != digest:
            raise ACMEError("badCSR", "A different CSR was already submitted to this order")
        if enrollment.person is not None:
            return enrollment
        csr_pem = validate_device_csr(
            csr_der, enrollment.callsign, enrollment.acme_client_identifier or "", data.get("attested_key")
        )
        if "csr_digest" not in data:
            enrollment.extra = {**enrollment.extra, ACME_ORDER_KEY: {**data, "csr_digest": digest}}
            session.add(enrollment)
            enrollment.commit_with_audit(session, "acme_csr_pinned", actor=acme_account_actor(account))

    with EngineWrapper.get_session() as session:
        enrollment = _check_order(_locked(session, query), account)
        if enrollment.person is not None:
            return enrollment
        person_extra = {
            key: value
            for key, value in enrollment.extra.items()
            if key not in (ACME_ORDER_KEY, ACME_CLIENT_IDENTIFIER_KEY)
        }
        try:
            async with Person.issue_cert(session, enrollment.callsign, person_extra, csr_pem) as person:
                enrollment.csr = csr_pem
                enrollment.person = person.pk
                enrollment.state = EnrollmentState.APPROVED
                enrollment.extra = {
                    **enrollment.extra,
                    ACME_ORDER_KEY: {
                        **order_data(enrollment),
                        ACME_PROVISIONING_KEY: {"status": "pending", "done": []},
                    },
                }
                session.add(enrollment)
                enrollment.commit_with_audit(session, "acme_certificate_issued", actor=acme_account_actor(account))
        except CallsignReserved as exc:
            raise ACMEError("unauthorized", "Callsign is already in use", 403) from exc
        except BackendError as exc:
            raise ACMEError("serverInternal", "The certificate signer could not complete issuance", 503) from exc
        session.refresh(enrollment)
    TaskMaster.singleton().create_task(_start_provisioning(order_id))
    return enrollment


async def _start_provisioning(order_id: uuid.UUID) -> None:
    try:
        await retry_provisioning(order_id)
    except NotFound:
        # Revocation can finish before the background task starts.
        return
    except Exception:
        LOGGER.exception("Could not start ACME provisioning for enrollment %s", order_id)


def _claim_provisioning(order_id: uuid.UUID) -> tuple[Person, list[str], str, float] | None:
    with EngineWrapper.get_session() as session:
        enrollment = _locked(session, select(Enrollment).where(Enrollment.pk == order_id))
        if (
            enrollment is None
            or enrollment.deleted is not None
            or enrollment.state != EnrollmentState.APPROVED
            or enrollment.person is None
            or enrollment.acme_client_identifier is None
        ):
            raise NotFound()
        Person.lock_provisioning(session, enrollment.person)
        person = session.get(Person, enrollment.person)
        data = order_data(enrollment)
        if person is None or person.deleted is not None:
            if ACME_PROVISIONING_KEY in data:
                enrollment.set_acme_order_value(ACME_PROVISIONING_KEY, None)
                enrollment.commit_with_audit(session, "acme_provisioning_cancelled")
            raise NotFound()
        provisioning = data.get(ACME_PROVISIONING_KEY)
        if provisioning is None:
            return None
        claim = enrollment.claim_acme_operation()
        if claim is None:
            raise ACMEError("serverInternal", "Identity provisioning is in progress. Retry shortly.", 503)
        done: list[str] = list(provisioning["done"])
        enrollment.set_acme_order_value(ACME_PROVISIONING_KEY, {"status": "pending", "done": done})
        enrollment.commit_with_audit(session, "acme_provisioning_started")
        session.refresh(person)
        return person, done, *claim


def _save_provisioning(
    order_id: uuid.UUID,
    person_id: uuid.UUID,
    owner: str,
    done: list[str],
    *,
    status: str | None = "pending",
    release: bool = False,
    kcdata: KCUserData | None = None,
) -> None:
    with EngineWrapper.get_session() as session:
        Person.lock_provisioning(session, person_id)
        enrollment = session.get(Enrollment, order_id)
        if enrollment is None or not enrollment.owns_acme_operation(owner):
            raise BackendError("ACME provisioning lease expired")
        if kcdata is not None:
            person = session.get(Person, person_id)
            if person is None or person.deleted is not None:
                raise NotFound()
            person.set_keycloak_data(kcdata.kc_data)
        progress = {"status": status, "done": list(done)} if status is not None else None
        enrollment.set_acme_order_value(ACME_PROVISIONING_KEY, progress)
        if release:
            enrollment.set_acme_order_value(ACME_OPERATION_KEY, None)
        if status is None:
            enrollment.commit_with_audit(session, "acme_provisioning_completed")
        elif status == "failed":
            enrollment.commit_with_audit(session, "acme_provisioning_failed", outcome="failure")
        else:
            enrollment.commit_with_audit(session, "acme_provisioning_step", provisioning_step=done[-1])


async def _notify_products_created(order_id: uuid.UUID, person: Person, deadline: float) -> None:
    """Tell products about the identity once, logging what was not delivered instead of failing provisioning."""
    try:
        async with asyncio.timeout(max(deadline - time.time(), 0)):
            results = await post_to_all_products(
                "api/v1/users/created", person.productapidata.model_dump(), OperationResultResponse
            )
    except Exception:
        LOGGER.exception("Could not notify products about ACME enrollment %s", order_id)
        return
    if results is None:
        LOGGER.warning("Products manifest unavailable, ACME enrollment %s was not sent to products", order_id)
        return
    undelivered = sorted(
        name
        for name, response in results.items()
        if not isinstance(response, OperationResultResponse) or not response.success
    )
    if undelivered:
        LOGGER.warning("ACME enrollment %s was not delivered to products: %s", order_id, ", ".join(undelivered))


async def retry_provisioning(order_id: uuid.UUID) -> bool:
    """Finish provisioning without holding database locks across network calls.

    Keycloak and the PFX bundle must succeed. Product notifications are sent once and their failures only logged,
    as for identities created without ACME, so an unavailable product never leaves provisioning incomplete.
    """
    claim = _claim_provisioning(order_id)
    if claim is None:
        return True
    person, done, owner, deadline = claim
    person_id = person.pk

    keep_claim = False
    try:
        remaining = deadline - time.time()
        if remaining <= 0:
            raise TimeoutError("ACME provisioning execution deadline reached")
        async with asyncio.timeout(remaining):
            if not person.certfile.exists():
                raise BackendError("Issued certificate file unavailable")
            if "keycloak" not in done:
                keep_claim = True
                kcdata = await KCClient.singleton().create_kc_user(await person.get_kcdata(), resume=True)
                keep_claim = False
                _save_provisioning(order_id, person_id, owner, [*done, "keycloak"], kcdata=kcdata)
                done.append("keycloak")
            if "pfx" not in done:
                await person.create_pfx()
                _save_provisioning(order_id, person_id, owner, [*done, "pfx"])
                done.append("pfx")
    except Exception as exc:
        LOGGER.exception("Post-issuance provisioning failed for ACME enrollment %s", order_id)
        # A timed-out remote call may still be running after the client exits.
        _save_provisioning(
            order_id, person_id, owner, done, status="failed", release=not (keep_claim or isinstance(exc, TimeoutError))
        )
        return False
    # The claim is held until products are notified, so a revocation cannot overtake the creation notice.
    await _notify_products_created(order_id, person, deadline)
    _save_provisioning(order_id, person_id, owner, done, status=None, release=True)
    return True

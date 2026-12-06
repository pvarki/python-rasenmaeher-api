"""Abstractions for enrollments"""

import datetime
import enum
import logging
import secrets
import string
import time
import uuid
import warnings
from collections.abc import AsyncGenerator
from typing import Any

from libpvarki.logging import add_trace_and_audit
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import OperationalError
from sqlalchemy.sql import func
from sqlmodel import Field, Session, select
from starlette.exceptions import HTTPException

from ..rmsettings import RMSettings
from ..web.api.utils.auditcontext import build_audit_extra
from ..web.api.utils.csr_utils import verify_csr
from .base import ORMBaseModel
from .engine import EngineWrapper
from .errors import CallsignReserved, Deleted, ForbiddenOperation, NotFound, PoolInactive
from .people import Person

LOGGER = logging.getLogger(__name__)
CODE_ALPHABET = string.ascii_uppercase + string.digits
CODE_MAX_ATTEMPTS = 100
ACME_CLIENT_IDENTIFIER_KEY = "rmapi_acme_client_identifier"
ACME_ORDER_KEY = "rmapi_acme_order"
ACME_PROVISIONING_KEY = "provisioning"
ACME_PROVISIONING_STALE_AFTER = datetime.timedelta(minutes=5)
ACME_OPERATION_KEY = "operation"
ACME_OPERATION_LEASE_SECONDS = 120
ACME_OPERATION_GRACE_SECONDS = 30
ACME_AUTHORIZATION_LIFETIME = datetime.timedelta(hours=1)


def generate_code() -> str:
    """Generate a code"""
    settings = RMSettings.singleton()
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(settings.code_size))
    if settings.code_avoid_confusion:
        code = code.replace("0", "O").replace("1", "I")
    return code


class EnrollmentPool(ORMBaseModel, table=True):
    """Enrollment pools aka links, pk is UUID and comes from basemodel"""

    __tablename__ = "enrollmentpools"

    owner: uuid.UUID = Field(f"{ORMBaseModel.__table_args__['schema']}.users.pk", nullable=False)
    active: bool = Field(nullable=False, default=True)
    extra: dict[str, Any] = Field(
        default_factory=dict, sa_type=JSONB, nullable=False, sa_column_kwargs={"server_default": "{}"}
    )
    invitecode: str = Field(nullable=False, index=True, unique=True)

    @classmethod
    async def by_pk_or_invitecode(cls, inval: str | uuid.UUID, allow_deleted: bool = False) -> "EnrollmentPool":
        """Get pool by pk or by invitecode"""
        try:
            return await cls.by_pk(inval, allow_deleted)
        except ValueError:
            return await cls.by_invitecode(str(inval), allow_deleted)

    async def create_enrollment(self, callsign: str, csr: str | None = None, *, acme: bool = False) -> "Enrollment":
        """Create enrollment from this pool"""
        if not self.active:
            raise PoolInactive()
        if self.deleted:
            raise Deleted("Can't create enrollments on deleted pools")
        return await Enrollment.create_for_callsign(callsign, self, self.extra, csr, acme=acme)

    async def set_active(self, state: bool) -> "EnrollmentPool":
        """Set active and return refreshed object"""
        with EngineWrapper.get_session() as session:
            self.active = bool(state)
            session.add(self)
            session.commit()
            session.refresh(self)
            return self

    @classmethod
    async def list(
        cls,
        by_owner: Person | None = None,
        include_deleted: bool = False,
    ) -> AsyncGenerator["EnrollmentPool", None]:
        """List pools, optionally by owner or including deleted pools"""
        with EngineWrapper.get_session() as session:
            statement = select(cls)
            if by_owner:
                statement = statement.where(cls.owner == by_owner.pk)
            if not include_deleted:
                statement = statement.where(cls.deleted == None)
            results = session.exec(statement)
            for result in results:
                yield result

    @classmethod
    async def _generate_unused_code(cls) -> str:
        """Internal helper to generate a code that is free
        NOTE: This MUST ONLY be used inside a transaction for nothing is guaranteed"""
        attempt = 0
        while True:
            attempt += 1
            code = generate_code()
            try:
                await EnrollmentPool.by_invitecode(code)
            except NotFound:
                break
            if attempt > CODE_MAX_ATTEMPTS:
                raise RuntimeError("Can't find unused code")
        return code

    @classmethod
    async def create_for_owner(cls, person: Person, extra: dict[str, Any] | None = None) -> "EnrollmentPool":
        """Creates one for given owner"""
        with EngineWrapper.get_session() as session:
            code = await cls._generate_unused_code()
            obj = EnrollmentPool(
                invitecode=code,
                active=True,
                owner=person.pk,
                extra=extra or {},
            )
            session.add(obj)
            session.commit()
            session.refresh(obj)
            return obj

    async def reset_invitecode(self) -> str:
        """Reset invitecode"""
        with EngineWrapper.get_session() as session:
            self.invitecode = await EnrollmentPool._generate_unused_code()
            session.add(self)
            session.commit()
            session.refresh(self)
            return self.invitecode

    @classmethod
    async def by_invitecode(cls, invitecode: str, allow_deleted: bool = False) -> "EnrollmentPool":
        """Get by invitecode"""
        with EngineWrapper.get_session() as session:
            statement = select(EnrollmentPool).where(EnrollmentPool.invitecode == invitecode)
            obj = session.exec(statement).first()
        if not obj:
            raise NotFound()
        if obj.deleted and not allow_deleted:
            raise Deleted()
        return obj


class EnrollmentState(enum.IntEnum):
    """Enrollment states"""

    PENDING = 0
    APPROVED = 1
    REJECTED = 2
    AWAITING_ACME = 3


class Enrollment(ORMBaseModel, table=True):
    """Enrollments, pk is UUID and comes from basemodel"""

    __tablename__ = "enrollments"

    approvecode: str = Field(nullable=False, index=True, unique=True)
    callsign: str = Field(nullable=False, index=True, unique=True)
    decided_on: datetime.datetime | None = Field(nullable=True, default=None)
    decided_by: uuid.UUID | None = Field(
        foreign_key=f"{ORMBaseModel.__table_args__['schema']}.users.pk", nullable=True, default=None
    )
    person: uuid.UUID | None = Field(
        foreign_key=f"{ORMBaseModel.__table_args__['schema']}.users.pk", nullable=True, default=None
    )
    pool: uuid.UUID | None = Field(
        foreign_key=f"{ORMBaseModel.__table_args__['schema']}.enrollmentpools.pk", nullable=True, default=None
    )
    state: int = Field(nullable=False, index=False, unique=False, default=EnrollmentState.PENDING)
    extra: dict[str, Any] = Field(
        default_factory=dict, sa_type=JSONB, nullable=False, sa_column_kwargs={"server_default": "{}"}
    )
    csr: str | None = Field(default=None, nullable=True)

    def commit_with_audit(
        self,
        session: Session,
        action: str,
        *,
        actor: str | None = None,
        outcome: str = "success",
        provisioning_step: str | None = None,
    ) -> None:
        """Log an enrollment transition only after its transaction commits."""
        extra = build_audit_extra(
            action=action,
            outcome=outcome,
            actor=actor,
            target=self.callsign,
            enrollment_id=str(self.pk),
            enrollment_state=EnrollmentState(self.state).name.lower(),
        )
        if provisioning_step is not None:
            extra["provisioning_step"] = provisioning_step
        if not hasattr(LOGGER, "audit"):
            add_trace_and_audit()
        session.commit()
        LOGGER.audit(  # type: ignore[attr-defined]
            "Enrollment %s: %s (%s)", extra["enrollment_id"], action, extra["enrollment_state"], extra=extra
        )

    @property
    def acme_client_identifier(self) -> str | None:
        """Get the opaque identifier reserved for this device enrollment."""
        value = self.extra.get(ACME_CLIENT_IDENTIFIER_KEY)
        return value if isinstance(value, str) else None

    @property
    def acme_authorization_expires_at(self) -> datetime.datetime | None:
        """Get the deadline for an approved ACME enrollment."""
        if self.state != EnrollmentState.AWAITING_ACME or self.decided_on is None:
            return None
        return self.decided_on + ACME_AUTHORIZATION_LIFETIME

    @property
    def acme_provisioning_status(self) -> str | None:
        """Get the operator-visible status of unresolved provisioning."""
        order = self.extra.get(ACME_ORDER_KEY, {})
        provisioning = order.get(ACME_PROVISIONING_KEY) if isinstance(order, dict) else None
        status = provisioning.get("status") if isinstance(provisioning, dict) else None
        if status == "pending":
            claim = self._acme_operation()
            if claim is not None:
                return "pending" if claim["expires_at"] > time.time() else "stale"
            if (
                self.updated is not None
                and datetime.datetime.now(datetime.UTC) >= self.updated + ACME_PROVISIONING_STALE_AFTER
            ):
                return "stale"
        return status if isinstance(status, str) else None

    def _acme_operation(self) -> dict[str, Any] | None:
        order = self.extra.get(ACME_ORDER_KEY, {})
        claim = order.get(ACME_OPERATION_KEY) if isinstance(order, dict) else None
        return claim if isinstance(claim, dict) else None

    def has_live_acme_operation(self) -> bool:
        """Check whether setup or revocation is still claimed by a worker."""
        claim = self._acme_operation()
        return claim is not None and claim["expires_at"] > time.time()

    def set_acme_order_value(self, key: str, value: Any | None) -> None:
        """Update internal order metadata without changing its account or CSR binding."""
        order = self.extra.get(ACME_ORDER_KEY, {})
        if not isinstance(order, dict):
            return
        order = dict(order)
        if value is None:
            order.pop(key, None)
        else:
            order[key] = value
        if order != self.extra.get(ACME_ORDER_KEY, {}):
            self.extra = {**self.extra, ACME_ORDER_KEY: order}

    def claim_acme_operation(self) -> tuple[str, float] | None:
        """Claim this identity while its database locks are released."""
        if self.has_live_acme_operation():
            return None
        owner = uuid.uuid4().hex
        expires_at = time.time() + ACME_OPERATION_LEASE_SECONDS
        self.set_acme_order_value(ACME_OPERATION_KEY, {"owner": owner, "expires_at": expires_at})
        return owner, expires_at - ACME_OPERATION_GRACE_SECONDS

    def owns_acme_operation(self, owner: str) -> bool:
        """Return whether this worker can still write a checkpoint."""
        claim = self._acme_operation()
        return claim is not None and claim["owner"] == owner and claim["expires_at"] > time.time()

    @classmethod
    async def by_pk_or_callsign(cls, inval: str | uuid.UUID) -> "Enrollment":
        """Get enrollment by pk or by callsign"""
        try:
            return await cls.by_pk(inval)
        except ValueError:
            return await cls.by_callsign(str(inval))

    async def approve(self, approver: Person) -> Person:
        """Creates the person record, their certs etc"""
        if self.acme_client_identifier is not None:
            raise ForbiddenOperation("ACME enrollment requires approval for a device CSR")
        with EngineWrapper.get_session() as session:
            person = await Person.create_with_cert(self.callsign, extra=self.extra, csrpem=self.csr)
            self.state = EnrollmentState.APPROVED
            self.decided_by = approver.pk
            self.decided_on = datetime.datetime.now(datetime.UTC)
            self.person = person.pk
            session.add(self)
            self.commit_with_audit(session, "enrollment_approved", actor=approver.callsign)
            session.refresh(self)
            return person

    async def approve_for_acme(self, approver: Person, approvecode: str) -> bool:
        """Start or renew the ACME approval window without changing the order."""
        with EngineWrapper.get_session() as session:
            session.add(self)
            self._lock_acme(session)
            now = datetime.datetime.now(datetime.UTC)
            expires_at = self.acme_authorization_expires_at
            if (
                self.deleted is not None
                or self.acme_client_identifier is None
                or self.approvecode != approvecode
                or (self.state != EnrollmentState.PENDING and (expires_at is None or now < expires_at))
            ):
                return False
            action = (
                "enrollment_acme_approved" if self.state == EnrollmentState.PENDING else "enrollment_acme_reapproved"
            )
            self.state = EnrollmentState.AWAITING_ACME
            self.decided_by = approver.pk
            self.decided_on = now
            self.commit_with_audit(session, action, actor=approver.callsign)
            session.refresh(self)
        return True

    def _lock_acme(self, session: Session) -> None:
        # Finalization awaits the signer while holding this row. An operator request must not block the event loop.
        try:
            session.refresh(self, with_for_update={"nowait": True})
        except OperationalError as exc:
            if getattr(exc.orig, "pgcode", None) != "55P03":  # lock_not_available
                raise
            raise HTTPException(status_code=409, detail="ACME enrollment is being finalized. Retry shortly.") from exc

    async def reject(self, decider: Person) -> None:
        """Reject"""
        with EngineWrapper.get_session() as session:
            session.add(self)
            if self.acme_client_identifier is not None:
                self._lock_acme(session)
                if self.has_live_acme_operation():
                    raise HTTPException(status_code=409, detail="Identity provisioning or revocation is in progress")
            self.state = EnrollmentState.REJECTED
            self.decided_by = decider.pk
            self.decided_on = datetime.datetime.now(datetime.UTC)
            self.commit_with_audit(session, "enrollment_rejected", actor=decider.callsign)
            session.refresh(self)

    @classmethod
    async def list(cls, by_pool: EnrollmentPool | None = None) -> AsyncGenerator["Enrollment", None]:
        """List enrollments, optionally by pool (enrollment deletion is not allowed, they can only be rejected)"""
        with EngineWrapper.get_session() as session:
            statement = select(Enrollment)
            if by_pool:
                statement = statement.where(Enrollment.pool == by_pool.pk)
            results = session.exec(statement)
            for result in results:
                yield result

    @classmethod
    async def by_callsign(cls, callsign: str) -> "Enrollment":
        """Get by callsign"""
        with EngineWrapper.get_session() as session:
            statement = select(Enrollment).where(func.lower(Enrollment.callsign) == func.lower(callsign))
            obj = session.exec(statement).first()
        if not obj:
            raise NotFound()
        if obj.deleted:
            LOGGER.error(f"Got a deleted enrollment {obj.pk}, this should not be possible")
            raise Deleted()  # This should *not* be happening
        return obj

    @classmethod
    async def by_approvecode(cls, code: str) -> "Enrollment":
        """Get by approvecode"""
        with EngineWrapper.get_session() as session:
            statement = select(Enrollment).where(Enrollment.approvecode == code)
            obj = session.exec(statement).first()
        if not obj:
            raise NotFound()
        if obj.deleted:
            LOGGER.error(f"Got a deleted enrollment {obj.pk}, this should not be possible")
            raise Deleted()  # This should *not* be happening
        return obj

    @classmethod
    async def reset_approvecode4callsign(cls, callsign: str) -> str:
        """Reset approvecode code for callsign"""
        # FIXME: I doubt there really is much need for this unless the same get and call to reset
        #        is done in many places
        warnings.warn("deprecated", DeprecationWarning)
        obj = await Enrollment.by_callsign(callsign=callsign)
        return await obj.reset_approvecode()

    async def reset_approvecode(self) -> str:
        """Reset approvecode"""
        with EngineWrapper.get_session() as session:
            session.add(self)
            if self.acme_client_identifier is not None:
                self._lock_acme(session)
            code = await Enrollment._generate_unused_code()
            self.approvecode = code
            self.commit_with_audit(session, "enrollment_code_reset")
            return code

    @classmethod
    async def _generate_unused_code(cls) -> str:
        """Internal helper to generate a code that is free
        NOTE: This MUST ONLY be used inside a transaction for nothing is guaranteed"""
        attempt = 0
        while True:
            attempt += 1
            code = generate_code()
            try:
                await Enrollment.by_approvecode(code)
            except NotFound:
                break
            if attempt > CODE_MAX_ATTEMPTS:
                raise RuntimeError("Can't find unused code")
        return code

    @classmethod
    async def create_for_callsign(
        cls,
        callsign: str,
        pool: EnrollmentPool | None = None,
        extra: dict[str, Any] | None = None,
        csr: str | None = None,
        *,
        acme: bool = False,
    ) -> "Enrollment":
        """Create a new one with random code for the callsign"""
        if RMSettings.singleton().is_reserved_cn(callsign):
            raise CallsignReserved("Service CN used as callsign", detail="Callsign reserved")
        if acme and csr is not None:
            raise ForbiddenOperation("ACME enrollment receives its CSR from the device")
        if csr and not verify_csr(csr, callsign):
            raise CallsignReserved(detail="CSR subject or key usages not allowed for callsign")
        if acme:
            try:
                await Person.by_callsign(callsign, allow_deleted=True)
                raise CallsignReserved(detail="Callsign already taken")
            except NotFound:
                pass
        enrollment_extra = (extra or {}).copy()
        enrollment_extra.pop(ACME_CLIENT_IDENTIFIER_KEY, None)
        enrollment_extra.pop(ACME_ORDER_KEY, None)
        if acme:
            enrollment_extra[ACME_CLIENT_IDENTIFIER_KEY] = secrets.token_urlsafe(32)
        with EngineWrapper.get_session() as session:
            # The database's unique constraint compares exact strings. Serialize case variants too.
            session.exec(select(func.pg_advisory_xact_lock(func.hashtext(func.lower(callsign))))).one()
            existing = select(cls.pk).where(func.lower(cls.callsign) == func.lower(callsign))
            if session.exec(existing).first() is not None:
                raise CallsignReserved(detail="Callsign already taken")
            code = await cls._generate_unused_code()
            poolpk = None
            if pool:
                poolpk = pool.pk
            obj = Enrollment(
                approvecode=code,
                callsign=callsign,
                state=EnrollmentState.PENDING,
                extra=enrollment_extra,
                pool=poolpk,
                csr=csr,
            )
            session.add(obj)
            obj.commit_with_audit(session, "enrollment_created")
            session.refresh(obj)
            return obj

    async def delete(self) -> bool:
        """Deletion of enrollments is not allowed"""
        raise ForbiddenOperation("Deletion of enrollments is not allowed")

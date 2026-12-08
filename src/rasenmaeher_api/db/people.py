"""Abstractions for people"""

import asyncio
import datetime
import logging
import shutil
import time
import uuid
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Optional, Self

import cryptography.x509
import sqlalchemy as sa
from libadvian.tasks import TaskMaster
from libpvarki.mtlshelp.csr import PRIVDIR_MODE, async_create_client_csr, async_create_keypair
from libpvarki.mtlshelp.pkcs12 import convert_pem_to_pkcs12
from libpvarki.schemas.generic import OperationResultResponse
from libpvarki.schemas.product import UserCRUDRequest
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func
from sqlmodel import Field, Session, SQLModel, col, select
from starlette.exceptions import HTTPException

from ..cert.backend import ReasonTypes, refresh_ocsp, revoke_pem, sign_csr, validate_reason
from ..kchelpers import KCClient, KCUserData
from ..productapihelpers import post_to_all_products
from ..rmsettings import RMSettings
from ..web.api.middleware.datatypes import MTLSorJWTPayload
from ..web.api.utils.csr_utils import verify_csr
from .base import ORMBaseModel, utcnow
from .engine import EngineWrapper
from .errors import BackendError, CallsignReserved, Deleted, NotFound
from .issuedcerts import log_p256_certificate

LOGGER = logging.getLogger(__name__)
REVOCATION_KEY = "revocation"
REVOCATION_LEASE_SECONDS = 120
REVOCATION_GRACE_SECONDS = 30
# Local-only role marking non-human accounts that admins create directly (no enrollment)
# so they can download product bundles (eg. TAK packages) for devices/services.
# Keycloak only syncs the "admin" role so this never leaves rmapi.
SERVICE_ROLE = "service"
SERVICE_EXTRA_KEY = "service_user"


@dataclass
class RevocationClaim:
    """A worker's claim on finishing a user's revocation, and the steps already done."""

    owner: str | None
    deadline: float | None
    done: list[str]
    acme_operation: tuple[uuid.UUID, str, float] | None = None


class Person(ORMBaseModel, table=True):
    """People, pk is UUID and comes from basemodel

    NOTE: at some point we want to stop keeping track of people in our own db
    and only use keycloack as the store for actual users. In any case we need a nice pythonic
    abstraction layer so implement any queries you need to add as helpers here.
    """

    __tablename__ = "users"

    callsign: str = Field(nullable=False, index=True, unique=True)
    # Directory with the key, cert and pfx
    certspath: str = Field(nullable=False, index=False, unique=True)
    extra: dict[str, Any] = Field(
        default_factory=dict, sa_type=JSONB, nullable=False, sa_column_kwargs={"server_default": "{}"}
    )
    revoke_reason: str | None = Field(default=None, nullable=True, index=False)
    cert_serial: str | None = Field(default=None, nullable=True, index=True, unique=True)

    @classmethod
    async def update_from_kcdata(cls, kcdata: dict[str, Any], person: Optional["Person"] = None) -> "Person":
        """Update the local record with KC deta"""
        if not person:
            if "callsign" in kcdata:
                person = await cls.by_callsign(kcdata["callsign"])
            else:
                person = await cls.by_callsign(kcdata["username"])
            if person.extra is None:
                LOGGER.warning("self.extra was None for some reason, this should not happen")
                person.extra = {}
        person.set_keycloak_data(kcdata)
        try:
            LOGGER.debug(f"Updating extra for {person.callsign}")
            with EngineWrapper.get_session() as session:
                session.add(person)
                session.commit()
                session.refresh(person)
                return person
        except Exception as exc:
            raise BackendError(str(exc)) from exc

    def set_keycloak_data(self, kcdata: dict[str, Any]) -> None:
        """Keep the reconciled Keycloak ID and metadata with the identity."""
        kcdata = {key: value for key, value in kcdata.items() if key not in ("callsign", "certpem")}
        self.extra = {**(self.extra or {}), "kc_uuid": kcdata["id"], "kc_data": kcdata}

    @classmethod
    async def by_pk_or_callsign(cls, inval: str | uuid.UUID, allow_deleted: bool = False) -> "Person":
        """Get person by pk or by callsign"""
        try:
            return await cls.by_pk(inval, allow_deleted)
        except ValueError:
            return await cls.by_callsign(str(inval), allow_deleted)

    @classmethod
    async def create_with_cert(
        cls, callsign: str, extra: dict[str, Any] | None = None, csrpem: str | None = None
    ) -> "Person":
        """Create the cert etc and save the person"""
        with EngineWrapper.get_session() as session:
            async with cls.issue_cert(session, callsign, extra, csrpem) as person:
                session.commit()
            session.refresh(person)
        return await person.complete_provisioning()

    @staticmethod
    def _try_lock_callsign(session: Session, callsign: str) -> bool:
        return bool(
            session.exec(select(sa.func.pg_try_advisory_xact_lock(1, sa.func.hashtext(sa.func.lower(callsign))))).one()
        )

    @classmethod
    @asynccontextmanager
    async def issue_cert(
        cls, session: Session, callsign: str, extra: dict[str, Any] | None, csrpem: str | None
    ) -> AsyncIterator["Person"]:
        """Sign a certificate and let the caller commit it with related database changes."""
        cnf = RMSettings.singleton()
        if cnf.is_reserved_cn(callsign):
            raise CallsignReserved("Service CN used as callsign", detail="Callsign reserved")
        if csrpem and not verify_csr(csrpem, callsign):
            raise CallsignReserved(detail="CSR subject or key usages not allowed for callsign")
        existing = select(cls.pk).where(sa.func.lower(cls.callsign) == sa.func.lower(callsign), cls.deleted == None)
        if not cls._try_lock_callsign(session, callsign) or session.exec(existing).first() is not None:
            raise CallsignReserved()

        puuid = uuid.uuid4()
        certspath = Path(cnf.persistent_data_dir) / "private" / "people" / str(puuid)
        certspath.mkdir(parents=True, mode=PRIVDIR_MODE)
        certpem = None
        certserial = None
        try:
            newperson = Person(pk=puuid, callsign=callsign, certspath=str(certspath), extra=extra or {})
            session.add(newperson)
            session.flush()
            if csrpem:
                newperson.csrfile.write_text(csrpem, encoding="utf-8")
            else:
                ckp = await async_create_keypair(newperson.privkeyfile, newperson.pubkeyfile, ktype=cnf.cert_key_type)
                csrpem = await async_create_client_csr(ckp, newperson.csrfile, newperson.certsubject)
            certpem = (await sign_csr(csrpem)).replace("\\n", "\n")
            leaf = cryptography.x509.load_pem_x509_certificate(certpem.encode())
            certserial = str(leaf.serial_number)
            log_p256_certificate(leaf, callsign)
            newperson.certfile.write_text(certpem)
            newperson.cert_serial = certserial
            yield newperson
        except BaseException as exc:
            try:
                if certpem is None:
                    shutil.rmtree(certspath)
                else:
                    session.rollback()
                    # Reacquiring the lock proves the issuance transaction has finished.
                    # A lost COMMIT response may still leave a committed Person.
                    with EngineWrapper.get_session() as verification:
                        if not cls._try_lock_callsign(verification, callsign):
                            raise BackendError("Could not verify the outcome of the issuance transaction")
                        committed = col(cls.pk) == puuid
                        if certserial is not None:
                            committed = committed | (col(cls.cert_serial) == certserial)
                        if verification.exec(select(cls.pk).where(committed)).first() is None:
                            await revoke_pem(certpem, cryptography.x509.ReasonFlags.cessation_of_operation)
                            shutil.rmtree(certspath)
            except Exception:
                LOGGER.exception(
                    "Could not clean up issuance for %s (identity %s, serial %s)", callsign, puuid, certserial
                )
            if not isinstance(exc, Exception):
                raise
            LOGGER.exception("Certificate creation failed for %s", callsign)
            raise BackendError(str(exc)) from exc

    @classmethod
    async def create_service_user(cls, callsign: str, description: str = "", created_by: str | None = None) -> "Person":
        """Create a service user: a person with a cert but no enrollment, marked with SERVICE_ROLE.

        The person and its role are committed in the same transaction.
        """
        extra: dict[str, Any] = {SERVICE_EXTRA_KEY: {"description": description, "created_by": created_by}}
        with EngineWrapper.get_session() as session:
            async with cls.issue_cert(session, callsign, extra, None) as person:
                session.add(Role(user=person.pk, role=SERVICE_ROLE))
                session.commit()
            session.refresh(person)
        return await person.complete_provisioning()

    async def is_service_user(self) -> bool:
        """Is this a service user (see create_service_user)"""
        return await self.has_role(SERVICE_ROLE)

    @property
    def service_description(self) -> str:
        """Description given when service user was created, empty if none or not service user"""
        info = (self.extra or {}).get(SERVICE_EXTRA_KEY) or {}
        return str(info.get("description") or "")

    @classmethod
    async def list_service_users(cls) -> AsyncGenerator["Person", None]:
        """List active (not revoked) service users"""
        async for person in cls.by_role(SERVICE_ROLE):
            if person.deleted:
                continue
            yield person

    async def complete_provisioning(self) -> "Person":
        """Post creation actions, in separate method for readability"""
        refresh = self
        kclient = KCClient.singleton()
        kcdata = await kclient.create_kc_user(await refresh.get_kcdata())
        if not kcdata:
            LOGGER.warning("create_kc_user returned none")
        else:
            LOGGER.debug("Calling update_from_kcdata")
            refresh = await Person.update_from_kcdata(kcdata.kc_data, refresh)
        # Trigger some background tasks
        TaskMaster.singleton().create_task(refresh.create_pfx())
        TaskMaster.singleton().create_task(refresh_ocsp())
        TaskMaster.singleton().create_task(user_created(refresh))
        return refresh

    async def create_pfx(self) -> Path:
        """Put cert and key to PKCS12 container"""
        if self.pfxfile.exists():
            return self.pfxfile

        def write_pfx() -> None:
            """Do the IO"""
            nonlocal self
            if self.privkeyfile.exists():
                p12bytes = convert_pem_to_pkcs12(self.certfile, self.privkeyfile, self.callsign, None, self.callsign)
            else:
                p12bytes = convert_pem_to_pkcs12(self.certfile, None, self.callsign, None, self.callsign)
            with NamedTemporaryFile(dir=self.pfxfile.parent, delete=False) as temporary:
                temporary_path = Path(temporary.name)
                try:
                    temporary.write(p12bytes)
                    temporary.close()
                    temporary_path.replace(self.pfxfile)
                finally:
                    temporary_path.unlink(missing_ok=True)

        await asyncio.get_event_loop().run_in_executor(None, write_pfx)
        return self.pfxfile

    @staticmethod
    def lock_provisioning(session: Session, person_id: uuid.UUID) -> None:
        """Serialize provisioning and revocation without blocking the event loop."""
        locked = session.exec(select(sa.func.pg_try_advisory_xact_lock(2, sa.func.hashtext(str(person_id))))).one()
        if not locked:
            raise HTTPException(status_code=409, detail="Identity provisioning or revocation is in progress")

    def _mark_deleted(self, session: Session, reason: str | None = None, *, track: bool = True) -> RevocationClaim:
        """Soft-delete the user and claim the revocation steps that remain."""
        from .enrollments import ACME_ORDER_KEY, ACME_PROVISIONING_KEY, Enrollment

        self.lock_provisioning(session, self.pk)
        session.add(self)
        session.refresh(self)
        enrollment = session.exec(select(Enrollment).where(Enrollment.person == self.pk)).first()
        claim = RevocationClaim(owner=None, deadline=None, done=[])
        cancelled_provisioning = False
        if enrollment is not None and enrollment.acme_client_identifier is not None:
            acme_claim = enrollment.claim_acme_operation()
            if acme_claim is None:
                raise HTTPException(status_code=409, detail="Identity provisioning or revocation is in progress")
            claim.acme_operation = (enrollment.pk, *acme_claim)
            claim.deadline = acme_claim[1]
            order = enrollment.extra.get(ACME_ORDER_KEY)
            cancelled_provisioning = isinstance(order, dict) and ACME_PROVISIONING_KEY in order
            enrollment.set_acme_order_value(ACME_PROVISIONING_KEY, None)
        if track:
            # Steps finished by an earlier attempt are kept, so a retry resumes where it failed.
            marker = (self.extra or {}).get(REVOCATION_KEY)
            marker = marker if isinstance(marker, dict) else {}
            if marker.get("expires_at", 0) > time.time():
                raise HTTPException(status_code=409, detail="Identity provisioning or revocation is in progress")
            claim.owner = uuid.uuid4().hex
            expires_at = time.time() + REVOCATION_LEASE_SECONDS
            claim.deadline = min(claim.deadline or expires_at, expires_at - REVOCATION_GRACE_SECONDS)
            claim.done = [str(step) for step in marker.get("done", [])]
            self.extra = {
                **(self.extra or {}),
                REVOCATION_KEY: {"done": claim.done, "owner": claim.owner, "expires_at": expires_at},
            }
        if self.deleted is None:
            self.deleted = datetime.datetime.now(datetime.UTC)
            self.revoke_reason = reason
        if enrollment is not None and cancelled_provisioning:
            enrollment.commit_with_audit(session, "acme_provisioning_cancelled")
        else:
            session.commit()
        session.refresh(self)
        return claim

    def _save_revocation(self, claim: RevocationClaim, *, finished: bool = False, release: bool = False) -> None:
        """Persist finished steps while this worker still holds the revocation claim."""
        with EngineWrapper.get_session() as session:
            person = session.get(Person, self.pk, with_for_update=True)
            marker = person.extra.get(REVOCATION_KEY) if person is not None else None
            if (
                person is None
                or not isinstance(marker, dict)
                or marker.get("owner") != claim.owner
                or marker.get("expires_at", 0) <= time.time()
            ):
                raise BackendError("Revocation claim expired")
            extra = {key: value for key, value in person.extra.items() if key != REVOCATION_KEY}
            if not finished:
                progress: dict[str, Any] = {"done": list(claim.done)}
                if not release:
                    progress.update(owner=marker["owner"], expires_at=marker["expires_at"])
                extra[REVOCATION_KEY] = progress
            person.extra = extra
            session.commit()

    def _checkpoint_revocation(self, claim: RevocationClaim, *steps: str) -> None:
        self._save_revocation(RevocationClaim(claim.owner, claim.deadline, [*claim.done, *steps]))
        claim.done.extend(steps)

    @staticmethod
    def _release_acme_operation(operation: tuple[uuid.UUID, str, float]) -> None:
        from .enrollments import ACME_OPERATION_KEY, Enrollment

        enrollment_id, owner, _ = operation
        with EngineWrapper.get_session() as session:
            enrollment = session.get(Enrollment, enrollment_id)
            if enrollment is None or enrollment.person is None:
                return
            Person.lock_provisioning(session, enrollment.person)
            session.refresh(enrollment)
            if enrollment.owns_acme_operation(owner):
                enrollment.set_acme_order_value(ACME_OPERATION_KEY, None)
                session.commit()

    def _finish_revocation(self, claim: RevocationClaim, *, finished: bool) -> None:
        """Release the claims, and drop the revocation marker once every step is done."""
        try:
            if claim.owner is not None:
                self._save_revocation(claim, finished=finished, release=True)
        finally:
            if claim.acme_operation is not None:
                self._release_acme_operation(claim.acme_operation)

    async def _revocation_steps(self, claim: RevocationClaim, reason: cryptography.x509.ReasonFlags) -> bool:
        """Revoke the certificate and remove the identity from Keycloak and the products.

        Each step is attempted even when another fails, so one unavailable service does not keep the rest open.
        Certificate and Keycloak failures raise, because the identity can still authenticate. Undelivered product
        notifications only return False and stay recorded for a later retry.
        """
        failed: list[str] = []
        if "ca" not in claim.done:
            try:
                await revoke_pem(self.certfile, self.revoke_reason or reason)
            except Exception:
                LOGGER.exception("Certificate revocation failed for %s", self.pk)
                failed.append("ca")
            else:
                self._checkpoint_revocation(claim, "ca")
        if "keycloak" not in claim.done:
            try:
                await KCClient.singleton().delete_kc_user(await self.get_kcdata(), resume=True)
            except Exception:
                LOGGER.exception("Keycloak user deletion failed for %s", self.pk)
                failed.append("keycloak")
            else:
                self._checkpoint_revocation(claim, "keycloak")
        results = await post_to_all_products(
            "api/v1/users/revoked",
            self.productapidata.model_dump(),
            OperationResultResponse,
            exclude={step.removeprefix("product:") for step in claim.done if step.startswith("product:")},
        )
        if results is None:
            LOGGER.warning("Products manifest unavailable, revocation of %s was not sent to products", self.pk)
            results = {}
        succeeded = [
            name
            for name, response in results.items()
            if isinstance(response, OperationResultResponse) and response.success
        ]
        if succeeded:
            self._checkpoint_revocation(claim, *(f"product:{name}" for name in succeeded))
        if failed:
            raise BackendError(f"Revocation steps failed: {', '.join(failed)}")
        if undelivered := sorted(set(results) - set(succeeded)):
            LOGGER.warning("Revocation of %s not yet delivered to products: %s", self.pk, ", ".join(undelivered))
            return False
        return True

    async def revoke(self, reason: ReasonTypes) -> bool:
        """Revoke the certificate and soft-delete the user, resuming any unfinished earlier attempt."""
        reason = validate_reason(reason)
        person_id = self.pk
        try:
            with EngineWrapper.get_session() as session:
                claim = self._mark_deleted(session, str(reason.value))
        except HTTPException:
            raise
        except Exception as exc:
            LOGGER.exception("Could not mark %s revoked", person_id)
            raise BackendError(str(exc)) from exc
        try:
            timeout = claim.deadline - time.time() if claim.deadline is not None else None
            if timeout is not None and timeout <= 0:
                raise TimeoutError("Identity revocation claim expired")
            async with asyncio.timeout(timeout):
                complete = await self._revocation_steps(claim, reason)
        except TimeoutError as exc:
            # A timed-out remote call may still finish, so the claims are left to expire.
            LOGGER.exception("User revocation timed out for %s", person_id)
            raise BackendError(str(exc)) from exc
        except Exception as exc:
            LOGGER.exception("User revocation failed for %s", person_id)
            try:
                self._finish_revocation(claim, finished=False)
            except Exception:
                LOGGER.exception("Could not save revocation progress for %s", person_id)
            raise BackendError(str(exc)) from exc
        self._finish_revocation(claim, finished=complete)
        return True

    async def delete(self) -> bool:
        """Revoke the cert on delete."""
        if self.certfile.exists():
            LOGGER.info("Calling self.revoke with reason=privilege_withdrawn")
            return await self.revoke(cryptography.x509.ReasonFlags.privilege_withdrawn)
        LOGGER.error("User has no certificate, this indicates someone created user without using create_with_cert")
        with EngineWrapper.get_session() as session:
            claim = self._mark_deleted(session, track=False)
        self._finish_revocation(claim, finished=True)
        return True

    @property
    def productapidata(self) -> UserCRUDRequest:
        """Return a model that is usable with the product integration APIs"""
        if not self.certfile.exists():
            LOGGER.error("User has no certificate, this indicates someone created user without using create_with_cert")
            cert_pem = "NOCERTFOUND"
        else:
            cert_pem = self.certfile.read_text("utf-8")
        return UserCRUDRequest(uuid=str(self.pk), callsign=self.callsign, x509cert=cert_pem.replace("\n", "\\n"))

    async def get_kcdata(self) -> KCUserData:
        """KC integration data"""
        pdata = self.productapidata
        if self.extra is None:
            LOGGER.warning("self.extra was None for some reason, this should not happen")
            self.extra = {}
        if "kc_uuid" not in self.extra:
            self.extra["kc_uuid"] = None
        if "kc_data" not in self.extra:
            self.extra["kc_data"] = {}
        return KCUserData(
            productdata=pdata,
            roles=await self.roles_set(),
            kc_id=self.extra["kc_uuid"],
            kc_data=self.extra["kc_data"],
        )

    @property
    def certsubject(self) -> dict[str, str]:
        """Return the dict that gets set to cert DN"""
        return {"CN": self.callsign}

    @property
    def privkeyfile(self) -> Path:
        """Path to the private key"""
        return Path(self.certspath) / "mtls.key"

    @property
    def pfxfile(self) -> Path:
        """Return a PKCS12 PFX file"""
        return Path(self.certspath) / "mtls.pfx"

    @property
    def certfile(self) -> Path:
        """Path to the public cert"""
        return Path(self.certspath) / "mtls.pem"

    @property
    def csrfile(self) -> Path:
        """Path to the CSR file"""
        return Path(self.certspath) / "mtls.csr"

    @property
    def pubkeyfile(self) -> Path:
        """Path to the public key"""
        return Path(self.certspath) / "mtls.pub"

    @classmethod
    async def list(cls, include_deleted: bool = False, *, only_deleted: bool = False) -> AsyncGenerator["Person", None]:
        """List people"""
        with EngineWrapper.get_session() as session:
            statement = select(cls)
            if only_deleted:
                include_deleted = True
                statement = statement.where(cls.deleted != None)
            if not include_deleted:
                statement = statement.where(cls.deleted == None)
            results = session.exec(statement)
            for result in results:
                yield result

    @classmethod
    async def by_role(cls, role: str) -> AsyncGenerator["Person", None]:
        """List people that have given role, if role is None list all people"""
        with EngineWrapper.get_session() as session:
            statement = select(Person, Role).join(Role).where(Role.role == role)
            results = session.exec(statement)
            for person, _roleobj in results:
                yield person

    @classmethod
    async def by_callsign(cls, callsign: str, allow_deleted: bool = False) -> Self:
        """Get by callsign"""
        with EngineWrapper.get_session() as session:
            statement = select(cls).where(func.lower(cls.callsign) == func.lower(callsign))
            obj = session.exec(statement).first()
            if not obj:
                raise NotFound()
            if obj.deleted and not allow_deleted:
                raise Deleted()
            return obj

    # FIXME: Change the method name to be clearer about the purpose
    @classmethod
    async def is_callsign_available(cls, callsign: str) -> bool:
        """Is user with this callsign available?"""
        with EngineWrapper.get_session() as session:
            statement = select(cls).where(func.lower(cls.callsign) == func.lower(callsign))
            data = session.exec(statement).first()
            return bool(data)

    @classmethod
    async def by_mtlsjwt_payload(cls, payload: MTLSorJWTPayload, allow_deleted: bool = False) -> Self:
        """Get by MTLSorJWTMiddleWare payload"""
        if not payload.userid:
            raise NotFound("No userid defined")
        return await cls.by_callsign(payload.userid, allow_deleted)

    def get_cert_pem(self) -> bytes:
        """Read the cert from under certspath and return the PEM"""
        return self.certfile.read_bytes()

    def get_cert_pfx(self) -> bytes:
        """Read the cert and private key from under certspath and return the PFX container"""
        return self.pfxfile.read_bytes()

    async def _get_role(self, role: str) -> Optional["Role"]:
        """Internal helper for DRY"""
        with EngineWrapper.get_session() as session:
            statement = select(Role).where(Role.role == role, Role.user == self.pk)
            obj = session.exec(statement).first()
            if obj:
                return obj
        return None

    async def has_role(self, role: str) -> bool:
        """Check if this user has given role"""
        obj = await self._get_role(role)
        return bool(obj)

    async def assign_role(self, role: str) -> bool:
        """Assign a role, return true if role was created, false if it already existed"""
        if await self.has_role(role):
            if role == "admin":
                LOGGER.debug(f"{self.callsign} already promoted but informing anyway")
                TaskMaster.singleton().create_task(user_promoted(self))
            return False
        with EngineWrapper.get_session() as session:
            dbrole = Role(user=self.pk, role=role)
            session.add_all([dbrole])
            self.updated = datetime.datetime.now(datetime.UTC)
            session.add(self)
            session.commit()
            session.refresh(self)
        if role == "admin":
            LOGGER.debug(f"{self.callsign} promoted, informing")
            TaskMaster.singleton().create_task(user_promoted(self))
        return True

    async def remove_role(self, role: str) -> bool:
        """Remove a role, return true if role was removed, false if it wasn't assigned"""
        obj = await self._get_role(role)
        if not obj:
            if role == "admin":
                LOGGER.debug(f"{self.callsign} already demoted but informing anyway")
                TaskMaster.singleton().create_task(user_demoted(self))
            return False
        with EngineWrapper.get_session() as session:
            session.delete(obj)
            self.updated = datetime.datetime.now(datetime.UTC)
            session.add(self)
            session.commit()
            session.refresh(self)
        if role == "admin":
            LOGGER.debug(f"{self.callsign} demoted, informing")
            TaskMaster.singleton().create_task(user_demoted(self))
        return True

    async def roles_set(self) -> set[str]:
        """Shorthand"""
        return {role async for role in self.roles()}

    async def roles(self) -> AsyncGenerator[str, None]:
        """Roles of this person"""
        with EngineWrapper.get_session() as session:
            statement = select(Role).where(Role.user == self.pk)
            results = session.exec(statement)
            for result in results:
                yield result.role


class Role(SQLModel, table=True):
    """Give a person a role"""

    __tablename__ = "roles"
    __table_args__ = ORMBaseModel.__table_args__

    pk: uuid.UUID = Field(primary_key=True, default_factory=uuid.uuid4)
    created: datetime.datetime | None = Field(default=None, sa_column_kwargs={"default": utcnow}, nullable=False)
    updated: datetime.datetime | None = Field(
        default=None, sa_column_kwargs={"default": utcnow, "onupdate": utcnow}, nullable=False
    )
    #    user: uuid.UUID = Field(foreign_key="users.pk")
    user: uuid.UUID = Field(foreign_key=f"{ORMBaseModel.__table_args__['schema']}.users.pk")
    role: str = Field(nullable=False, index=True)
    _idx = sa.Index("user_role_unique", "user", "role", unique=True)


async def post_user_crud(userinfo: UserCRUDRequest, endpoint_suffix: str) -> None:
    """Wrapper to be more DRY in the basic CRUD things"""
    endpoint = f"api/v1/users/{endpoint_suffix}"
    # We can't do anything about any issues with the responses so don't collect them
    await post_to_all_products(endpoint, userinfo.model_dump(), OperationResultResponse, collect_responses=False)


async def user_created(person: Person) -> None:
    """New user was created"""
    await post_user_crud(person.productapidata, "created")


async def retry_pending_revocations() -> list[uuid.UUID]:
    """Resume revocations that an earlier attempt left unfinished, return the identities now fully revoked."""
    with EngineWrapper.get_session() as session:
        pending = list(
            session.exec(
                select(Person).where(col(Person.deleted).is_not(None), col(Person.extra).op("?")(REVOCATION_KEY))
            )
        )
    finished: list[uuid.UUID] = []
    for person in pending:
        try:
            await person.revoke(person.revoke_reason or cryptography.x509.ReasonFlags.unspecified)
        except HTTPException:
            LOGGER.debug("Revocation of %s is claimed by another worker", person.pk)
        except BackendError:
            LOGGER.warning("Revocation of %s (%s) is still unfinished", person.callsign, person.pk)
        else:
            LOGGER.info("Finished pending revocation of %s (%s)", person.callsign, person.pk)
            finished.append(person.pk)
    return finished


async def revocation_retry_loop(interval: float) -> None:
    """Periodically finish revocations, because no operator view can retry them."""
    while True:
        await asyncio.sleep(interval)
        try:
            await retry_pending_revocations()
        except Exception:
            LOGGER.exception("Could not retry pending revocations")


async def user_promoted(person: Person) -> None:
    """Old user was promoted to admin (granted role 'admin')"""
    kclient = KCClient.singleton()
    # NOTE: asyncio.gather breaks things in Gino
    # https://github.com/python-gino/gino/issues/313#issuecomment-427708709
    kcuser = await kclient.update_kc_user(await person.get_kcdata())
    if kcuser and isinstance(kcuser, KCUserData):
        await Person.update_from_kcdata(kcuser.kc_data)
    await post_user_crud(person.productapidata, "promoted")


async def user_demoted(person: Person) -> None:
    """Old user was demoted from admin (removed role 'admin')"""
    kclient = KCClient.singleton()
    # NOTE: asyncio.gather breaks things in Gino
    # https://github.com/python-gino/gino/issues/313#issuecomment-427708709
    kcuser = await kclient.update_kc_user(await person.get_kcdata())
    if kcuser and isinstance(kcuser, KCUserData):
        await Person.update_from_kcdata(kcuser.kc_data)
    await post_user_crud(person.productapidata, "demoted")

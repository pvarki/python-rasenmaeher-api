"""DB specific tests"""

import asyncio
import logging
import secrets
import time
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import cryptography.hazmat.primitives.serialization.pkcs12
import cryptography.x509
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from flaky import flaky  # type: ignore[import-untyped]
from libadvian.binpackers import uuid_to_b64
from libpvarki.schemas.generic import OperationResultResponse
from multikeyjwt import Verifier
from sqlalchemy import inspect
from starlette.exceptions import HTTPException

from rasenmaeher_api.cert.backend import get_crl
from rasenmaeher_api.cert.errors import CertError
from rasenmaeher_api.db import (
    DBConfig,
    EngineWrapper,
    Enrollment,
    EnrollmentPool,
    EnrollmentState,
    LoginCode,
    Person,
    SeenToken,
)
from rasenmaeher_api.db import people as people_db
from rasenmaeher_api.db.dbinit import init_db
from rasenmaeher_api.db.errors import (
    BackendError,
    CallsignReserved,
    Deleted,
    ForbiddenOperation,
    NotFound,
    PoolInactive,
    TokenReuse,
)
from rasenmaeher_api.db.issuedcerts import IssuedCert, record_issued_cert
from rasenmaeher_api.db.nonces import ACME_EXPIRY_INDEX
from rasenmaeher_api.db.people import Role
from rasenmaeher_api.jwtinit import jwt_init
from rasenmaeher_api.mtlsinit import mtls_init
from rasenmaeher_api.rmsettings import RMSettings, switchme_to_singleton_call

LOGGER = logging.getLogger(__name__)


def test_model_constructor_defaults() -> None:
    """Database-generated and nullable fields may be omitted before insertion."""
    person = Person(callsign="defaults", certspath="defaults")
    pool = EnrollmentPool(owner=person.pk, invitecode="defaults")
    enrollment = Enrollment(approvecode="defaults", callsign="defaults")
    login = LoginCode(code="defaults")
    nonce = SeenToken(token="defaults")
    cert = IssuedCert(serial="1", cn="defaults")
    role = Role(user=person.pk, role="defaults")
    for row in (person, pool, enrollment, login, nonce, cert, role):
        assert isinstance(row.pk, uuid.UUID)
        assert row.created is None
        assert row.updated is None
    for row in (person, pool, enrollment, login, nonce, cert):
        assert row.deleted is None
    assert person.revoke_reason is None
    assert login.used_on is None
    assert enrollment.decided_on is None
    assert enrollment.decided_by is None
    assert enrollment.person is None
    assert enrollment.pool is None


def test_json_defaults_are_independent() -> None:
    """Each model instance and JSON field gets its own empty dictionary."""
    for first, second in (
        (Person(callsign="first", certspath="first"), Person(callsign="second", certspath="second")),
        (
            EnrollmentPool(owner=uuid.uuid4(), invitecode="first"),
            EnrollmentPool(owner=uuid.uuid4(), invitecode="second"),
        ),
        (Enrollment(approvecode="first", callsign="first"), Enrollment(approvecode="second", callsign="second")),
    ):
        assert first.extra == second.extra == {}
        first.extra["changed"] = True
        assert second.extra == {}
    first_login, second_login = LoginCode(code="first"), LoginCode(code="second")
    first_nonce, second_nonce = SeenToken(token="first"), SeenToken(token="second")
    for first_dict, second_dict in (
        (first_login.claims, second_login.claims),
        (first_login.auditmeta, second_login.auditmeta),
        (first_nonce.auditmeta, second_nonce.auditmeta),
    ):
        assert first_dict == second_dict == {}
        first_dict["changed"] = True
        assert second_dict == {}
    assert first_login.claims is not first_login.auditmeta


@pytest.mark.asyncio(loop_scope="session")
async def test_database_timestamp_defaults(dbinit_func) -> None:
    """SQL generates timestamps on insert and refreshes updated on changes."""
    _ = dbinit_func
    name = f"defaults_{secrets.token_hex(4)}"
    with EngineWrapper.get_session() as session:
        person = Person(callsign=name, certspath=name)
        session.add(person)
        session.flush()
        role = Role(user=person.pk, role="defaults")
        session.add(role)
        session.commit()
        for row in (person, role):
            session.refresh(row)
            assert isinstance(row.created, datetime)
            assert isinstance(row.updated, datetime)
            assert row.created.utcoffset() == timedelta(0)
            assert row.updated.utcoffset() == timedelta(0)
            row.updated = datetime(2000, 1, 1, tzinfo=UTC)
        session.commit()
        person.extra = {"changed": True}
        role.role = "changed"
        session.commit()
        for row in (person, role):
            session.refresh(row)
            assert row.updated is not None
            assert row.updated > datetime(2000, 1, 1, tzinfo=UTC)
        assert person.deleted is None


def test_dbconfig_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test the env loading works without import side effects"""
    host = str(uuid.uuid4())
    user = str(uuid.uuid4())
    passwd = str(uuid.uuid4())
    with monkeypatch.context() as mpatch:
        mpatch.setenv("RM_DATABASE_HOST", host)
        mpatch.setenv("RM_DATABASE_USER", user)
        mpatch.setenv("RM_DATABASE_PASSWORD", passwd)

        config = DBConfig()
        assert config.host == host
        assert config.user == user
        assert str(config.password) == passwd
        assert config.dsn


def test_dbconfig_defaults(docker_ip: str) -> None:
    """Check that the fixture set port and host correctly"""
    config = DBConfig()
    assert config.port == 5542
    assert config.host == docker_ip


@pytest.mark.asyncio(loop_scope="session")
async def test_person_crud(dbinit_func) -> None:
    """Test the db abstraction of persons and roles"""
    _ = dbinit_func
    DOGGO01a = f"DOGGO01a_{secrets.token_hex(4)}"
    with EngineWrapper.singleton().get_session() as session:
        obj = Person(callsign=DOGGO01a, certspath=str(uuid.uuid4()))
        session.add(obj)
        session.commit()
        session.refresh(obj)
        assert obj.extra == {}
    obj2 = await Person.by_callsign(DOGGO01a)
    assert obj2.callsign == DOGGO01a
    assert not await obj2.has_role("admin")
    assert await obj2.assign_role("admin")
    assert not await obj2.assign_role("admin")  # already assignee, no need to create
    # Test the get pk or callsign helper
    await Person.by_pk_or_callsign(DOGGO01a)
    await Person.by_pk_or_callsign(str(obj.pk))
    await Person.by_pk_or_callsign(uuid_to_b64(obj.pk))
    await Person.by_pk_or_callsign(obj.pk)

    callsigns = []
    async for user in Person.by_role("admin"):
        callsigns.append(user.callsign)
    assert DOGGO01a in callsigns

    callsigns = []
    async for user in Person.by_role("nosuchrole"):
        callsigns.append(user.callsign)
    assert not callsigns

    assert await obj2.has_role("admin")
    assert await obj2.remove_role("admin")
    assert not await obj2.remove_role("admin")  # not assigned, no need to delete

    obj3 = await Person.by_pk(str(obj.pk))
    assert obj3.callsign == DOGGO01a
    await obj3.delete()

    with pytest.raises(NotFound):
        await Person.by_callsign("PORA22b")

    with pytest.raises(Deleted):
        await Person.by_callsign(DOGGO01a)

    obj4 = await Person.by_callsign(DOGGO01a, allow_deleted=True)
    assert obj4.callsign == DOGGO01a
    assert obj4.deleted

    DOGGO01b = f"DOGGO01b_{secrets.token_hex(4)}"
    with EngineWrapper.singleton().get_session() as session:
        person = Person(callsign=DOGGO01b, certspath=str(uuid.uuid4()))
        session.add(person)
        session.commit()
        session.refresh(person)

    callsigns = []
    async for user in Person.list(False):
        callsigns.append(user.callsign)
    assert DOGGO01a not in callsigns
    assert DOGGO01b in callsigns

    callsigns = []
    async for user in Person.list(True):
        callsigns.append(user.callsign)
    assert DOGGO01a in callsigns
    assert DOGGO01b in callsigns


@pytest.mark.asyncio(loop_scope="session")
async def test_enrollments_crud(dbinit_func) -> None:
    """Test the db abstraction enrollments"""
    _ = dbinit_func
    MEGAMAN00a = f"DOGGO01a_{secrets.token_hex(4)}"
    # Done this way to avoid the cost of the certificate workflow, you should never do this outside of unittests
    with EngineWrapper.singleton().get_session() as session:
        person = Person(callsign=MEGAMAN00a, certspath=str(uuid.uuid4()))
        session.add(person)
        session.commit()
        session.refresh(person)
    # refresh
    person = await Person.by_callsign(MEGAMAN00a)

    PORA22b = f"PORA22b_{secrets.token_hex(4)}"
    obj = await Enrollment.create_for_callsign(PORA22b)
    assert obj.extra == {}
    assert obj.pool is None
    assert obj.approvecode
    assert obj.callsign == PORA22b
    assert obj.state == EnrollmentState.PENDING
    obj2 = await Enrollment.by_approvecode(obj.approvecode)
    assert obj2.callsign == obj.callsign
    obj3 = await Enrollment.by_callsign(obj.callsign)
    assert obj3.callsign == obj.callsign

    await Enrollment.by_pk_or_callsign(PORA22b)
    await Enrollment.by_pk_or_callsign(str(obj.pk))
    await Enrollment.by_pk_or_callsign(uuid_to_b64(obj.pk))
    await Enrollment.by_pk_or_callsign(obj.pk)

    old_code = str(obj.approvecode)
    new_code = await obj.reset_approvecode()
    assert old_code != new_code
    new_new_code = await Enrollment.reset_approvecode4callsign(PORA22b)
    assert new_new_code != new_code

    with pytest.raises(CallsignReserved):
        await Enrollment.create_for_callsign(PORA22b)
    with pytest.raises(ForbiddenOperation):
        await obj2.delete()

    await obj.reject(person)
    obj4 = await Enrollment.by_pk(uuid_to_b64(obj.pk))
    assert obj4.decided_on
    assert obj4.decided_by == person.pk
    assert obj4.state == EnrollmentState.REJECTED

    ERAPPROVTEST01a = f"ERAPPROVTEST01a_{secrets.token_hex(4)}"
    obj5 = await Enrollment.create_for_callsign(ERAPPROVTEST01a)
    person2 = await obj5.approve(person)
    assert person2.callsign == ERAPPROVTEST01a


@pytest.mark.asyncio(loop_scope="session")
async def test_enrollmentpools_crud(dbinit_func) -> None:
    """Test the db abstraction enrollments and enrollmentpools"""
    _ = dbinit_func
    # Done this way to avoid the cost of the certificate workflow, you should never do this outside of unittests
    POOLBOYa = f"POOLBOYa_{secrets.token_hex(4)}"
    with EngineWrapper.singleton().get_session() as session:
        person = Person(callsign=POOLBOYa, certspath=str(uuid.uuid4()))
        session.add(person)
        session.commit()
        session.refresh(person)
        pool = EnrollmentPool(owner=person.pk, extra={"jonnet": "ei tiiä"}, invitecode="12313123")
        session.add(pool)
        session.commit()
        session.refresh(pool)
    # refresh
    pool = await EnrollmentPool.by_pk(pool.pk)
    assert pool.active

    await EnrollmentPool.by_pk_or_invitecode(pool.invitecode)
    await EnrollmentPool.by_pk_or_invitecode(str(pool.pk))
    await EnrollmentPool.by_pk_or_invitecode(uuid_to_b64(pool.pk))
    await EnrollmentPool.by_pk_or_invitecode(pool.pk)

    JONNE01a = f"JONNE01a_{secrets.token_hex(4)}"
    pool = await pool.set_active(False)
    with pytest.raises(PoolInactive):
        await pool.create_enrollment(str(uuid.uuid4()))
    pool = await pool.set_active(True)
    enr1 = await pool.create_enrollment(JONNE01a)
    assert "jonnet" in enr1.extra
    assert enr1.extra["jonnet"] == "ei tiiä"
    assert enr1.pool == pool.pk

    await pool.delete()
    with pytest.raises(Deleted):
        await EnrollmentPool.by_pk(pool.pk)
    # refresh
    pool = await EnrollmentPool.by_pk(pool.pk, allow_deleted=True)
    with pytest.raises(Deleted):
        await pool.create_enrollment(str(uuid.uuid4()))

    # refresh the person again (needed for some reason)
    person = await Person.by_callsign(POOLBOYa)
    pool2 = await EnrollmentPool.create_for_owner(person)
    assert pool2.extra == {}
    assert pool2.invitecode
    old_code = str(pool2.invitecode)
    new_code = await pool2.reset_invitecode()
    assert old_code != new_code


@pytest_asyncio.fixture(scope="session")
async def masterblaster(dbinit_sess) -> AsyncGenerator[(Person, Person), None]:
    """Fixture for two persons"""
    _ = dbinit_sess
    MASTER666a = f"MASTER666a_{secrets.token_hex(4)}"
    BLASTER999a = f"BLASTER999a_{secrets.token_hex(4)}"
    # Done this way to avoid the cost of the certificate workflow, you should never do this outside of unittests
    with EngineWrapper.singleton().get_session() as session:
        owner1 = Person(callsign=MASTER666a, certspath=str(uuid.uuid4()))
        session.add(owner1)
        owner2 = Person(callsign=BLASTER999a, certspath=str(uuid.uuid4()))
        session.add(owner2)
        session.commit()
        session.refresh(owner1)
        session.refresh(owner2)
    return owner1, owner2


@pytest.mark.asyncio(loop_scope="session")
async def test_enrollmentpools_list(masterblaster: (Person, Person)) -> None:
    """Test list methods"""
    owner1, owner2 = masterblaster

    for _ in range(5):
        await EnrollmentPool.create_for_owner(owner2)
        await EnrollmentPool.create_for_owner(owner1)

    all_codes = {pool.invitecode async for pool in EnrollmentPool.list()}
    owner1_codes = {pool.invitecode async for pool in EnrollmentPool.list(by_owner=owner1)}
    owner2_codes = {pool.invitecode async for pool in EnrollmentPool.list(by_owner=owner2)}
    assert len(all_codes) >= 10
    assert len(owner1_codes) == 5
    assert len(owner2_codes) == 5
    assert owner1_codes.issubset(all_codes)
    assert owner2_codes.issubset(all_codes)
    assert not owner1_codes.intersection(owner2_codes)

    for code in owner1_codes:
        pool = await EnrollmentPool.by_invitecode(code)
        assert pool.owner == owner1.pk

    for code in owner2_codes:
        pool = await EnrollmentPool.by_invitecode(code)
        assert pool.owner == owner2.pk


@pytest.mark.asyncio(loop_scope="session")
async def test_enrollments_list(masterblaster: (Person, Person)) -> None:
    """Test list methods"""
    owner1, _ = masterblaster
    owner = await Person.by_callsign(owner1.callsign)
    active_codes = [pool.invitecode async for pool in EnrollmentPool.list(by_owner=owner) if pool.active]
    pool1 = await EnrollmentPool.by_invitecode(active_codes[0])
    pool2 = await EnrollmentPool.by_invitecode(active_codes[1])

    for _ in range(5):
        await Enrollment.create_for_callsign(str(uuid.uuid4()))
        await Enrollment.create_for_callsign(str(uuid.uuid4()), pool=pool1)
        await Enrollment.create_for_callsign(str(uuid.uuid4()), pool=pool2)

    all_codes = {enr.approvecode async for enr in Enrollment.list()}
    pool1_codes = {enr.approvecode async for enr in Enrollment.list(by_pool=pool1)}
    pool2_codes = {enr.approvecode async for enr in Enrollment.list(by_pool=pool2)}
    assert len(all_codes) >= 15
    assert len(pool1_codes) == 5
    assert len(pool2_codes) == 5
    assert pool1_codes.issubset(all_codes)
    assert pool2_codes.issubset(all_codes)
    assert not pool1_codes.intersection(pool2_codes)


@pytest.mark.asyncio(loop_scope="session")
async def test_seentokens_crud(dbinit_func) -> None:
    """Test the db abstraction for seen tokens"""
    _ = dbinit_func
    token = str(uuid.uuid4())
    meta = {"koirat": "doggoi"}
    with pytest.raises(NotFound):
        await SeenToken.by_token(token)
    await SeenToken.use_token(token, meta)
    obj = await SeenToken.by_token(token)
    assert "koirat" in obj.auditmeta
    assert obj.auditmeta["koirat"] == "doggoi"

    with pytest.raises(TokenReuse):
        await SeenToken.use_token(token, meta)

    token2 = str(uuid.uuid4())
    await SeenToken.use_token(token2)
    obj2 = await SeenToken.by_token(token2)
    assert not obj2.auditmeta
    with pytest.raises(ForbiddenOperation):
        await obj2.delete()


@pytest.mark.asyncio(loop_scope="session")
async def test_logincodes_crud(dbinit_func) -> None:
    """Test the db abstraction for login codes"""
    _ = dbinit_func
    sotakoira = f"sotakoira_{secrets.token_hex(4)}"

    await jwt_init()
    code = await LoginCode.create_for_claims({"sub": sotakoira})
    obj = await LoginCode.by_code(code)
    assert not obj.used_on
    jwt = await LoginCode.use_code(code)
    obj2 = await LoginCode.by_code(code)
    assert obj2.used_on
    claims = Verifier.singleton().decode(jwt)
    LOGGER.debug(f"claims={claims}")
    assert "sub" in claims
    assert claims["sub"] == sotakoira

    with pytest.raises(ForbiddenOperation):
        await obj2.delete()

    with pytest.raises(TokenReuse):
        await LoginCode.use_code(code)


@flaky(max_runs=3, min_passes=1)
@pytest.mark.asyncio(loop_scope="session")
async def test_person_with_cert(dbinit_func) -> None:
    """Test the cert creation with the classmethod (and revocation)"""
    _ = dbinit_func
    await mtls_init()
    BINGO01a = f"BINGO01a_{secrets.token_hex(4)}"
    person = await Person.create_with_cert(BINGO01a, {"kissa": "puuma"})
    assert person.privkeyfile.exists()
    assert person.pubkeyfile.exists()
    assert person.certfile.exists()
    old_crl = cryptography.x509.load_der_x509_crl(await get_crl())
    old_crl_serials = {revcert.serial_number for revcert in old_crl}
    await person.revoke("key_compromise")
    new_crl = cryptography.x509.load_der_x509_crl(await get_crl())
    new_crl_serials = {revcert.serial_number for revcert in new_crl}
    LOGGER.debug(f"old_crl={old_crl_serials} new_crl={new_crl_serials}")
    assert old_crl_serials != new_crl_serials
    refresh = await Person.by_callsign(BINGO01a, allow_deleted=True)
    assert refresh.deleted
    assert refresh.revoke_reason


@pytest.mark.xfail(reason="monkeypatching the host does not work as expected")
@pytest.mark.asyncio(loop_scope="session")
async def test_person_with_cert_cfsslfail(dbinit_func, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test the cert creation with the classmethod with CFSSL failure"""
    _ = dbinit_func
    await mtls_init()
    BONGO01a = f"BONGO01a_{secrets.token_hex(4)}"
    peoplepath = Path(switchme_to_singleton_call.persistent_data_dir) / "private" / "people"
    old_files = set(peoplepath.rglob("*"))
    RMSettings.singleton()
    assert RMSettings._singleton
    with monkeypatch.context() as mpatch:
        mpatch.setattr(RMSettings._singleton, "cfssl_host", "http://nosuchost")
        mpatch.setenv("RM_CFSSL_HOST", RMSettings._singleton.cfssl_host)
        with pytest.raises(BackendError):
            await Person.create_with_cert(BONGO01a, {"kissa": "puuma"})
        new_files = set(peoplepath.rglob("*"))
        assert new_files == old_files
        with pytest.raises(NotFound):
            await Person.by_callsign(BONGO01a)


@flaky(max_runs=3, min_passes=1)
@pytest.mark.asyncio(loop_scope="session")
async def test_person_with_cert_duplicatename(dbinit_func) -> None:
    """Test the cert creation with the classmethod but reserved callsign"""
    _ = dbinit_func
    await mtls_init()
    callsign = f"RUOSKA23a_{secrets.token_hex(4)}"
    peoplepath = Path(switchme_to_singleton_call.persistent_data_dir) / "private" / "people"
    person = await Person.create_with_cert(callsign)
    assert person.privkeyfile.exists()
    assert person.pubkeyfile.exists()
    assert person.certfile.exists()
    old_files = set(peoplepath.rglob("*"))
    assert old_files
    with pytest.raises(CallsignReserved):
        await Person.create_with_cert(callsign)
    new_files = set(peoplepath.rglob("*"))
    assert new_files == old_files


@pytest.mark.asyncio(loop_scope="session")
async def test_pfx_parse(dbinit_func) -> None:
    """Test that the PFX file gets done"""
    _ = dbinit_func
    await mtls_init()
    callsign = f"PFXMAN01a_{secrets.token_hex(4)}"
    person = await Person.create_with_cert(callsign)

    async def wait_for_pfxfile() -> None:
        """wait for the background task to do it's work"""
        nonlocal person
        while not person.pfxfile.exists():
            await asyncio.sleep(0.5)

    await asyncio.wait_for(wait_for_pfxfile(), timeout=5.0)

    assert person.pfxfile.exists()
    pfxbytes = person.pfxfile.read_bytes()
    pfxdata = cryptography.hazmat.primitives.serialization.pkcs12.load_pkcs12(pfxbytes, callsign.encode("ascii"))
    assert pfxdata.key
    assert pfxdata.cert


@pytest.mark.parametrize("callsign", ["fake.localmaeher.dev.pvarki.fi", "FAKE.localmaeher.dev.pvarki.fi"])
@pytest.mark.asyncio(loop_scope="session")
async def test_productcn_forbid(dbinit_func, callsign: str) -> None:
    """Test that trying to create enrollment or person with callsign that matches a product CN fails, regardless of case"""
    _ = dbinit_func
    with pytest.raises(CallsignReserved):
        await Person.create_with_cert(callsign)
    with pytest.raises(CallsignReserved):
        await Enrollment.create_for_callsign(callsign)


@pytest.mark.parametrize("callsign", ["rasenmaeher", "RASENMAEHER", "RasenMaeher"])
@pytest.mark.asyncio(loop_scope="session")
async def test_servicecn_forbid(dbinit_func, callsign: str) -> None:
    """Test that rasenmaeher service cn is forbidden as a callsign regardless of case"""
    _ = dbinit_func
    with pytest.raises(CallsignReserved):
        await Person.create_with_cert(callsign)
    with pytest.raises(CallsignReserved):
        await Enrollment.create_for_callsign(callsign)


def _self_signed_pem(common_name: str, key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | None = None) -> str:
    """Throwaway self-signed cert, enough for the issued-certs parser"""
    if key is None:
        key = ec.generate_private_key(ec.SECP256R1())
    name = cryptography.x509.Name([cryptography.x509.NameAttribute(cryptography.x509.NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    cert = (
        cryptography.x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(cryptography.x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
@pytest.mark.parametrize("outcome", ["rolled_back", "committed", "unknown"])
async def test_issued_certificate_cleanup_checks_commit_outcome(outcome: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Revoke only after verifying that the signed cert has no committed identity."""
    callsign = f"certcleanup{secrets.token_hex(4)}"
    pem = _self_signed_pem(callsign)
    revoke = AsyncMock()
    monkeypatch.setattr(people_db, "sign_csr", AsyncMock(return_value=pem))
    monkeypatch.setattr(people_db, "revoke_pem", revoke)
    if outcome == "unknown":
        original_lock = Person._try_lock_callsign
        lock = Mock()
        monkeypatch.setattr(Person, "_try_lock_callsign", lock)
        lock.side_effect = lambda *args: original_lock(*args) if lock.call_count == 1 else False

    with EngineWrapper.get_session() as session, pytest.raises(BackendError, match="No COMMIT response"):
        async with Person.issue_cert(session, callsign, None, None) as person:
            certfile = person.certfile
            if outcome == "committed":
                session.commit()
            raise RuntimeError("No COMMIT response")

    if outcome == "rolled_back":
        revoke.assert_awaited_once_with(pem, cryptography.x509.ReasonFlags.cessation_of_operation)
        assert not certfile.parent.exists()
    else:
        revoke.assert_not_awaited()
        assert certfile.read_text() == pem
    if outcome == "committed":
        assert (await Person.by_callsign(callsign)).certfile == certfile
    else:
        with pytest.raises(NotFound):
            await Person.by_callsign(callsign)


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
async def test_revocation_resumes_unfinished_steps(monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed revocation records finished steps, and a retry runs only the rest."""
    callsign = f"revokeresume{secrets.token_hex(4)}"
    monkeypatch.setattr(people_db, "sign_csr", AsyncMock(return_value=_self_signed_pem(callsign)))
    with EngineWrapper.get_session() as session:
        async with Person.issue_cert(session, callsign, None, None) as issued:
            person_id = issued.pk
            session.commit()
    person = await Person.by_pk(person_id)
    ok, refused = OperationResultResponse(success=True), OperationResultResponse(success=False)
    revoke = AsyncMock(side_effect=[CertError("CA temporarily unavailable"), None])
    delete_kc_user = AsyncMock(return_value=True)
    products = AsyncMock(
        side_effect=[{"fake": ok, "other": refused}, {"other": refused}, {"other": refused}, {"other": ok}]
    )
    monkeypatch.setattr(people_db, "revoke_pem", revoke)
    monkeypatch.setattr(people_db.KCClient, "delete_kc_user", delete_kc_user)
    monkeypatch.setattr(people_db, "post_to_all_products", products)

    with pytest.raises(BackendError, match="Revocation steps failed: ca"):
        await person.revoke("key_compromise")
    # An undelivered product notification does not fail the revocation, but stays recorded for a retry.
    for _ in range(2):
        assert await person.revoke("key_compromise")
        marker = (await Person.by_pk(person.pk, allow_deleted=True)).extra[people_db.REVOCATION_KEY]
        assert sorted(marker["done"]) == ["ca", "keycloak", "product:fake"]
        assert "owner" not in marker

    assert await person.revoke("key_compromise")
    revoked = await Person.by_pk(person.pk, allow_deleted=True)
    assert people_db.REVOCATION_KEY not in revoked.extra
    assert revoked.deleted is not None and revoked.revoke_reason == "keyCompromise"
    assert revoke.await_count == 2
    delete_kc_user.assert_awaited_once()
    assert [call.kwargs["exclude"] for call in products.await_args_list] == [set(), {"fake"}, {"fake"}, {"fake"}]


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
async def test_revocation_respects_a_live_claim(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only one worker at a time can run a user's revocation steps."""
    callsign = f"revokeclaim{secrets.token_hex(4)}"
    monkeypatch.setattr(people_db, "sign_csr", AsyncMock(return_value=_self_signed_pem(callsign)))
    with EngineWrapper.get_session() as session:
        async with Person.issue_cert(session, callsign, None, None) as issued:
            issued.extra = {people_db.REVOCATION_KEY: {"done": [], "owner": "other", "expires_at": time.time() + 60}}
            person_id = issued.pk
            session.commit()
    person = await Person.by_pk(person_id)
    revoke = AsyncMock()
    monkeypatch.setattr(people_db, "revoke_pem", revoke)
    with pytest.raises(HTTPException) as excinfo:
        await person.revoke("key_compromise")
    assert excinfo.value.status_code == 409
    revoke.assert_not_awaited()
    assert (await Person.by_pk(person.pk)).deleted is None


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
async def test_retry_pending_revocations(monkeypatch: pytest.MonkeyPatch) -> None:
    """The periodic retry finishes unclaimed revocations and skips those another worker holds."""
    people = []
    for name, claim in (("pending", {}), ("claimed", {"owner": "other", "expires_at": time.time() + 60})):
        callsign = f"revokeretry{name}{secrets.token_hex(4)}"
        monkeypatch.setattr(people_db, "sign_csr", AsyncMock(return_value=_self_signed_pem(callsign)))
        with EngineWrapper.get_session() as session:
            async with Person.issue_cert(session, callsign, None, None) as issued:
                issued.deleted = datetime.now(UTC)
                issued.revoke_reason = "keyCompromise"
                issued.extra = {people_db.REVOCATION_KEY: {"done": ["keycloak"], **claim}}
                person_id = issued.pk
                session.commit()
        people.append(await Person.by_pk(person_id, allow_deleted=True))
    pending, claimed = people
    revoke = AsyncMock()
    monkeypatch.setattr(people_db, "revoke_pem", revoke)
    monkeypatch.setattr(people_db.KCClient, "delete_kc_user", AsyncMock(side_effect=AssertionError("done")))
    monkeypatch.setattr(people_db, "post_to_all_products", AsyncMock(return_value={}))

    finished = await people_db.retry_pending_revocations()
    assert pending.pk in finished and claimed.pk not in finished
    revoke.assert_any_await(pending.certfile, "keyCompromise")
    assert all(call.args[0] != claimed.certfile for call in revoke.await_args_list)
    assert people_db.REVOCATION_KEY not in (await Person.by_pk(pending.pk, allow_deleted=True)).extra
    assert people_db.REVOCATION_KEY in (await Person.by_pk(claimed.pk, allow_deleted=True)).extra


@pytest.mark.asyncio
async def test_revocation_retry_loop_survives_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """One failed sweep does not stop later ones."""
    second_sweep = asyncio.Event()

    async def sweep_once() -> list[uuid.UUID]:
        if sweep.await_count == 1:
            raise RuntimeError("database unavailable")
        second_sweep.set()
        return []

    sweep = AsyncMock(side_effect=sweep_once)
    monkeypatch.setattr(people_db, "retry_pending_revocations", sweep)
    loop = asyncio.create_task(people_db.revocation_retry_loop(0.01))
    try:
        await asyncio.wait_for(second_sweep.wait(), timeout=5)
    finally:
        loop.cancel()
    assert sweep.await_count == 2


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize(
    "curve", [ec.SECP256R1, ec.SECP384R1, ec.SECP256K1, None], ids=["p256", "p384", "secp256k1", "rsa"]
)
async def test_record_issued_cert(
    dbinit_func: None, caplog: pytest.LogCaptureFixture, curve: type[ec.EllipticCurve] | None
) -> None:
    """record_issued_cert parses and stores the leaf, is idempotent, never raises"""
    _ = dbinit_func
    common_name = "fake.localmaeher.dev.pvarki.fi"
    key = ec.generate_private_key(curve()) if curve else rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = _self_signed_pem(common_name, key)
    serial = cryptography.x509.load_pem_x509_certificate(pem.encode("ascii")).serial_number
    caplog.set_level("WARNING")
    await record_issued_cert(pem)
    await record_issued_cert(pem)  # duplicate must be swallowed
    row = await IssuedCert.by_serial(str(serial))
    assert row is not None
    assert row.cn == common_name
    await record_issued_cert("not a pem at all")  # must not raise
    events = [vars(entry) for entry in caplog.records if vars(entry).get("event.action") == "p256_certificate_issued"]
    assert sorted(event["levelname"] for event in events) == (["AUDIT", "WARNING"] if curve is ec.SECP256R1 else [])
    for event in events:
        assert event["destination.user.name"] == common_name
        assert event["certificate_serial"] == str(serial)
        assert event["key_curve"] == "secp256r1"
    assert "-----BEGIN" not in repr(events)


def test_callsignreserved_detail_is_explicit() -> None:
    """Only the detail keyword reaches the client, positional messages stay internal"""
    assert CallsignReserved("internal: db said no").detail == "Forbidden"
    assert CallsignReserved("Service CN used as callsign", detail="Callsign reserved").detail == "Callsign reserved"


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.usefixtures("dbinit_sess")
async def test_init_restores_expiry_index() -> None:
    """An existing replay table gets the retention index on the next startup."""
    engine = EngineWrapper.singleton().engine
    assert engine is not None
    ACME_EXPIRY_INDEX.drop(engine)
    await init_db()
    assert inspect(engine).has_index("seentokens", "ix_seentokens_acme_created", schema="raesenmaeher")

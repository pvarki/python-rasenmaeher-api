"""DB abstraction for non-user certs we signed (product/service mTLS), used by the OCSP responder"""

import logging
from typing import Optional

import sqlalchemy
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from libpvarki.logging import add_trace_and_audit
from sqlmodel import Field, select

from ..web.api.utils.auditcontext import build_audit_extra
from .base import ORMBaseModel
from .engine import EngineWrapper

LOGGER = logging.getLogger(__name__)


def log_p256_certificate(leaf: x509.Certificate, cn: str) -> None:
    """Log the issuance of a leaf certificate with a P-256 subject public key."""
    try:
        key = leaf.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return
    serial = str(leaf.serial_number)
    extra = build_audit_extra(
        action="p256_certificate_issued",
        outcome="success",
        target=cn,
        certificate_serial=serial,
        key_curve="secp256r1",
    )
    if not hasattr(LOGGER, "audit"):
        add_trace_and_audit()
    message = "Issued certificate with a P-256 key (serial %s)"
    LOGGER.warning(message, serial, extra=extra)
    LOGGER.audit(message, serial, extra=extra)  # type: ignore[attr-defined]


class IssuedCert(ORMBaseModel, table=True):
    """serial -> CN records for certs with no Person row"""

    __tablename__ = "issued_certs"

    serial: str = Field(nullable=False, index=True, unique=True)
    cn: str = Field(nullable=False, index=True)

    @classmethod
    async def by_serial(cls, serial: str) -> Optional["IssuedCert"]:
        """Get by serial (decimal string), None if not recorded"""
        with EngineWrapper.get_session() as session:
            return session.exec(select(IssuedCert).where(IssuedCert.serial == serial)).first()


async def record_issued_cert(cert_pem: str) -> None:
    """Record the leaf cert's serial and CN, best-effort (never raises)"""
    try:
        leaf = x509.load_pem_x509_certificate(cert_pem.encode())
        serial = str(leaf.serial_number)
        cn = str(leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value)
    except Exception:
        LOGGER.exception("failed to read issued cert")
        return
    try:
        with EngineWrapper.get_session() as session:
            session.add(IssuedCert(serial=serial, cn=cn))
            session.commit()
    except sqlalchemy.exc.IntegrityError:
        LOGGER.debug("issued cert already recorded")
        return
    except Exception:
        LOGGER.exception("failed to record issued cert")
    log_p256_certificate(leaf, cn)

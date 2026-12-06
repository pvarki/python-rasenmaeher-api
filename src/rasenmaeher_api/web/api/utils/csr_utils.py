"""Utils for checking CSR:s etc"""

import logging

from cryptography import x509
from cryptography.x509.oid import NameOID
from libadvian.binpackers import ensure_utf8

from ....cert.errors import CSR_PARSE_ERRORS
from ....cert.usages import disallowed_usages

LOGGER = logging.getLogger(__name__)


# FIXME: This should be part of libpvarki


def verify_csr(csrpem: str, callsign: str) -> bool:
    """Verify CSR matches our rules for CN/DN and key usages for the given callsign"""
    try:
        csr = x509.load_pem_x509_csr(ensure_utf8(csrpem))
        subject = csr.subject
        dn = subject.rfc4514_string()
        signed = csr.is_signature_valid
    except CSR_PARSE_ERRORS as exc:
        LOGGER.warning("Invalid CSR for callsign %s: %s", callsign, exc)
        return False
    LOGGER.debug(f"DN={dn} callsign={callsign}")
    if not signed:
        LOGGER.warning(f"CSR signature does not verify with its own key. DN={dn} callsign={callsign}")
        return False
    cns = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cns) != 1 or cns[0].value != callsign:
        LOGGER.warning(f"Callsign does not match CSR subject. DN={dn} callsign={callsign}")
        return False
    # TAK Server's username extractor searches the rendered DN for its first CN.
    if any(len(rdn) > 1 and cns[0] in rdn for rdn in subject.rdns) or any(
        attr.oid != NameOID.COMMON_NAME and isinstance(attr.value, str) and "cn=" in attr.value.casefold()
        for attr in subject
    ):
        LOGGER.warning("Ambiguous CSR subject for callsign %s", callsign)
        return False
    try:
        extra = disallowed_usages(csrpem, callsign)
    except CSR_PARSE_ERRORS as exc:
        LOGGER.warning(f"CSR usages could not be checked. error={exc} callsign={callsign}")
        return False
    if extra:
        LOGGER.warning(f"CSR requests usages not allowed for callsign. usages={sorted(extra)} callsign={callsign}")
        return False
    return True

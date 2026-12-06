"""Verify Apple Managed Device Attestation evidence for an ACME challenge."""

import hashlib
import hmac
from importlib.resources import files

import cbor2
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.verification import Criticality, ExtensionPolicy, PolicyBuilder, Store, VerificationError

from .acme import ACMEError, decode_b64url, key_fingerprint

# https://www.apple.com/certificateauthority/private/
APPLE_ATTESTATION_ROOT = x509.load_pem_x509_certificate(
    files("rasenmaeher_api.cert").joinpath("apple_enterprise_attestation_root.pem").read_bytes()
)
FRESHNESS_CODE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.11.1")
MAX_ATTESTATION_LENGTH = 16 * 1024  # base64url characters


def _certificates(att_obj: str) -> list[x509.Certificate]:
    if not isinstance(att_obj, str) or not 0 < len(att_obj) <= MAX_ATTESTATION_LENGTH:
        raise ValueError("Invalid attestation size")
    encoded = decode_b64url(att_obj)
    evidence = cbor2.loads(
        encoded, max_depth=4, allow_duplicate_keys=False, allow_indefinite=False, strict_hashable_types=True
    )
    if (
        not isinstance(evidence, dict)
        or evidence.get("fmt") != "apple"
        or set(evidence) - {"fmt", "attStmt", "authData"}
        or not isinstance(evidence.get("authData", b""), bytes)
    ):
        raise ValueError("Expected an Apple attestation")
    statement = evidence.get("attStmt")
    if not isinstance(statement, dict) or set(statement) != {"x5c"}:
        raise ValueError("Expected an Apple attestation statement")
    chain = statement["x5c"]
    if not isinstance(chain, list) or not 2 <= len(chain) <= 4 or not all(isinstance(cert, bytes) for cert in chain):
        raise ValueError("Expected a leaf and intermediate certificate chain")
    # Round-trip this fixed shape to reject semantic tags, non-minimal lengths and trailing input.
    if cbor2.dumps(evidence) != encoded:
        raise ValueError("Invalid CBOR encoding")
    return [x509.load_der_x509_certificate(cert) for cert in chain]


def _verify_chain(chain: list[x509.Certificate]) -> None:
    # Apple attestation leaves can omit authority key identifiers, TLS names, and TLS usages.
    ca_policy = ExtensionPolicy.webpki_defaults_ca().may_be_present(x509.ExtendedKeyUsage, Criticality.AGNOSTIC, None)
    leaf_policy = (
        ExtensionPolicy.webpki_defaults_ee()
        .may_be_present(x509.AuthorityKeyIdentifier, Criticality.NON_CRITICAL, None)
        .may_be_present(x509.SubjectAlternativeName, Criticality.AGNOSTIC, None)
        .may_be_present(x509.ExtendedKeyUsage, Criticality.AGNOSTIC, None)
    )
    verifier = (
        PolicyBuilder()
        .store(Store([APPLE_ATTESTATION_ROOT]))
        .extension_policies(ca_policy=ca_policy, ee_policy=leaf_policy)
        .build_client_verifier()
    )
    verified = verifier.verify(chain[0], chain[1:]).chain
    expected = chain if chain[-1] == APPLE_ATTESTATION_ROOT else [*chain, APPLE_ATTESTATION_ROOT]
    if len(verified) < 3 or verified != expected:
        raise ValueError("Invalid attestation certificate chain")


def _attested_key(leaf: x509.Certificate, token: str) -> ec.EllipticCurvePublicKey:
    if any(isinstance(ext.value, x509.BasicConstraints) and ext.value.ca for ext in leaf.extensions):
        raise ValueError("Expected an end-entity attestation certificate")
    freshness = leaf.extensions.get_extension_for_oid(FRESHNESS_CODE_OID).value
    if not isinstance(freshness, x509.UnrecognizedExtension) or not hmac.compare_digest(
        freshness.value, hashlib.sha256(token.encode("utf-8")).digest()
    ):
        raise ValueError("Attestation freshness code does not match the challenge")
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise TypeError("Expected an attested P-256 key")
    return key


def verify_attestation(att_obj: str, token: str) -> str:
    """Return the base64url SHA-256 fingerprint of the attested DER SPKI."""
    try:
        chain = _certificates(att_obj)
        _verify_chain(chain)
        key = _attested_key(chain[0], token)
    except (
        ValueError,
        TypeError,
        cbor2.CBORDecodeError,
        VerificationError,
        x509.UnsupportedGeneralNameType,
        UnsupportedAlgorithm,
        x509.DuplicateExtension,
        x509.ExtensionNotFound,
    ) as exc:
        raise ACMEError("badAttestationStatement", "Invalid Apple device attestation") from exc
    return key_fingerprint(key)

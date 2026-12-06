"""Verify the Apple ACME attestation format and private-CA trust policy."""

import datetime
import hashlib
from typing import Any

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from rasenmaeher_api.cert import attestation
from rasenmaeher_api.cert.acme import ACMEError, b64url, decode_b64url


def _ca_extensions(builder: x509.CertificateBuilder, path_length: int) -> x509.CertificateBuilder:
    return builder.add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True).add_extension(
        x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
    )


def _certificate(
    subject: str,
    key: ec.EllipticCurvePublicKey,
    issuer: x509.Name,
    issuer_key: ec.EllipticCurvePublicKey | None,
    *,
    expired: bool = False,
) -> x509.CertificateBuilder:
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(issuer)
        .public_key(key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=2))
        .not_valid_after(now + datetime.timedelta(days=-1 if expired else 1))
    )
    if issuer_key is None:
        return builder
    return builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False).add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key), critical=False
    )


class AttestationCA:
    """Issue synthetic Apple-format evidence for an isolated test trust anchor."""

    def __init__(self, *, expired_intermediate: bool = False) -> None:
        root_key = ec.generate_private_key(ec.SECP384R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Attestation Root")])
        self.root = _ca_extensions(
            _certificate("Test Attestation Root", root_key.public_key(), root_name, root_key.public_key()), 1
        ).sign(root_key, hashes.SHA384())
        self.intermediate_key = ec.generate_private_key(ec.SECP384R1())
        self.intermediate = _ca_extensions(
            _certificate(
                "Test Attestation Intermediate",
                self.intermediate_key.public_key(),
                self.root.subject,
                root_key.public_key(),
                expired=expired_intermediate,
            ),
            0,
        ).sign(root_key, hashes.SHA384())

    def issue(
        self,
        token: str,
        key: ec.EllipticCurvePrivateKey,
        *,
        expired: bool = False,
        ca: bool = False,
        include_freshness: bool = True,
    ) -> str:
        """Create a CBOR statement containing the signed leaf and intermediate."""
        builder = _certificate(
            "Test Attestation Leaf",
            key.public_key(),
            self.intermediate.subject,
            None,
            expired=expired,
        )
        if ca:
            builder = _ca_extensions(builder, 0)
        if include_freshness:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(attestation.FRESHNESS_CODE_OID, hashlib.sha256(token.encode()).digest()),
                critical=False,
            )
        leaf = builder.sign(self.intermediate_key, hashes.SHA384())
        chain = [cert.public_bytes(serialization.Encoding.DER) for cert in (leaf, self.intermediate)]
        return b64url(cbor2.dumps({"fmt": "apple", "attStmt": {"x5c": chain}}))


def test_apple_trust_anchor() -> None:
    """The shipped trust anchor matches Apple's published Enterprise root."""
    digest = attestation.APPLE_ATTESTATION_ROOT.fingerprint(hashes.SHA256()).hex()
    assert digest == "ccf59ef8fcb3017d97f8b5fa6fa90e7a3f9283f76b55ac6cf6eda8b8b949f05b"  # pragma: allowlist secret


def test_attestation_signature_and_freshness(monkeypatch: pytest.MonkeyPatch) -> None:
    ca = AttestationCA()
    token = "challenge-µ"
    key = ec.generate_private_key(ec.SECP256R1())
    encoded = ca.issue(token, key)
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ACMEError, match="Invalid Apple device attestation"):
        attestation.verify_attestation(encoded, token)
    monkeypatch.setattr(attestation, "APPLE_ATTESTATION_ROOT", ca.root)
    assert attestation.verify_attestation(encoded, token) == b64url(hashlib.sha256(spki).digest())
    with pytest.raises(ACMEError) as error:
        attestation.verify_attestation(encoded, "different-challenge")
    assert error.value.code == "badAttestationStatement"


@pytest.mark.parametrize(
    "options",
    [{"expired": True}, {"ca": True}, {"include_freshness": False}],
)
def test_reject_invalid_leaf(monkeypatch: pytest.MonkeyPatch, options: dict[str, Any]) -> None:
    ca = AttestationCA()
    monkeypatch.setattr(attestation, "APPLE_ATTESTATION_ROOT", ca.root)
    with pytest.raises(ACMEError):
        attestation.verify_attestation(ca.issue("token", ec.generate_private_key(ec.SECP256R1()), **options), "token")


def test_reject_wrong_curve_and_wrong_intermediate(monkeypatch: pytest.MonkeyPatch) -> None:
    ca = AttestationCA()
    monkeypatch.setattr(attestation, "APPLE_ATTESTATION_ROOT", ca.root)
    with pytest.raises(ACMEError):
        attestation.verify_attestation(ca.issue("token", ec.generate_private_key(ec.SECP384R1())), "token")
    evidence = cbor2.loads(decode_b64url(ca.issue("token", ec.generate_private_key(ec.SECP256R1()))))
    evidence["attStmt"]["x5c"][1] = AttestationCA().intermediate.public_bytes(serialization.Encoding.DER)
    with pytest.raises(ACMEError):
        attestation.verify_attestation(b64url(cbor2.dumps(evidence)), "token")


def test_reject_expired_intermediate(monkeypatch: pytest.MonkeyPatch) -> None:
    ca = AttestationCA(expired_intermediate=True)
    monkeypatch.setattr(attestation, "APPLE_ATTESTATION_ROOT", ca.root)
    with pytest.raises(ACMEError):
        attestation.verify_attestation(ca.issue("token", ec.generate_private_key(ec.SECP256R1())), "token")


def test_reject_ambiguous_or_oversized_cbor(monkeypatch: pytest.MonkeyPatch) -> None:
    ca = AttestationCA()
    monkeypatch.setattr(attestation, "APPLE_ATTESTATION_ROOT", ca.root)
    encoded = decode_b64url(ca.issue("token", ec.generate_private_key(ec.SECP256R1())))
    invalid = (
        encoded + b"\x00",
        b"\xa3cfmteapple" + encoded[1:],  # duplicate fmt key
        b"\xbf" + encoded[1:] + b"\xff",  # indefinite map
        b"\xd9\xd9\xf7" + encoded,  # self-describe tag
        b"\x81" * 100 + b"\x00",
    )
    for data in invalid:
        with pytest.raises(ACMEError):
            attestation.verify_attestation(b64url(data), "token")
    with pytest.raises(ACMEError):
        attestation.verify_attestation("A" * (attestation.MAX_ATTESTATION_LENGTH + 1), "token")

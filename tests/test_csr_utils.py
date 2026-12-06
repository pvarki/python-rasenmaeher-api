"""Test CSR subject verification"""

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from libpvarki.mtlshelp.csr import async_create_client_csr, async_create_keypair, async_create_server_csr

from rasenmaeher_api.web.api.utils.csr_utils import verify_csr
from tests.cert.helpers import CsrFactory, invalidate_signature


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "subject,callsign,expected",
    [
        pytest.param({"CN": "csr_test"}, "csr_test", True, id="exact-match"),
        pytest.param({"CN": "csr_test2"}, "csr_test", False, id="callsign-prefix-of-cn"),
        pytest.param({"O": "x", "OU": "Devices", "CN": "csr_test"}, "csr_test", True, id="device-subject"),
        pytest.param({"OU": "CN=csr_test", "CN": "other"}, "csr_test", False, id="callsign-in-ou"),
        pytest.param({"O": "x"}, "csr_test", False, id="missing-cn"),
        pytest.param({"CN": "a,b"}, "a,b", True, id="rfc4514-escaped-char"),
    ],
)
async def test_verify_csr_subject(subject: dict[str, str], callsign: str, expected: bool, nice_tmpdir: str) -> None:
    """Exactly one CN must match the callsign, alongside ordinary device attributes"""
    tempdir = Path(nice_tmpdir)
    ckp = await async_create_keypair(tempdir / "user.key", tempdir / "user.pub")
    csrpem = await async_create_client_csr(ckp, tempdir / "user.csr", subject)
    assert verify_csr(csrpem, callsign) is expected


@pytest.mark.parametrize(
    "subject",
    [
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn) for cn in ("csr_test", "other")]),
        x509.Name(
            [
                x509.RelativeDistinguishedName(
                    [
                        x509.NameAttribute(NameOID.COMMON_NAME, "csr_test"),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Devices"),
                    ]
                )
            ]
        ),
    ],
    ids=["multiple-common-names", "shared-rdn"],
)
def test_verify_csr_rejects_ambiguous_common_names(subject: x509.Name) -> None:
    """The matching CN must be unique and separate from any other attributes"""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    assert not verify_csr(csr.public_bytes(serialization.Encoding.PEM).decode("ascii"), "csr_test")


def test_verify_csr_rejects_invalid_pem() -> None:
    """Malformed PEM fails enrollment validation cleanly"""
    assert not verify_csr("not a CSR", "csr_test")


@pytest.mark.asyncio
async def test_verify_csr_rejects_server_csr(nice_tmpdir: str) -> None:
    """A user callsign may not request server auth"""
    tempdir = Path(nice_tmpdir)
    ckp = await async_create_keypair(tempdir / "user.key", tempdir / "user.pub")
    csrpem = await async_create_server_csr(ckp, tempdir / "user.csr", ["csr_test"])
    assert verify_csr(csrpem, "csr_test") is False


def test_verify_csr_rejects_unknown_ext_key_usage(mint_csr: CsrFactory) -> None:
    """An ExtendedKeyUsage OID without a name fails verification instead of raising"""
    csrpem = mint_csr(
        "csr_test", ext_key_usage=[ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE]
    )
    assert verify_csr(csrpem, "csr_test") is False


def test_verify_csr_requires_valid_signature(mint_csr: CsrFactory) -> None:
    """A CSR must be signed by the key it carries"""
    csrpem = mint_csr("csr_test")
    assert verify_csr(csrpem, "csr_test") is True
    assert verify_csr(invalidate_signature(csrpem), "csr_test") is False

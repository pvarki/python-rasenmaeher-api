"""Verify that mTLS bootstrap handles an invalid persisted CSR."""

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from libpvarki.mtlshelp.csr import resolve_filepaths

from rasenmaeher_api import mtlsinit
from rasenmaeher_api.cert.cfssl import anoncsr
from rasenmaeher_api.rmsettings import CertBackend, RMSettings


@pytest.mark.asyncio
@pytest.mark.parametrize("csr_bytes", [b"invalid CSR", b"\xff"], ids=["malformed-pem", "invalid-utf8"])
async def test_bootstrap_does_not_send_invalid_csr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, csr_bytes: bytes
) -> None:
    """Bootstrap logs the error and keeps the existing key without calling the signer."""
    settings = RMSettings.singleton()
    keypath, _, csrpath = resolve_filepaths(tmp_path, mtlsinit.CERT_NAME_PREFIX)
    certpath = csrpath.with_suffix(".pem")
    keypath.write_bytes(b"existing key")
    csrpath.write_bytes(csr_bytes)
    monkeypatch.setattr(settings, "persistent_data_dir", str(tmp_path))
    monkeypatch.setattr(settings, "mtls_client_key_path", str(keypath))
    monkeypatch.setattr(settings, "mtls_client_cert_path", str(certpath))
    monkeypatch.setattr(settings, "cert_backend", CertBackend.CFSSL)
    monkeypatch.setattr(mtlsinit.random, "random", lambda: 0.0)
    signer = AsyncMock()
    monkeypatch.setattr(anoncsr, "anon_sign_csr", signer)

    await mtlsinit.mtls_init()

    signer.assert_not_awaited()
    assert keypath.read_bytes() == b"existing key"
    assert not certpath.exists()
    assert "Invalid mTLS client CSR or certificate" in caplog.text

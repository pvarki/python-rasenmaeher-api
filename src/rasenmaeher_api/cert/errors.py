"""Generic certificate operation errors."""

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

CSR_PARSE_ERRORS = (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType, UnsupportedAlgorithm)


class CertError(RuntimeError):
    """Base exception for certificate operations."""


class NoResult(CertError, ValueError):
    """Did not get any result."""


class ErrorResult(CertError, ValueError):
    """Got error in result."""


class DBLocked(CertError):
    """Database is locked, retry needed."""


class NoValue(CertError, ValueError):
    """Did not get expected values."""

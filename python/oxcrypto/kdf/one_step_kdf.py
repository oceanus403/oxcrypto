"""One-step key derivation function (NIST SP 800-56C)."""

from .._native import kdf as _kdf

ONE_STEP_KDF = _kdf.ONE_STEP_KDF

__all__ = ["ONE_STEP_KDF"]

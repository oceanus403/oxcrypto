"""X-Wing hybrid KEM (draft)."""

from .._native import kem as _kem

X_WING = _kem.X_WING
XWingPrivateKey = _kem.XWingPrivateKey
XWingPublicKey = _kem.XWingPublicKey

__all__ = ["X_WING", "XWingPrivateKey", "XWingPublicKey"]

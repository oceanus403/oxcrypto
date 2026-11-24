"""Key-based key derivation in counter, feedback and double-pipeline modes (NIST SP 800-108)."""

from .._native import kdf as _kdf

KBKDF = _kdf.KBKDF

__all__ = ["KBKDF"]

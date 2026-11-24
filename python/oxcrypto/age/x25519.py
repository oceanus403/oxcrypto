"""age file decryption with X25519 identities (age-encryption.org/v1)."""

from .._native import age as _age

AGE = _age.AGE

__all__ = ["AGE"]

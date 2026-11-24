"""bake-kdf (STB 34.101.66) and belt-keyrep (STB 34.101.31)."""

from .._native import kdf as _kdf

BAKE_KDF = _kdf.BAKE_KDF
BELT_KEYREP = _kdf.BELT_KEYREP

__all__ = ["BAKE_KDF", "BELT_KEYREP"]

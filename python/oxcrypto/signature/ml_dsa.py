"""ML-DSA module-lattice digital signatures (FIPS 204)."""

from .._native import signature as _signature

ML_DSA = _signature.ML_DSA
MLDSAPrivateKey = _signature.MLDSAPrivateKey
MLDSAPublicKey = _signature.MLDSAPublicKey

__all__ = ["ML_DSA", "MLDSAPrivateKey", "MLDSAPublicKey"]

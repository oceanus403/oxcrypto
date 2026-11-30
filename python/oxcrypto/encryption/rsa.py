"""RSA encryption (RFC 8017): RSAES-OAEP and legacy RSAES-PKCS1-v1_5."""

from .._native import encryption as _encryption
from ..signature.rsa import RSA, RSAPrivateKey, RSAPublicKey

RSAES = _encryption.RSAES

__all__ = ["RSA", "RSAES", "RSAPrivateKey", "RSAPublicKey"]

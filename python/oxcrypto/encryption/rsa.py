"""RSA encryption (RFC 8017): RSAES-OAEP and legacy RSAES-PKCS1-v1_5."""

from .._native import encryption as _encryption
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

RSA = _encryption.RSA

__all__ = ["RSA", "RSAPrivateKey", "RSAPublicKey"]

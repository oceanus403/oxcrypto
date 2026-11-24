"""RSA signatures (RFC 8017): RSASSA-PKCS1-v1_5 and RSASSA-PSS."""

from .._native import signature as _signature

RSA = _signature.RSA
RSAPrivateKey = _signature.RSAPrivateKey
RSAPublicKey = _signature.RSAPublicKey

__all__ = ["RSA", "RSAPrivateKey", "RSAPublicKey"]

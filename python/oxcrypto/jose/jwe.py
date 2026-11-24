"""JSON Web Encryption (RFC 7516) with RFC 7518 and RFC 8037 algorithms."""

from .._native import jose as _jose

JWE = _jose.JWE
JWE_ENC = _jose.JWE_ENC
unverified_header = _jose.unverified_header

__all__ = ["JWE", "JWE_ENC", "unverified_header"]

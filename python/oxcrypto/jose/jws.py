"""JSON Web Signature (RFC 7515) with RFC 7518 and RFC 8037 algorithms."""

from .._native import jose as _jose

JWS = _jose.JWS
unverified_header = _jose.unverified_header

__all__ = ["JWS", "unverified_header"]

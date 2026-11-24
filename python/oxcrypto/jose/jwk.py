"""JSON Web Key (RFC 7517, RFC 7518 §6, RFC 8037) and RFC 7638 thumbprints."""

from .._native import jose as _jose

JWK = _jose.JWK

__all__ = ["JWK"]

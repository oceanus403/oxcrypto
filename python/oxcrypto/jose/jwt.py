"""JSON Web Token (RFC 7519) signed with JWS."""

from .._native import jose as _jose

encode = _jose.jwt_encode
decode = _jose.jwt_decode

__all__ = ["decode", "encode"]

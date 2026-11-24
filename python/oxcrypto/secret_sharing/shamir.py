"""Shamir secret sharing over GF(256)."""

from .._native import secret_sharing as _secret_sharing

SHAMIR = _secret_sharing.SHAMIR

__all__ = ["SHAMIR"]

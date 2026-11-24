"""Pedersen verifiable secret sharing."""

from .._native import secret_sharing as _secret_sharing

PEDERSEN = _secret_sharing.PEDERSEN

__all__ = ["PEDERSEN"]

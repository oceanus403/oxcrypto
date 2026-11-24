"""Feldman verifiable secret sharing."""

from .._native import secret_sharing as _secret_sharing

FELDMAN = _secret_sharing.FELDMAN

__all__ = ["FELDMAN"]

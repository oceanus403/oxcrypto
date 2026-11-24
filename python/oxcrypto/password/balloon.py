"""Balloon password hashing with SHA-256."""

from .._native import password as _password

BALLOON = _password.BALLOON

__all__ = ["BALLOON"]

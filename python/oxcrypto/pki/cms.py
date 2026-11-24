"""Cryptographic Message Syntax SignedData (RFC 5652). Experimental."""

from .._native import pki as _pki

CMS = _pki.CMS

__all__ = ["CMS"]

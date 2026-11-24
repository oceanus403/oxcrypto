"""Certification path validation (RFC 5280) through rustls-webpki."""

from .._native import pki as _pki

WEBPKI = _pki.WEBPKI

__all__ = ["WEBPKI"]

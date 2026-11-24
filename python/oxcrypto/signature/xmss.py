"""XMSS and XMSS^MT stateful hash-based signatures (RFC 8391, NIST SP 800-208)."""

from .._native import signature as _signature

XMSS = _signature.XMSS
XMSSPrivateKey = _signature.XMSSPrivateKey
XMSSPublicKey = _signature.XMSSPublicKey

__all__ = ["XMSS", "XMSSPrivateKey", "XMSSPublicKey"]

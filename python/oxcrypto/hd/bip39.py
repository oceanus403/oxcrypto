"""BIP-39 mnemonic phrases and seed derivation."""

from .._native import hd as _hd

BIP39 = _hd.BIP39
Mnemonic = _hd.Mnemonic

__all__ = ["BIP39", "Mnemonic"]

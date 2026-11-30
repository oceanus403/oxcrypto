"""Pickle and copy support for selectors and public keys."""

import copyreg
from collections.abc import Iterator
from types import ModuleType

from . import _native


def _classes(module: ModuleType) -> Iterator[type]:
    for value in vars(module).values():
        if isinstance(value, ModuleType):
            yield from _classes(value)
        elif isinstance(value, type):
            yield value


def _reduce_public_bytes(key):
    return key.algorithm.load_public_bytes, (key.to_bytes(),)


def _reduce_public_der(key):
    return key.algorithm.load_public_der, (key.to_der(),)


def _reducer(cls: type):
    """Return the copyreg reducer for `cls`, or `None` to keep it unpicklable."""
    variants = {value: name for name, value in vars(cls).items() if type(value) is cls}
    if variants:
        return lambda selector: (getattr, (cls, variants[selector]))
    if cls.__name__ == "CryptoBoxPublicKey":
        load = _native.nacl.CRYPTO_BOX.XSALSA20POLY1305.load_public_bytes
        return lambda key: (load, (key.to_bytes(),))
    if cls.__name__ in ("RSAPublicKey", "DSAPublicKey"):
        family = getattr(_native.signature, cls.__name__.removesuffix("PublicKey"))
        return lambda key: (family.load_public_der, (key.to_der(),))
    if cls.__name__ == "ExtendedPublicKey":
        return lambda key: (key.algorithm.load_xpub, (key.to_xpub(),))
    if not cls.__name__.endswith("PublicKey") or not hasattr(cls, "algorithm"):
        return None
    if hasattr(cls, "to_bytes"):
        return _reduce_public_bytes
    return _reduce_public_der if hasattr(cls, "to_der") else None


def register() -> None:
    for cls in _classes(_native):
        reducer = _reducer(cls)
        if reducer is not None:
            copyreg.pickle(cls, reducer)

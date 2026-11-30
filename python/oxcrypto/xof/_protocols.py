from __future__ import annotations

from collections.abc import Buffer, Iterable
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from . import XOFHasher
else:
    from .._native import xof as _xof

    XOFHasher = _xof.XOFHasher


class XOFAlgorithm(Protocol):
    """Byte-oriented extendable-output function with default options."""

    def digest(self, data: Buffer, length: int, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[Buffer], length: int, /) -> bytes: ...
    def new(self) -> XOFHasher: ...

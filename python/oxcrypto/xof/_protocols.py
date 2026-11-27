from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from . import XofHasher
else:
    from .._native import xof as _xof

    XofHasher = _xof.XofHasher


class XofAlgorithm(Protocol):
    """Byte-oriented extendable-output function with default options."""

    def digest(self, data: bytes, /, length: int) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /, length: int) -> bytes: ...
    def new(self) -> XofHasher: ...

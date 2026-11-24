from collections.abc import Iterable
from typing import ClassVar, final

from . import XofHasher

@final
class TURBOSHAKE:
    TURBOSHAKE128: ClassVar[TURBOSHAKE]
    TURBOSHAKE256: ClassVar[TURBOSHAKE]

    def digest(self, data: bytes, /, length: int) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /, length: int) -> bytes: ...
    def new(self) -> XofHasher: ...

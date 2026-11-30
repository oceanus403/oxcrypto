from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from . import XOFHasher

@final
class TURBOSHAKE:
    TURBOSHAKE128: ClassVar[TURBOSHAKE]
    TURBOSHAKE256: ClassVar[TURBOSHAKE]

    def __new__(cls, _: Never, /) -> Self: ...
    def digest(
        self, data: Buffer, length: int, /, *, domain_separation: int = 0x1F
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[Buffer],
        length: int,
        /,
        *,
        domain_separation: int = 0x1F,
    ) -> bytes: ...
    def new(self, *, domain_separation: int = 0x1F) -> XOFHasher: ...

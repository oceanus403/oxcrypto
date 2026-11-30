from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from . import XOFHasher

@final
class SHAKE:
    SHAKE128: ClassVar[SHAKE]
    SHAKE256: ClassVar[SHAKE]

    def __new__(cls, _: Never, /) -> Self: ...
    def digest(self, data: Buffer, length: int, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[Buffer], length: int, /) -> bytes: ...
    def new(self) -> XOFHasher: ...

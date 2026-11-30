from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from . import XOFHasher

@final
class K12:
    KT128: ClassVar[K12]
    KT256: ClassVar[K12]

    def __new__(cls, _: Never, /) -> Self: ...
    def digest(
        self, data: Buffer, length: int, /, *, customization: bytes = b""
    ) -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[Buffer], length: int, /, *, customization: bytes = b""
    ) -> bytes: ...
    def new(self, *, customization: bytes = b"") -> XOFHasher: ...

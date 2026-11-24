from collections.abc import Iterable
from typing import ClassVar, final

from . import XofHasher

@final
class K12:
    KT128: ClassVar[K12]
    KT256: ClassVar[K12]

    def digest(
        self, data: bytes, /, length: int, *, customization: bytes = b""
    ) -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[bytes], /, length: int, *, customization: bytes = b""
    ) -> bytes: ...
    def new(self, *, customization: bytes = b"") -> XofHasher: ...

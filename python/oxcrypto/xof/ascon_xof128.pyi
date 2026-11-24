from collections.abc import Iterable
from typing import ClassVar, final

from . import XofHasher

@final
class ASCON_XOF128:
    ASCON_XOF128: ClassVar[ASCON_XOF128]

    def digest(self, data: bytes, /, length: int) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /, length: int) -> bytes: ...
    def new(self) -> XofHasher: ...

@final
class ASCON_CXOF128:
    ASCON_CXOF128: ClassVar[ASCON_CXOF128]

    def digest(
        self, data: bytes, /, length: int, *, customization: bytes = b""
    ) -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[bytes], /, length: int, *, customization: bytes = b""
    ) -> bytes: ...
    def new(self, *, customization: bytes = b"") -> XofHasher: ...

from collections.abc import Iterable
from typing import ClassVar, final

@final
class RIPEMD:
    RIPEMD128: ClassVar[RIPEMD]
    RIPEMD160: ClassVar[RIPEMD]
    RIPEMD256: ClassVar[RIPEMD]
    RIPEMD320: ClassVar[RIPEMD]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

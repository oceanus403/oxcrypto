from collections.abc import Iterable
from typing import ClassVar, final

@final
class BLAKE3:
    BLAKE3: ClassVar[BLAKE3]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

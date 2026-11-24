from collections.abc import Iterable
from typing import ClassVar, final

@final
class BELT_HASH:
    BELT_HASH: ClassVar[BELT_HASH]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

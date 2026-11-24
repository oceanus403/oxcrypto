from collections.abc import Iterable
from typing import ClassVar, final

@final
class TIGER:
    TIGER: ClassVar[TIGER]
    TIGER2: ClassVar[TIGER]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

from collections.abc import Iterable
from typing import ClassVar, final

@final
class WHIRLPOOL:
    WHIRLPOOL: ClassVar[WHIRLPOOL]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

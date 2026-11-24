from collections.abc import Iterable
from typing import ClassVar, final

@final
class ASCON_HASH256:
    ASCON_HASH256: ClassVar[ASCON_HASH256]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

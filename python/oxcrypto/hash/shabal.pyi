from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class SHABAL:
    SHABAL192: ClassVar[SHABAL]
    SHABAL224: ClassVar[SHABAL]
    SHABAL256: ClassVar[SHABAL]
    SHABAL384: ClassVar[SHABAL]
    SHABAL512: ClassVar[SHABAL]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

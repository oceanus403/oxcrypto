from collections.abc import Iterable
from typing import ClassVar, Self, final

from oxcrypto.hash import Hasher

@final
class TIGER:
    TIGER: ClassVar[Self]
    TIGER2: ClassVar[Self]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

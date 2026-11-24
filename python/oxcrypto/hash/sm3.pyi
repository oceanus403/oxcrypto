from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class SM3:
    SM3: ClassVar[SM3]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

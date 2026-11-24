from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class BLAKE2:
    BLAKE2B128: ClassVar[BLAKE2]
    BLAKE2B256: ClassVar[BLAKE2]
    BLAKE2B512: ClassVar[BLAKE2]
    BLAKE2S128: ClassVar[BLAKE2]
    BLAKE2S256: ClassVar[BLAKE2]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

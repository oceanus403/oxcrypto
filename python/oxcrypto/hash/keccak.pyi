from collections.abc import Iterable
from typing import ClassVar, final

@final
class KECCAK:
    KECCAK224: ClassVar[KECCAK]
    KECCAK256: ClassVar[KECCAK]
    KECCAK384: ClassVar[KECCAK]
    KECCAK512: ClassVar[KECCAK]
    KECCAK256_FULL: ClassVar[KECCAK]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

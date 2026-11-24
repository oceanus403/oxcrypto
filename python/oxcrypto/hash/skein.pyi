from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class SKEIN:
    SKEIN256_256: ClassVar[SKEIN]
    SKEIN256_512: ClassVar[SKEIN]
    SKEIN512_256: ClassVar[SKEIN]
    SKEIN512_512: ClassVar[SKEIN]
    SKEIN1024_256: ClassVar[SKEIN]
    SKEIN1024_512: ClassVar[SKEIN]
    SKEIN1024_1024: ClassVar[SKEIN]
    SKEIN256_128: ClassVar[SKEIN]
    SKEIN256_160: ClassVar[SKEIN]
    SKEIN256_224: ClassVar[SKEIN]
    SKEIN512_128: ClassVar[SKEIN]
    SKEIN512_160: ClassVar[SKEIN]
    SKEIN512_224: ClassVar[SKEIN]
    SKEIN512_384: ClassVar[SKEIN]
    SKEIN1024_384: ClassVar[SKEIN]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

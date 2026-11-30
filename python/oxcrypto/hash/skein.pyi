from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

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

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def name(self) -> str: ...
    @property
    def digest_size(self) -> int: ...
    @property
    def block_size(self) -> int: ...
    def digest(self, data: Buffer, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[Buffer], /) -> bytes: ...
    def new(self) -> Hasher: ...

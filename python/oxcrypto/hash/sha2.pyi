from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from oxcrypto.hash import Hasher

@final
class SHA2:
    SHA224: ClassVar[SHA2]
    SHA256: ClassVar[SHA2]
    SHA384: ClassVar[SHA2]
    SHA512: ClassVar[SHA2]
    SHA512_224: ClassVar[SHA2]
    SHA512_256: ClassVar[SHA2]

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

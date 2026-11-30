from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from oxcrypto.hash import Hasher

@final
class BLAKE2:
    BLAKE2B128: ClassVar[BLAKE2]
    BLAKE2B256: ClassVar[BLAKE2]
    BLAKE2B512: ClassVar[BLAKE2]
    BLAKE2S128: ClassVar[BLAKE2]
    BLAKE2S256: ClassVar[BLAKE2]
    BLAKE2B: ClassVar[BLAKE2]
    BLAKE2S: ClassVar[BLAKE2]
    BLAKE2BP: ClassVar[BLAKE2]
    BLAKE2SP: ClassVar[BLAKE2]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def name(self) -> str: ...
    @property
    def digest_size(self) -> int: ...
    @property
    def block_size(self) -> int: ...
    def digest(
        self,
        data: Buffer,
        /,
        *,
        digest_size: int | None = None,
        key: bytes = b"",
        salt: bytes = b"",
        person: bytes = b"",
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[Buffer],
        /,
        *,
        digest_size: int | None = None,
        key: bytes = b"",
        salt: bytes = b"",
        person: bytes = b"",
    ) -> bytes: ...
    def new(
        self,
        *,
        digest_size: int | None = None,
        key: bytes = b"",
        salt: bytes = b"",
        person: bytes = b"",
    ) -> Hasher: ...

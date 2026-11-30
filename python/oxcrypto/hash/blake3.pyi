from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from oxcrypto.hash import Hasher

@final
class BLAKE3:
    BLAKE3: ClassVar[BLAKE3]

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
        key: bytes | None = None,
        derive_key_context: str | None = None,
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[Buffer],
        /,
        *,
        digest_size: int | None = None,
        key: bytes | None = None,
        derive_key_context: str | None = None,
    ) -> bytes: ...
    def new(
        self,
        *,
        digest_size: int | None = None,
        key: bytes | None = None,
        derive_key_context: str | None = None,
    ) -> Hasher: ...

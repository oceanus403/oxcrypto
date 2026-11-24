from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class BLAKE3:
    BLAKE3: ClassVar[BLAKE3]

    def digest(
        self,
        data: bytes,
        /,
        *,
        digest_size: int | None = None,
        key: bytes | None = None,
        derive_key_context: str | None = None,
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[bytes],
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

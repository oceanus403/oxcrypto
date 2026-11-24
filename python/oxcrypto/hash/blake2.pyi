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
    BLAKE2B: ClassVar[BLAKE2]
    BLAKE2S: ClassVar[BLAKE2]
    BLAKE2BP: ClassVar[BLAKE2]
    BLAKE2SP: ClassVar[BLAKE2]

    def digest(
        self,
        data: bytes,
        /,
        *,
        digest_size: int | None = None,
        key: bytes = b"",
        salt: bytes = b"",
        person: bytes = b"",
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[bytes],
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

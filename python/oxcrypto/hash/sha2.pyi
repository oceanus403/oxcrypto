from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class SHA2:
    SHA224: ClassVar[SHA2]
    SHA256: ClassVar[SHA2]
    SHA384: ClassVar[SHA2]
    SHA512: ClassVar[SHA2]
    SHA512_224: ClassVar[SHA2]
    SHA512_256: ClassVar[SHA2]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

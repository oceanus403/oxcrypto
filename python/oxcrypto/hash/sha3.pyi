from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class SHA3:
    SHA3_224: ClassVar[SHA3]
    SHA3_256: ClassVar[SHA3]
    SHA3_384: ClassVar[SHA3]
    SHA3_512: ClassVar[SHA3]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

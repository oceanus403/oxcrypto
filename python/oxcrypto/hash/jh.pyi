from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class JH:
    JH224: ClassVar[JH]
    JH256: ClassVar[JH]
    JH384: ClassVar[JH]
    JH512: ClassVar[JH]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

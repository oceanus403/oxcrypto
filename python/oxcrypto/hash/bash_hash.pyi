from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class BASH_HASH:
    BASH_HASH256: ClassVar[BASH_HASH]
    BASH_HASH384: ClassVar[BASH_HASH]
    BASH_HASH512: ClassVar[BASH_HASH]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

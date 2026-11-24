from collections.abc import Iterable
from typing import ClassVar, final

from . import XofHasher

@final
class BASH_PRG_HASH:
    BASH_PRG128_1: ClassVar[BASH_PRG_HASH]
    BASH_PRG128_2: ClassVar[BASH_PRG_HASH]
    BASH_PRG192_1: ClassVar[BASH_PRG_HASH]
    BASH_PRG192_2: ClassVar[BASH_PRG_HASH]
    BASH_PRG256_1: ClassVar[BASH_PRG_HASH]
    BASH_PRG256_2: ClassVar[BASH_PRG_HASH]

    def digest(self, data: bytes, /, length: int, *, header: bytes = b"") -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[bytes], /, length: int, *, header: bytes = b""
    ) -> bytes: ...
    def new(self, *, header: bytes = b"") -> XofHasher: ...

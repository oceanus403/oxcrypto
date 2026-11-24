from collections.abc import Iterable
from typing import ClassVar, final

@final
class SHA1:
    """Cryptographically broken. Available for legacy compatibility."""

    SHA1: ClassVar[SHA1]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

from collections.abc import Iterable
from typing import ClassVar, final

@final
class MD4:
    """Cryptographically broken. Available for legacy compatibility."""

    MD4: ClassVar[MD4]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

from collections.abc import Iterable
from typing import ClassVar, final

@final
class MD5:
    """Cryptographically broken. Available for legacy compatibility."""

    MD5: ClassVar[MD5]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

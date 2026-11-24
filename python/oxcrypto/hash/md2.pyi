from collections.abc import Iterable
from typing import ClassVar, final

@final
class MD2:
    """Cryptographically broken. Available for legacy compatibility."""

    MD2: ClassVar[MD2]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

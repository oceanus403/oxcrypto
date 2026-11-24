from collections.abc import Iterable
from typing import ClassVar, final

@final
class STREEBOG:
    STREEBOG256: ClassVar[STREEBOG]
    STREEBOG512: ClassVar[STREEBOG]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

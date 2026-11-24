from collections.abc import Iterable
from typing import ClassVar, final

@final
class GOST94:
    GOST94_CRYPTO_PRO: ClassVar[GOST94]
    GOST94_S2015: ClassVar[GOST94]
    GOST94_TEST: ClassVar[GOST94]
    GOST94_UA: ClassVar[GOST94]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

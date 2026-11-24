from collections.abc import Iterable
from typing import ClassVar, final

from . import XofHasher

@final
class SHAKE:
    SHAKE128: ClassVar[SHAKE]
    SHAKE256: ClassVar[SHAKE]

    def digest(self, data: bytes, /, length: int) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /, length: int) -> bytes: ...
    def new(self) -> XofHasher: ...

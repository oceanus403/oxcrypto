from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class GROESTL:
    GROESTL224: ClassVar[GROESTL]
    GROESTL256: ClassVar[GROESTL]
    GROESTL384: ClassVar[GROESTL]
    GROESTL512: ClassVar[GROESTL]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...
    def new(self) -> Hasher: ...

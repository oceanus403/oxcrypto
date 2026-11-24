from collections.abc import Iterable
from typing import ClassVar, final

from oxcrypto.hash import Hasher

@final
class KUPYNA:
    KUPYNA224: ClassVar[KUPYNA]
    KUPYNA256: ClassVar[KUPYNA]
    KUPYNA384: ClassVar[KUPYNA]
    KUPYNA512: ClassVar[KUPYNA]
    KUPYNA: ClassVar[KUPYNA]

    def digest(self, data: bytes, /, *, digest_size: int | None = None) -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[bytes], /, *, digest_size: int | None = None
    ) -> bytes: ...
    def new(self, *, digest_size: int | None = None) -> Hasher: ...

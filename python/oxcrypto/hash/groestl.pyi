from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from oxcrypto.hash import Hasher

@final
class GROESTL:
    GROESTL224: ClassVar[GROESTL]
    GROESTL256: ClassVar[GROESTL]
    GROESTL384: ClassVar[GROESTL]
    GROESTL512: ClassVar[GROESTL]
    GROESTL: ClassVar[GROESTL]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def name(self) -> str: ...
    @property
    def digest_size(self) -> int: ...
    @property
    def block_size(self) -> int: ...
    def digest(self, data: Buffer, /, *, digest_size: int | None = None) -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[Buffer], /, *, digest_size: int | None = None
    ) -> bytes: ...
    def new(self, *, digest_size: int | None = None) -> Hasher: ...

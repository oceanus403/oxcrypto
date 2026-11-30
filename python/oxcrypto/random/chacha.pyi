import builtins
from collections.abc import Buffer
from typing import ClassVar, Never, Self, final

@final
class ChaChaRNG:
    def __new__(cls, _: Never, /) -> Self: ...
    def bytes(self, n: int, /) -> builtins.bytes: ...
    def fill(self, buffer: Buffer, /) -> None: ...

@final
class CHACHA:
    CHACHA8: ClassVar[CHACHA]
    CHACHA12: ClassVar[CHACHA]
    CHACHA20: ClassVar[CHACHA]

    def __new__(cls, _: Never, /) -> Self: ...
    def new(self, seed: bytes, /, *, stream: int = 0) -> ChaChaRNG: ...

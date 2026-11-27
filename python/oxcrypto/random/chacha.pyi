import builtins
from typing import ClassVar, final

from typing_extensions import Buffer

@final
class ChaChaRng:
    def bytes(self, n: int, /) -> builtins.bytes: ...
    def fill(self, buffer: Buffer, /) -> None: ...

@final
class CHACHA:
    CHACHA8: ClassVar[CHACHA]
    CHACHA12: ClassVar[CHACHA]
    CHACHA20: ClassVar[CHACHA]

    def new(self, seed: bytes, /, *, stream: int = 0) -> ChaChaRng: ...

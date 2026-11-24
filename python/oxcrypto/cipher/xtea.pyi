from typing import ClassVar, final

@final
class XTEA:
    XTEA: ClassVar[XTEA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

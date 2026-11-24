from typing import ClassVar, final

@final
class BELT_BLOCK:
    BELT_BLOCK: ClassVar[BELT_BLOCK]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

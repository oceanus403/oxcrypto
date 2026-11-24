from typing import ClassVar, final

@final
class SERPENT:
    SERPENT: ClassVar[SERPENT]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

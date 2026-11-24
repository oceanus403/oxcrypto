from typing import ClassVar, final

@final
class CAST6:
    CAST6: ClassVar[CAST6]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

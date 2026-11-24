from typing import ClassVar, final

@final
class RC2:
    RC2: ClassVar[RC2]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

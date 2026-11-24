from typing import ClassVar, final

@final
class GIFT:
    GIFT128: ClassVar[GIFT]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

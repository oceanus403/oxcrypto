from typing import ClassVar, final

@final
class AES:
    AES128: ClassVar[AES]
    AES192: ClassVar[AES]
    AES256: ClassVar[AES]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

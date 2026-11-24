from typing import ClassVar, final

@final
class SM4:
    SM4: ClassVar[SM4]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

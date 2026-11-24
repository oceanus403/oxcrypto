from typing import ClassVar, final

@final
class RC6:
    RC6_8_12_4: ClassVar[RC6]
    RC6_16_16_8: ClassVar[RC6]
    RC6_32_20_16: ClassVar[RC6]
    RC6_64_24_24: ClassVar[RC6]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

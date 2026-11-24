from typing import ClassVar, final

@final
class SPECK:
    SPECK32_64: ClassVar[SPECK]
    SPECK48_72: ClassVar[SPECK]
    SPECK48_96: ClassVar[SPECK]
    SPECK64_96: ClassVar[SPECK]
    SPECK64_128: ClassVar[SPECK]
    SPECK96_96: ClassVar[SPECK]
    SPECK96_144: ClassVar[SPECK]
    SPECK128_128: ClassVar[SPECK]
    SPECK128_192: ClassVar[SPECK]
    SPECK128_256: ClassVar[SPECK]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

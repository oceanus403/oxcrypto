from typing import ClassVar, final

@final
class MAGMA:
    MAGMA: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_A: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_B: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_C: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_D: ClassVar[MAGMA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

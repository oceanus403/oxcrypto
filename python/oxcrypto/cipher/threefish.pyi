from typing import ClassVar, final

@final
class THREEFISH:
    THREEFISH256: ClassVar[THREEFISH]
    THREEFISH512: ClassVar[THREEFISH]
    THREEFISH1024: ClassVar[THREEFISH]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

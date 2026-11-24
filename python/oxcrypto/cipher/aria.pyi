from typing import ClassVar, final

@final
class ARIA:
    ARIA128: ClassVar[ARIA]
    ARIA192: ClassVar[ARIA]
    ARIA256: ClassVar[ARIA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

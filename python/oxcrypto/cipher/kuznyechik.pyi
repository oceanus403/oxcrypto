from typing import ClassVar, final

@final
class KUZNYECHIK:
    KUZNYECHIK: ClassVar[KUZNYECHIK]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

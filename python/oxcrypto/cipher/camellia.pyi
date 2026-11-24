from typing import ClassVar, final

@final
class CAMELLIA:
    CAMELLIA128: ClassVar[CAMELLIA]
    CAMELLIA192: ClassVar[CAMELLIA]
    CAMELLIA256: ClassVar[CAMELLIA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate_key(self) -> bytes: ...

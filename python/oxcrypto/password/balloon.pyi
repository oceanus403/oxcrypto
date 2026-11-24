from typing import ClassVar, final

@final
class BALLOON:
    BALLOON: ClassVar[BALLOON]
    BALLOON_M: ClassVar[BALLOON]

    def hash(self, password: bytes) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self,
        password: bytes,
        *,
        salt: bytes,
        space_cost: int,
        time_cost: int,
        parallelism: int,
    ) -> bytes: ...

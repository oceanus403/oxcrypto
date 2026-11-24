from typing import ClassVar, Literal, final

@final
class SCRYPT:
    SCRYPT: ClassVar[SCRYPT]

    def hash(
        self,
        password: bytes,
        *,
        log_n: int = 17,
        r: int = 8,
        p: int = 1,
        format: Literal["phc", "mcf"] = "phc",
    ) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self, password: bytes, *, salt: bytes, log_n: int, r: int, p: int, length: int
    ) -> bytes: ...

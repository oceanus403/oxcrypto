from typing import ClassVar, final

@final
class SCRYPT:
    SCRYPT: ClassVar[SCRYPT]

    def hash(self, password: bytes) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self, password: bytes, *, salt: bytes, log_n: int, r: int, p: int, length: int
    ) -> bytes: ...

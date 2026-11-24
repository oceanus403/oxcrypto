from typing import ClassVar, final

@final
class PBKDF2:
    PBKDF2_SHA256: ClassVar[PBKDF2]
    PBKDF2_SHA512: ClassVar[PBKDF2]

    def hash(self, password: bytes) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self, password: bytes, *, salt: bytes, rounds: int, length: int
    ) -> bytes: ...

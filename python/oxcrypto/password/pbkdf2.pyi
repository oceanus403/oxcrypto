from typing import ClassVar, final

@final
class PBKDF2:
    PBKDF2_SHA1: ClassVar[PBKDF2]
    PBKDF2_SHA224: ClassVar[PBKDF2]
    PBKDF2_SHA256: ClassVar[PBKDF2]
    PBKDF2_SHA384: ClassVar[PBKDF2]
    PBKDF2_SHA512: ClassVar[PBKDF2]
    PBKDF2_SHA512_224: ClassVar[PBKDF2]
    PBKDF2_SHA512_256: ClassVar[PBKDF2]
    PBKDF2_SHA3_224: ClassVar[PBKDF2]
    PBKDF2_SHA3_256: ClassVar[PBKDF2]
    PBKDF2_SHA3_384: ClassVar[PBKDF2]
    PBKDF2_SHA3_512: ClassVar[PBKDF2]

    def hash(self, password: bytes, *, rounds: int | None = None) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self, password: bytes, *, salt: bytes, rounds: int, length: int
    ) -> bytes: ...

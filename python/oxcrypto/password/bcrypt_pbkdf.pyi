from typing import ClassVar, final

@final
class BCRYPT_PBKDF:
    BCRYPT_PBKDF: ClassVar[BCRYPT_PBKDF]

    def derive(
        self, password: bytes, *, salt: bytes, rounds: int, length: int
    ) -> bytes: ...

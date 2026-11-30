from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class BCRYPT_PBKDF:
    BCRYPT_PBKDF: ClassVar[BCRYPT_PBKDF]

    def __new__(cls, _: Never, /) -> Self: ...
    def derive(
        self, password: bytes, /, *, salt: bytes, rounds: int, length: int
    ) -> bytes: ...
    def derive_secret(
        self, password: bytes, /, *, salt: bytes, rounds: int, length: int
    ) -> SecretBytes: ...

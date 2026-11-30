from typing import ClassVar, Literal, Never, Self, final

from oxcrypto import SecretBytes

@final
class SCRYPT:
    SCRYPT: ClassVar[SCRYPT]

    def __new__(cls, _: Never, /) -> Self: ...
    def hash(
        self,
        password: bytes,
        /,
        *,
        log_n: int = 17,
        r: int = 8,
        p: int = 1,
        format: Literal["phc", "mcf"] = "phc",
    ) -> str: ...
    def verify(self, password: bytes, encoded: str, /) -> bool: ...
    def derive(
        self,
        password: bytes,
        /,
        *,
        salt: bytes,
        log_n: int,
        r: int,
        p: int,
        length: int,
    ) -> bytes: ...
    def derive_secret(
        self,
        password: bytes,
        /,
        *,
        salt: bytes,
        log_n: int,
        r: int,
        p: int,
        length: int,
    ) -> SecretBytes: ...

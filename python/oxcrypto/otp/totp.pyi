from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class TOTP:
    SHA1: ClassVar[TOTP]
    SHA256: ClassVar[TOTP]
    SHA512: ClassVar[TOTP]

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(
        self,
        secret: bytes | SecretBytes,
        /,
        *,
        time: int | None = None,
        digits: int = 6,
        period: int = 30,
    ) -> str: ...
    def verify(
        self,
        token: str,
        secret: bytes | SecretBytes,
        /,
        *,
        time: int | None = None,
        digits: int = 6,
        period: int = 30,
        skew: int = 1,
    ) -> bool: ...
    def match(
        self,
        token: str,
        secret: bytes | SecretBytes,
        /,
        *,
        time: int | None = None,
        digits: int = 6,
        period: int = 30,
        skew: int = 1,
    ) -> int | None: ...

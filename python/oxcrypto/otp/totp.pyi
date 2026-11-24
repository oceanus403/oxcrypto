from typing import ClassVar, final

@final
class TOTP:
    SHA1: ClassVar[TOTP]
    SHA256: ClassVar[TOTP]
    SHA512: ClassVar[TOTP]

    def generate(
        self,
        secret: bytes,
        /,
        *,
        time: int | None = None,
        digits: int = 6,
        period: int = 30,
    ) -> str: ...
    def verify(
        self,
        secret: bytes,
        token: str,
        /,
        *,
        time: int | None = None,
        digits: int = 6,
        period: int = 30,
        skew: int = 1,
    ) -> bool: ...
    def match(
        self,
        secret: bytes,
        token: str,
        /,
        *,
        time: int | None = None,
        digits: int = 6,
        period: int = 30,
        skew: int = 1,
    ) -> int | None: ...

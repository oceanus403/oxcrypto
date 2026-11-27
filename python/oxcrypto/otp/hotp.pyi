from typing import ClassVar, final

@final
class HOTP:
    SHA1: ClassVar[HOTP]
    SHA256: ClassVar[HOTP]
    SHA512: ClassVar[HOTP]

    def generate(self, secret: bytes, /, *, counter: int, digits: int = 6) -> str: ...
    def verify(
        self,
        token: str,
        secret: bytes,
        /,
        *,
        counter: int,
        digits: int = 6,
        window: int = 0,
    ) -> bool: ...
    def match(
        self,
        token: str,
        secret: bytes,
        /,
        *,
        counter: int,
        digits: int = 6,
        window: int = 0,
    ) -> int | None: ...

from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class HOTP:
    SHA1: ClassVar[HOTP]
    SHA256: ClassVar[HOTP]
    SHA512: ClassVar[HOTP]

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(
        self, secret: bytes | SecretBytes, /, *, counter: int, digits: int = 6
    ) -> str: ...
    def verify(
        self,
        token: str,
        secret: bytes | SecretBytes,
        /,
        *,
        counter: int,
        digits: int = 6,
        window: int = 0,
    ) -> bool: ...
    def match(
        self,
        token: str,
        secret: bytes | SecretBytes,
        /,
        *,
        counter: int,
        digits: int = 6,
        window: int = 0,
    ) -> int | None: ...

from typing import ClassVar, Never, Self, final

@final
class BASE64:
    STANDARD: ClassVar[BASE64]
    STANDARD_UNPADDED: ClassVar[BASE64]
    URL_SAFE: ClassVar[BASE64]
    URL_SAFE_UNPADDED: ClassVar[BASE64]
    BCRYPT: ClassVar[BASE64]
    SHA_CRYPT: ClassVar[BASE64]
    CRYPT: ClassVar[BASE64]
    PBKDF2: ClassVar[BASE64]

    def __new__(cls, _: Never, /) -> Self: ...
    def encode(self, data: bytes, /) -> bytes: ...
    def decode(self, data: bytes, /) -> bytes: ...

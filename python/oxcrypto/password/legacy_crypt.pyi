from typing import ClassVar, Never, Self, final

@final
class LEGACY_CRYPT:
    MD5_CRYPT: ClassVar[LEGACY_CRYPT]
    DES_CRYPT: ClassVar[LEGACY_CRYPT]
    BSDI_CRYPT: ClassVar[LEGACY_CRYPT]

    def __new__(cls, _: Never, /) -> Self: ...
    def verify(self, password: bytes, encoded: str, /) -> bool: ...

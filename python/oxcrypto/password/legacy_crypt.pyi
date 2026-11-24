from typing import ClassVar, final

@final
class LEGACY_CRYPT:
    MD5_CRYPT: ClassVar[LEGACY_CRYPT]
    DES_CRYPT: ClassVar[LEGACY_CRYPT]
    BSDI_CRYPT: ClassVar[LEGACY_CRYPT]

    def verify(self, password: bytes, encoded: str) -> bool: ...

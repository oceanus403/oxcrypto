from typing import ClassVar, final

@final
class SHA_CRYPT:
    SHA256_CRYPT: ClassVar[SHA_CRYPT]
    SHA512_CRYPT: ClassVar[SHA_CRYPT]

    def hash(self, password: bytes, *, rounds: int = 5000) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...

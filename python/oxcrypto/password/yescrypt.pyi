from typing import ClassVar, final

@final
class YESCRYPT:
    YESCRYPT: ClassVar[YESCRYPT]

    def hash(self, password: bytes) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self, password: bytes, *, salt: bytes, n: int, r: int, p: int, length: int
    ) -> bytes: ...

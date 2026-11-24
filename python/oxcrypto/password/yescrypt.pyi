from typing import ClassVar, Literal, final

@final
class YESCRYPT:
    YESCRYPT: ClassVar[YESCRYPT]

    def hash(
        self,
        password: bytes,
        *,
        n: int = 4096,
        r: int = 32,
        p: int = 1,
        mode: Literal["classic", "worm", "rw"] = "rw",
    ) -> str: ...
    def verify(self, password: bytes, encoded: str) -> bool: ...
    def derive(
        self,
        password: bytes,
        *,
        salt: bytes,
        n: int,
        r: int,
        p: int,
        length: int,
        mode: Literal["classic", "worm", "rw"] = "rw",
    ) -> bytes: ...

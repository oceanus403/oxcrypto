from typing import ClassVar, final

@final
class FELDMAN:
    P256: ClassVar[FELDMAN]
    SECP256K1: ClassVar[FELDMAN]

    def split(
        self, secret: bytes, /, *, threshold: int, shares: int
    ) -> tuple[list[bytes], list[bytes]]: ...
    def verify(self, share: bytes, verifiers: list[bytes], /) -> bool: ...
    def combine(self, shares: list[bytes], /) -> bytes: ...

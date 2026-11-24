from typing import ClassVar, final

@final
class PEDERSEN:
    P256: ClassVar[PEDERSEN]
    SECP256K1: ClassVar[PEDERSEN]

    def split(
        self, secret: bytes, /, *, threshold: int, shares: int
    ) -> tuple[list[bytes], list[bytes], list[bytes]]: ...
    def verify(
        self, share: bytes, blinder_share: bytes, verifiers: list[bytes], /
    ) -> bool: ...
    def combine(self, shares: list[bytes], /) -> bytes: ...

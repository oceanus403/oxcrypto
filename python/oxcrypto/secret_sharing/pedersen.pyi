from collections.abc import Sequence
from typing import ClassVar, Never, Self, final

@final
class PEDERSEN:
    P256: ClassVar[PEDERSEN]
    SECP256K1: ClassVar[PEDERSEN]

    def __new__(cls, _: Never, /) -> Self: ...
    def split(
        self, secret: bytes, /, *, threshold: int, shares: int
    ) -> tuple[list[bytes], list[bytes], list[bytes]]: ...
    def verify(
        self, share: bytes, blinder_share: bytes, verifiers: Sequence[bytes], /
    ) -> bool: ...
    def combine(self, shares: Sequence[bytes], /) -> bytes: ...

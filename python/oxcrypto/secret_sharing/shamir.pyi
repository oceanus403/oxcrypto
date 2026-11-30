from collections.abc import Sequence
from typing import ClassVar, Never, Self, final

@final
class SHAMIR:
    GF256: ClassVar[SHAMIR]

    def __new__(cls, _: Never, /) -> Self: ...
    def split(
        self, secret: bytes, /, *, threshold: int, shares: int
    ) -> list[bytes]: ...
    def combine(self, shares: Sequence[bytes], /) -> bytes: ...

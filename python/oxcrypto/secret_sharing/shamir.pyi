from typing import ClassVar, final

@final
class SHAMIR:
    GF256: ClassVar[SHAMIR]

    def split(
        self, secret: bytes, /, *, threshold: int, shares: int
    ) -> list[bytes]: ...
    def combine(self, shares: list[bytes], /) -> bytes: ...

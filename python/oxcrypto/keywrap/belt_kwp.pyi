from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class BELT_KWP:
    BELT_KWP: ClassVar[BELT_KWP]

    def __new__(cls, _: Never, /) -> Self: ...
    def wrap(
        self,
        kek: bytes | SecretBytes,
        key: bytes | SecretBytes,
        /,
        *,
        header: bytes = ...,
    ) -> bytes: ...
    def unwrap(
        self, kek: bytes | SecretBytes, wrapped: bytes, /, *, header: bytes = ...
    ) -> bytes: ...
    def unwrap_secret(
        self, kek: bytes | SecretBytes, wrapped: bytes, /, *, header: bytes = ...
    ) -> SecretBytes: ...

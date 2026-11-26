from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class BELT_KWP:
    BELT_KWP: ClassVar[BELT_KWP]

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

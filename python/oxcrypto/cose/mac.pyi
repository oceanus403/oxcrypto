from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class COSE_MAC:
    HMAC_256_64: ClassVar[COSE_MAC]
    HMAC_256_256: ClassVar[COSE_MAC]
    HMAC_384_384: ClassVar[COSE_MAC]
    HMAC_512_512: ClassVar[COSE_MAC]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def value(self) -> int: ...
    def mac0(
        self,
        payload: bytes,
        key: bytes | SecretBytes,
        /,
        *,
        associated_data: bytes = b"",
        kid: bytes | None = None,
    ) -> bytes: ...
    def verify0(
        self,
        message: bytes,
        key: bytes | SecretBytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bool: ...
    def decode0(
        self,
        message: bytes,
        key: bytes | SecretBytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...

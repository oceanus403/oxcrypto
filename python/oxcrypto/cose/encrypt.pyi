from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class COSE_ENC:
    A128GCM: ClassVar[COSE_ENC]
    A192GCM: ClassVar[COSE_ENC]
    A256GCM: ClassVar[COSE_ENC]
    CHACHA20_POLY1305: ClassVar[COSE_ENC]

    @property
    def value(self) -> int: ...
    def encrypt0(
        self,
        plaintext: bytes,
        key: bytes | SecretBytes,
        /,
        *,
        associated_data: bytes = b"",
        kid: bytes | None = None,
    ) -> bytes: ...
    def decrypt0(
        self,
        message: bytes,
        key: bytes | SecretBytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...

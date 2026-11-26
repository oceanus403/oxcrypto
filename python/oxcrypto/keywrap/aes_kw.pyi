from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class AES_KW:
    KW_AES128: ClassVar[AES_KW]
    KW_AES192: ClassVar[AES_KW]
    KW_AES256: ClassVar[AES_KW]
    KWP_AES128: ClassVar[AES_KW]
    KWP_AES192: ClassVar[AES_KW]
    KWP_AES256: ClassVar[AES_KW]

    def wrap(self, kek: bytes | SecretBytes, key: bytes | SecretBytes, /) -> bytes: ...
    def unwrap(self, kek: bytes | SecretBytes, wrapped: bytes, /) -> bytes: ...
    def unwrap_secret(
        self, kek: bytes | SecretBytes, wrapped: bytes, /
    ) -> SecretBytes: ...

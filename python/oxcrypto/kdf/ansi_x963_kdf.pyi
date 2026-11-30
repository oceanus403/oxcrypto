from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class ANSI_X963_KDF:
    SHA1: ClassVar[ANSI_X963_KDF]
    SHA224: ClassVar[ANSI_X963_KDF]
    SHA256: ClassVar[ANSI_X963_KDF]
    SHA384: ClassVar[ANSI_X963_KDF]
    SHA3_224: ClassVar[ANSI_X963_KDF]
    SHA3_256: ClassVar[ANSI_X963_KDF]
    SHA3_384: ClassVar[ANSI_X963_KDF]
    SHA3_512: ClassVar[ANSI_X963_KDF]
    SHA512: ClassVar[ANSI_X963_KDF]
    SHA512_224: ClassVar[ANSI_X963_KDF]
    SHA512_256: ClassVar[ANSI_X963_KDF]

    def __new__(cls, _: Never, /) -> Self: ...
    def derive(self, secret: bytes, /, *, info: bytes = b"", length: int) -> bytes: ...
    def derive_secret(
        self, secret: SecretBytes, /, *, info: bytes = b"", length: int
    ) -> SecretBytes: ...

from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class ONE_STEP_KDF:
    SHA1: ClassVar[ONE_STEP_KDF]
    SHA224: ClassVar[ONE_STEP_KDF]
    SHA256: ClassVar[ONE_STEP_KDF]
    SHA384: ClassVar[ONE_STEP_KDF]
    SHA3_224: ClassVar[ONE_STEP_KDF]
    SHA3_256: ClassVar[ONE_STEP_KDF]
    SHA3_384: ClassVar[ONE_STEP_KDF]
    SHA3_512: ClassVar[ONE_STEP_KDF]
    SHA512: ClassVar[ONE_STEP_KDF]
    SHA512_224: ClassVar[ONE_STEP_KDF]
    SHA512_256: ClassVar[ONE_STEP_KDF]

    def __new__(cls, _: Never, /) -> Self: ...
    def derive(self, secret: bytes, /, *, info: bytes = b"", length: int) -> bytes: ...
    def derive_secret(
        self, secret: SecretBytes, /, *, info: bytes = b"", length: int
    ) -> SecretBytes: ...

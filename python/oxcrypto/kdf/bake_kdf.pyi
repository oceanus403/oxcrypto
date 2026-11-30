from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class BAKE_KDF:
    BAKE_KDF: ClassVar[BAKE_KDF]

    def __new__(cls, _: Never, /) -> Self: ...
    def derive(
        self, secret: bytes, /, *, info: bytes = b"", number: int = 0
    ) -> bytes: ...
    def derive_secret(
        self, secret: SecretBytes, /, *, info: bytes = b"", number: int = 0
    ) -> SecretBytes: ...

@final
class BELT_KEYREP:
    BELT_KEYREP: ClassVar[BELT_KEYREP]

    def __new__(cls, _: Never, /) -> Self: ...
    def derive(
        self, secret: bytes, /, *, level: bytes, header: bytes, length: int
    ) -> bytes: ...
    def derive_secret(
        self, secret: SecretBytes, /, *, level: bytes, header: bytes, length: int
    ) -> SecretBytes: ...

from typing import ClassVar, Literal, final

from oxcrypto import SecretBytes

from .stream import StreamDecryptor, StreamEncryptor

@final
class BELT_DWP:
    BELT_DWP: ClassVar[BELT_DWP]

    def generate(self) -> BeltDwpKey: ...
    def from_bytes(self, key: bytes, /) -> BeltDwpKey: ...
    def from_secret(self, key: SecretBytes, /) -> BeltDwpKey: ...
    def encrypt(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        plaintext: bytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...
    def decrypt(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        ciphertext: bytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...
    def encrypt_detached(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        plaintext: bytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> tuple[bytes, bytes]: ...
    def decrypt_detached(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        ciphertext: bytes,
        tag: bytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...

@final
class BeltDwpKey:
    @property
    def algorithm(self) -> BELT_DWP: ...
    def to_bytes(self) -> bytes: ...
    def encrypt(
        self, nonce: bytes, plaintext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def decrypt(
        self, nonce: bytes, ciphertext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def encrypt_detached(
        self, nonce: bytes, plaintext: bytes, /, *, associated_data: bytes = b""
    ) -> tuple[bytes, bytes]: ...
    def decrypt_detached(
        self,
        nonce: bytes,
        ciphertext: bytes,
        tag: bytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...
    def encryptor(
        self, nonce: bytes, /, *, counter: Literal["be32", "le31"] = "be32"
    ) -> StreamEncryptor: ...
    def decryptor(
        self, nonce: bytes, /, *, counter: Literal["be32", "le31"] = "be32"
    ) -> StreamDecryptor: ...

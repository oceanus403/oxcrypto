from typing import ClassVar, Literal, final

from oxcrypto import SecretBytes

from .stream import StreamDecryptor, StreamEncryptor

@final
class AES_GCM:
    AES128: ClassVar[AES_GCM]
    AES192: ClassVar[AES_GCM]
    AES256: ClassVar[AES_GCM]

    def generate(self) -> AesGcmKey: ...
    def from_bytes(self, key: bytes, /) -> AesGcmKey: ...
    def from_secret(self, key: SecretBytes, /) -> AesGcmKey: ...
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
class AesGcmKey:
    @property
    def algorithm(self) -> AES_GCM: ...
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

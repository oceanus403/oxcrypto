from typing import ClassVar, Literal, final

from oxcrypto import SecretBytes

from .stream import StreamDecryptor, StreamEncryptor

@final
class CHACHA20_POLY1305:
    CHACHA20: ClassVar[CHACHA20_POLY1305]
    XCHACHA20: ClassVar[CHACHA20_POLY1305]
    CHACHA8: ClassVar[CHACHA20_POLY1305]
    CHACHA12: ClassVar[CHACHA20_POLY1305]
    XCHACHA8: ClassVar[CHACHA20_POLY1305]
    XCHACHA12: ClassVar[CHACHA20_POLY1305]

    def generate(self) -> ChaCha20Poly1305Key: ...
    def from_bytes(self, key: bytes, /) -> ChaCha20Poly1305Key: ...
    def from_secret(self, key: SecretBytes, /) -> ChaCha20Poly1305Key: ...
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
class ChaCha20Poly1305Key:
    @property
    def algorithm(self) -> CHACHA20_POLY1305: ...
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

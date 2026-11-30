from collections.abc import Buffer
from typing import ClassVar, Literal, Never, Self, final, override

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

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(self) -> ChaCha20Poly1305Key: ...
    def from_bytes(self, key: bytes, /) -> ChaCha20Poly1305Key: ...
    def from_secret(self, key: SecretBytes, /) -> ChaCha20Poly1305Key: ...
    def encrypt(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        plaintext: Buffer,
        /,
        *,
        associated_data: Buffer = b"",
    ) -> bytes: ...
    def decrypt(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        ciphertext: Buffer,
        /,
        *,
        associated_data: Buffer = b"",
    ) -> bytes: ...
    def encrypt_detached(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        plaintext: Buffer,
        /,
        *,
        associated_data: Buffer = b"",
    ) -> tuple[bytes, bytes]: ...
    def decrypt_detached(
        self,
        key: bytes | SecretBytes,
        nonce: bytes,
        ciphertext: Buffer,
        tag: bytes,
        /,
        *,
        associated_data: Buffer = b"",
    ) -> bytes: ...

@final
class ChaCha20Poly1305Key:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> CHACHA20_POLY1305: ...
    def to_bytes(self) -> bytes: ...
    def encrypt(
        self, nonce: bytes, plaintext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...
    def decrypt(
        self, nonce: bytes, ciphertext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...
    def encrypt_detached(
        self, nonce: bytes, plaintext: Buffer, /, *, associated_data: Buffer = b""
    ) -> tuple[bytes, bytes]: ...
    def decrypt_detached(
        self,
        nonce: bytes,
        ciphertext: Buffer,
        tag: bytes,
        /,
        *,
        associated_data: Buffer = b"",
    ) -> bytes: ...
    def encryptor(
        self, nonce: bytes, /, *, counter: Literal["be32", "le31"] = "be32"
    ) -> StreamEncryptor: ...
    def decryptor(
        self, nonce: bytes, /, *, counter: Literal["be32", "le31"] = "be32"
    ) -> StreamDecryptor: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    __hash__: ClassVar[None]  # type: ignore[assignment]

from collections.abc import Buffer
from typing import ClassVar, Literal, Never, Self, final, override

from oxcrypto import SecretBytes

from .stream import StreamDecryptor, StreamEncryptor

@final
class DEOXYS:
    DEOXYS_I_128: ClassVar[DEOXYS]
    DEOXYS_I_256: ClassVar[DEOXYS]
    DEOXYS_II_128: ClassVar[DEOXYS]
    DEOXYS_II_256: ClassVar[DEOXYS]

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(self) -> DeoxysKey: ...
    def from_bytes(self, key: bytes, /) -> DeoxysKey: ...
    def from_secret(self, key: SecretBytes, /) -> DeoxysKey: ...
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
class DeoxysKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> DEOXYS: ...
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

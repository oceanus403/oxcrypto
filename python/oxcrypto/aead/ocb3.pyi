from typing import ClassVar, Literal, final

from .stream import StreamDecryptor, StreamEncryptor

@final
class AES_OCB3:
    AES128: ClassVar[AES_OCB3]
    AES192: ClassVar[AES_OCB3]
    AES256: ClassVar[AES_OCB3]

    def generate(self, *, tag_length: int = 16) -> AesOcb3Key: ...
    def from_bytes(self, key: bytes, /, *, tag_length: int = 16) -> AesOcb3Key: ...
    def encrypt(
        self,
        key: bytes,
        nonce: bytes,
        data: bytes,
        /,
        *,
        associated_data: bytes = b"",
        tag_length: int = 16,
    ) -> bytes: ...
    def decrypt(
        self,
        key: bytes,
        nonce: bytes,
        data: bytes,
        /,
        *,
        associated_data: bytes = b"",
        tag_length: int = 16,
    ) -> bytes: ...
    def encrypt_detached(
        self,
        key: bytes,
        nonce: bytes,
        data: bytes,
        /,
        *,
        associated_data: bytes = b"",
        tag_length: int = 16,
    ) -> tuple[bytes, bytes]: ...
    def decrypt_detached(
        self,
        key: bytes,
        nonce: bytes,
        data: bytes,
        tag: bytes,
        /,
        *,
        associated_data: bytes = b"",
    ) -> bytes: ...

@final
class AesOcb3Key:
    @property
    def algorithm(self) -> AES_OCB3: ...
    @property
    def tag_length(self) -> int: ...
    def to_bytes(self) -> bytes: ...
    def encrypt(
        self, nonce: bytes, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def decrypt(
        self, nonce: bytes, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def encrypt_detached(
        self, nonce: bytes, data: bytes, /, *, associated_data: bytes = b""
    ) -> tuple[bytes, bytes]: ...
    def decrypt_detached(
        self, nonce: bytes, data: bytes, tag: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def encryptor(
        self, nonce: bytes, /, *, counter: Literal["be32", "le31"] = "be32"
    ) -> StreamEncryptor: ...
    def decryptor(
        self, nonce: bytes, /, *, counter: Literal["be32", "le31"] = "be32"
    ) -> StreamDecryptor: ...

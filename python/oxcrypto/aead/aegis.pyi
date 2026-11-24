from typing import ClassVar, Literal, final

from .stream import StreamDecryptor, StreamEncryptor

@final
class AEGIS:
    AEGIS128L: ClassVar[AEGIS]
    AEGIS128X2: ClassVar[AEGIS]
    AEGIS128X4: ClassVar[AEGIS]
    AEGIS256: ClassVar[AEGIS]
    AEGIS256X2: ClassVar[AEGIS]
    AEGIS256X4: ClassVar[AEGIS]

    def generate(self, *, tag_length: int = 16) -> AegisKey: ...
    def from_bytes(self, key: bytes, /, *, tag_length: int = 16) -> AegisKey: ...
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
class AegisKey:
    @property
    def algorithm(self) -> AEGIS: ...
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

from collections.abc import Buffer
from typing import ClassVar, Never, Self, final, override

from oxcrypto import SecretBytes

@final
class KEM:
    DHKEM_X25519_HKDF_SHA256: ClassVar[KEM]
    DHKEM_P256_HKDF_SHA256: ClassVar[KEM]
    DHKEM_P384_HKDF_SHA384: ClassVar[KEM]
    DHKEM_P521_HKDF_SHA512: ClassVar[KEM]
    ML_KEM_768: ClassVar[KEM]
    ML_KEM_1024: ClassVar[KEM]
    MLKEM768_P256: ClassVar[KEM]
    MLKEM1024_P384: ClassVar[KEM]
    X_WING: ClassVar[KEM]

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(self) -> HPKEPrivateKey: ...
    def derive_key_pair(self, ikm: bytes, /) -> HPKEPrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> HPKEPrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> HPKEPublicKey: ...

@final
class KDF:
    HKDF_SHA256: ClassVar[KDF]
    HKDF_SHA384: ClassVar[KDF]
    HKDF_SHA512: ClassVar[KDF]
    SHAKE128: ClassVar[KDF]
    SHAKE256: ClassVar[KDF]
    TURBOSHAKE128: ClassVar[KDF]
    TURBOSHAKE256: ClassVar[KDF]

    def __new__(cls, _: Never, /) -> Self: ...

@final
class AEAD:
    AES_128_GCM: ClassVar[AEAD]
    AES_256_GCM: ClassVar[AEAD]
    CHACHA20_POLY1305: ClassVar[AEAD]
    EXPORT_ONLY: ClassVar[AEAD]

    def __new__(cls, _: Never, /) -> Self: ...

@final
class HPKEPrivateKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> KEM: ...
    def public_key(self) -> HPKEPublicKey: ...
    def to_bytes(self) -> bytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    __hash__: ClassVar[None]  # type: ignore[assignment]

@final
class HPKEPublicKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> KEM: ...
    def to_bytes(self) -> bytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    @override
    def __hash__(self) -> int: ...

@final
class SenderContext:
    def __new__(cls, _: Never, /) -> Self: ...
    def encrypt(
        self, plaintext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...
    def export(self, exporter_context: bytes, length: int, /) -> bytes: ...
    def export_secret(self, exporter_context: bytes, length: int, /) -> SecretBytes: ...

@final
class ReceiverContext:
    def __new__(cls, _: Never, /) -> Self: ...
    def decrypt(
        self, ciphertext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...
    def export(self, exporter_context: bytes, length: int, /) -> bytes: ...
    def export_secret(self, exporter_context: bytes, length: int, /) -> SecretBytes: ...

@final
class CipherSuite:
    def __init__(self, kem: KEM, kdf: KDF, aead: AEAD, /) -> None: ...
    @property
    def kem(self) -> KEM: ...
    @property
    def kdf(self) -> KDF: ...
    @property
    def aead(self) -> AEAD: ...
    def setup_sender(
        self,
        public_key: HPKEPublicKey,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HPKEPrivateKey | None = None,
    ) -> tuple[bytes, SenderContext]: ...
    def setup_receiver(
        self,
        private_key: HPKEPrivateKey,
        enc: bytes,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HPKEPublicKey | None = None,
    ) -> ReceiverContext: ...
    def encrypt(
        self,
        public_key: HPKEPublicKey,
        plaintext: Buffer,
        /,
        *,
        info: bytes = b"",
        associated_data: Buffer = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HPKEPrivateKey | None = None,
    ) -> tuple[bytes, bytes]: ...
    def decrypt(
        self,
        private_key: HPKEPrivateKey,
        enc: bytes,
        ciphertext: Buffer,
        /,
        *,
        info: bytes = b"",
        associated_data: Buffer = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HPKEPublicKey | None = None,
    ) -> bytes: ...
    def send_export(
        self,
        public_key: HPKEPublicKey,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HPKEPrivateKey | None = None,
    ) -> tuple[bytes, bytes]: ...
    def receive_export(
        self,
        private_key: HPKEPrivateKey,
        enc: bytes,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HPKEPublicKey | None = None,
    ) -> bytes: ...
    def send_export_secret(
        self,
        public_key: HPKEPublicKey,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HPKEPrivateKey | None = None,
    ) -> tuple[bytes, SecretBytes]: ...
    def receive_export_secret(
        self,
        private_key: HPKEPrivateKey,
        enc: bytes,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HPKEPublicKey | None = None,
    ) -> SecretBytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    @override
    def __hash__(self) -> int: ...

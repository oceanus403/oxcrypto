from typing import ClassVar, final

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

    def generate(self) -> HpkePrivateKey: ...
    def derive_key_pair(self, ikm: bytes, /) -> HpkePrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> HpkePrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> HpkePublicKey: ...

@final
class KDF:
    HKDF_SHA256: ClassVar[KDF]
    HKDF_SHA384: ClassVar[KDF]
    HKDF_SHA512: ClassVar[KDF]
    SHAKE128: ClassVar[KDF]
    SHAKE256: ClassVar[KDF]
    TURBOSHAKE128: ClassVar[KDF]
    TURBOSHAKE256: ClassVar[KDF]

@final
class AEAD:
    AES_128_GCM: ClassVar[AEAD]
    AES_256_GCM: ClassVar[AEAD]
    CHACHA20_POLY1305: ClassVar[AEAD]
    EXPORT_ONLY: ClassVar[AEAD]

@final
class HpkePrivateKey:
    @property
    def kem(self) -> KEM: ...
    def public_key(self) -> HpkePublicKey: ...
    def to_bytes(self) -> bytes: ...

@final
class HpkePublicKey:
    @property
    def kem(self) -> KEM: ...
    def to_bytes(self) -> bytes: ...

@final
class SenderContext:
    def encrypt(
        self, plaintext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def export(self, exporter_context: bytes, length: int, /) -> bytes: ...
    def export_secret(self, exporter_context: bytes, length: int, /) -> SecretBytes: ...

@final
class ReceiverContext:
    def decrypt(
        self, ciphertext: bytes, /, *, associated_data: bytes = b""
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
        public_key: HpkePublicKey,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HpkePrivateKey | None = None,
    ) -> tuple[bytes, SenderContext]: ...
    def setup_receiver(
        self,
        private_key: HpkePrivateKey,
        enc: bytes,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HpkePublicKey | None = None,
    ) -> ReceiverContext: ...
    def encrypt(
        self,
        public_key: HpkePublicKey,
        plaintext: bytes,
        /,
        *,
        info: bytes = b"",
        associated_data: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HpkePrivateKey | None = None,
    ) -> tuple[bytes, bytes]: ...
    def decrypt(
        self,
        private_key: HpkePrivateKey,
        enc: bytes,
        ciphertext: bytes,
        /,
        *,
        info: bytes = b"",
        associated_data: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HpkePublicKey | None = None,
    ) -> bytes: ...
    def send_export(
        self,
        public_key: HpkePublicKey,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HpkePrivateKey | None = None,
    ) -> tuple[bytes, bytes]: ...
    def receive_export(
        self,
        private_key: HpkePrivateKey,
        enc: bytes,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HpkePublicKey | None = None,
    ) -> bytes: ...
    def send_export_secret(
        self,
        public_key: HpkePublicKey,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_key: HpkePrivateKey | None = None,
    ) -> tuple[bytes, SecretBytes]: ...
    def receive_export_secret(
        self,
        private_key: HpkePrivateKey,
        enc: bytes,
        exporter_context: bytes,
        length: int,
        /,
        *,
        info: bytes = b"",
        psk: bytes | SecretBytes | None = None,
        psk_id: bytes | None = None,
        sender_public_key: HpkePublicKey | None = None,
    ) -> SecretBytes: ...

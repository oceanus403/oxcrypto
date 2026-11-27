from typing import ClassVar, final

@final
class CryptoBoxPrivateKey:
    def public_key(self) -> CryptoBoxPublicKey: ...
    def to_bytes(self) -> bytes: ...

@final
class CryptoBoxPublicKey:
    def to_bytes(self) -> bytes: ...

@final
class CRYPTO_BOX:
    XSALSA20POLY1305: ClassVar[CRYPTO_BOX]
    XCHACHA20POLY1305: ClassVar[CRYPTO_BOX]

    def generate(self) -> CryptoBoxPrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> CryptoBoxPrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> CryptoBoxPublicKey: ...
    def encrypt(
        self,
        private_key: CryptoBoxPrivateKey,
        public_key: CryptoBoxPublicKey,
        nonce: bytes,
        plaintext: bytes,
        /,
    ) -> bytes: ...
    def decrypt(
        self,
        private_key: CryptoBoxPrivateKey,
        public_key: CryptoBoxPublicKey,
        nonce: bytes,
        ciphertext: bytes,
        /,
    ) -> bytes: ...
    def encrypt_sealed(
        self, public_key: CryptoBoxPublicKey, plaintext: bytes, /
    ) -> bytes: ...
    def decrypt_sealed(
        self, private_key: CryptoBoxPrivateKey, ciphertext: bytes, /
    ) -> bytes: ...

from typing import ClassVar, Literal, final

from oxcrypto.signature.rsa import RSAPrivateKey, RSAPublicKey

__all__ = ["RSA", "RSAPrivateKey", "RSAPublicKey"]

@final
class RSA:
    OAEP_SHA1: ClassVar[RSA]
    OAEP_SHA224: ClassVar[RSA]
    OAEP_SHA256: ClassVar[RSA]
    OAEP_SHA384: ClassVar[RSA]
    OAEP_SHA512: ClassVar[RSA]
    OAEP_SHA512_224: ClassVar[RSA]
    OAEP_SHA512_256: ClassVar[RSA]
    OAEP_SHA3_224: ClassVar[RSA]
    OAEP_SHA3_256: ClassVar[RSA]
    OAEP_SHA3_384: ClassVar[RSA]
    OAEP_SHA3_512: ClassVar[RSA]
    PKCS1V15: ClassVar[RSA]

    @staticmethod
    def generate(
        *, bits: int = 3072, public_exponent: int = 65537
    ) -> RSAPrivateKey: ...
    @staticmethod
    def load_private_der(
        data: bytes,
        /,
        *,
        format: Literal["pkcs8", "pkcs1"] = "pkcs8",
        password: bytes | None = None,
    ) -> RSAPrivateKey: ...
    @staticmethod
    def load_private_pem(
        data: bytes,
        /,
        *,
        format: Literal["pkcs8", "pkcs1"] = "pkcs8",
        password: bytes | None = None,
    ) -> RSAPrivateKey: ...
    @staticmethod
    def load_public_der(
        data: bytes, /, *, format: Literal["spki", "pkcs1"] = "spki"
    ) -> RSAPublicKey: ...
    @staticmethod
    def load_public_pem(
        data: bytes, /, *, format: Literal["spki", "pkcs1"] = "spki"
    ) -> RSAPublicKey: ...
    def encrypt(
        self,
        public_key: RSAPublicKey,
        plaintext: bytes,
        /,
        *,
        label: bytes | None = None,
        mgf1_hash: RSA | None = None,
    ) -> bytes: ...
    def decrypt(
        self,
        private_key: RSAPrivateKey,
        ciphertext: bytes,
        /,
        *,
        label: bytes | None = None,
        mgf1_hash: RSA | None = None,
    ) -> bytes: ...

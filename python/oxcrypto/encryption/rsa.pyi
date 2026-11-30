from typing import ClassVar, Never, Self, final

from oxcrypto.signature.rsa import RSA, RSAPrivateKey, RSAPublicKey

__all__ = ["RSA", "RSAES", "RSAPrivateKey", "RSAPublicKey"]

@final
class RSAES:
    OAEP_SHA1: ClassVar[RSAES]
    OAEP_SHA224: ClassVar[RSAES]
    OAEP_SHA256: ClassVar[RSAES]
    OAEP_SHA384: ClassVar[RSAES]
    OAEP_SHA512: ClassVar[RSAES]
    OAEP_SHA512_224: ClassVar[RSAES]
    OAEP_SHA512_256: ClassVar[RSAES]
    OAEP_SHA3_224: ClassVar[RSAES]
    OAEP_SHA3_256: ClassVar[RSAES]
    OAEP_SHA3_384: ClassVar[RSAES]
    OAEP_SHA3_512: ClassVar[RSAES]
    PKCS1V15: ClassVar[RSAES]

    def __new__(cls, _: Never, /) -> Self: ...

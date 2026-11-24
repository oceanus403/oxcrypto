from typing import ClassVar, final

@final
class JWK:
    OCT: ClassVar[JWK]
    RSA: ClassVar[JWK]
    ECDSA: ClassVar[JWK]
    ECDH: ClassVar[JWK]
    ED25519: ClassVar[JWK]
    ED448: ClassVar[JWK]
    X25519: ClassVar[JWK]
    X448: ClassVar[JWK]

    def load_private(self, data: str, /) -> object: ...
    def load_public(self, data: str, /) -> object: ...
    def dump(self, key: object, /) -> str: ...
    def thumbprint(self, key: object, /) -> str: ...

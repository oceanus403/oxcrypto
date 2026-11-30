from typing import ClassVar, Never, Self, final, overload

from oxcrypto import SecretBytes
from oxcrypto.exchange.ecdh import ECDHPrivateKey, ECDHPublicKey
from oxcrypto.exchange.x448 import X448PrivateKey, X448PublicKey
from oxcrypto.exchange.x25519 import X25519PrivateKey, X25519PublicKey
from oxcrypto.signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from oxcrypto.signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from oxcrypto.signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from oxcrypto.signature.ml_dsa import MLDSAPrivateKey, MLDSAPublicKey
from oxcrypto.signature.rsa import RSAPrivateKey, RSAPublicKey

@final
class JWK[Private, Public]:
    OCT: ClassVar[JWK[bytes, Never]]
    RSA: ClassVar[JWK[RSAPrivateKey, RSAPublicKey]]
    ECDSA: ClassVar[JWK[ECDSAPrivateKey, ECDSAPublicKey]]
    ECDH: ClassVar[JWK[ECDHPrivateKey, ECDHPublicKey]]
    ED25519: ClassVar[JWK[Ed25519PrivateKey, Ed25519PublicKey]]
    ED448: ClassVar[JWK[Ed448PrivateKey, Ed448PublicKey]]
    X25519: ClassVar[JWK[X25519PrivateKey, X25519PublicKey]]
    X448: ClassVar[JWK[X448PrivateKey, X448PublicKey]]
    ML_DSA: ClassVar[JWK[MLDSAPrivateKey, MLDSAPublicKey]]
    def __new__(cls, _: Never, /) -> Self: ...
    def load_private(self, data: str, /) -> Private: ...
    def load_secret(self: JWK[bytes, Never], data: str, /) -> SecretBytes: ...
    def load_public(self, data: str, /) -> Public: ...
    @overload
    def dump(self: JWK[bytes, Never], key: bytes | SecretBytes, /) -> str: ...
    @overload
    def dump(self, key: Private | Public, /) -> str: ...
    @overload
    def thumbprint(self: JWK[bytes, Never], key: bytes | SecretBytes, /) -> str: ...
    @overload
    def thumbprint(self, key: Private | Public, /) -> str: ...

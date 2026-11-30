from typing import ClassVar, Never, Self, final, overload

from oxcrypto import SecretBytes
from oxcrypto.exchange.ecdh import ECDHPrivateKey, ECDHPublicKey
from oxcrypto.exchange.x448 import X448PrivateKey, X448PublicKey
from oxcrypto.exchange.x25519 import X25519PrivateKey, X25519PublicKey
from oxcrypto.signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from oxcrypto.signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from oxcrypto.signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from oxcrypto.signature.ml_dsa import MLDSAPrivateKey, MLDSAPublicKey

@final
class COSE_KEY[Private, Public]:
    SYMMETRIC: ClassVar[COSE_KEY[bytes, Never]]
    ECDSA: ClassVar[COSE_KEY[ECDSAPrivateKey, ECDSAPublicKey]]
    ECDH: ClassVar[COSE_KEY[ECDHPrivateKey, ECDHPublicKey]]
    ED25519: ClassVar[COSE_KEY[Ed25519PrivateKey, Ed25519PublicKey]]
    ED448: ClassVar[COSE_KEY[Ed448PrivateKey, Ed448PublicKey]]
    X25519: ClassVar[COSE_KEY[X25519PrivateKey, X25519PublicKey]]
    X448: ClassVar[COSE_KEY[X448PrivateKey, X448PublicKey]]
    ML_DSA: ClassVar[COSE_KEY[MLDSAPrivateKey, MLDSAPublicKey]]
    def __new__(cls, _: Never, /) -> Self: ...
    def load_private(self, data: bytes, /) -> Private: ...
    def load_secret(self: COSE_KEY[bytes, Never], data: bytes, /) -> SecretBytes: ...
    def load_public(self, data: bytes, /) -> Public: ...
    @overload
    def dump(self: COSE_KEY[bytes, Never], key: bytes | SecretBytes, /) -> bytes: ...
    @overload
    def dump(self, key: Private | Public, /) -> bytes: ...

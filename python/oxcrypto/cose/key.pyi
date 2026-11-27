from typing import ClassVar, Generic, Never, TypeVar, final

from oxcrypto.exchange.ecdh import ECDHPrivateKey, ECDHPublicKey
from oxcrypto.exchange.x448 import X448PrivateKey, X448PublicKey
from oxcrypto.exchange.x25519 import X25519PrivateKey, X25519PublicKey
from oxcrypto.signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from oxcrypto.signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from oxcrypto.signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_Private = TypeVar("_Private")
_Public = TypeVar("_Public")

@final
class COSE_KEY(Generic[_Private, _Public]):
    SYMMETRIC: ClassVar[COSE_KEY[bytes, Never]]
    ECDSA: ClassVar[COSE_KEY[ECDSAPrivateKey, ECDSAPublicKey]]
    ECDH: ClassVar[COSE_KEY[ECDHPrivateKey, ECDHPublicKey]]
    ED25519: ClassVar[COSE_KEY[Ed25519PrivateKey, Ed25519PublicKey]]
    ED448: ClassVar[COSE_KEY[Ed448PrivateKey, Ed448PublicKey]]
    X25519: ClassVar[COSE_KEY[X25519PrivateKey, X25519PublicKey]]
    X448: ClassVar[COSE_KEY[X448PrivateKey, X448PublicKey]]

    def load_private(self, data: bytes, /) -> _Private: ...
    def load_public(self, data: bytes, /) -> _Public: ...
    def dump(self, key: _Private | _Public, /) -> bytes: ...

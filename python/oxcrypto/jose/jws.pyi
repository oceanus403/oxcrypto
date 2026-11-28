from typing import Any, ClassVar, TypeAlias, final

from oxcrypto import SecretBytes

from ..signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from ..signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from ..signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

SigningKey: TypeAlias = (
    bytes
    | SecretBytes
    | RSAPrivateKey
    | ECDSAPrivateKey
    | Ed25519PrivateKey
    | Ed448PrivateKey
)
VerifyingKey: TypeAlias = (
    bytes
    | SecretBytes
    | RSAPublicKey
    | ECDSAPublicKey
    | Ed25519PublicKey
    | Ed448PublicKey
)

@final
class JWS:
    HS256: ClassVar[JWS]
    HS384: ClassVar[JWS]
    HS512: ClassVar[JWS]
    RS256: ClassVar[JWS]
    RS384: ClassVar[JWS]
    RS512: ClassVar[JWS]
    PS256: ClassVar[JWS]
    PS384: ClassVar[JWS]
    PS512: ClassVar[JWS]
    ES256: ClassVar[JWS]
    ES384: ClassVar[JWS]
    ES512: ClassVar[JWS]
    EDDSA: ClassVar[JWS]

    @property
    def name(self) -> str: ...
    def sign(
        self,
        payload: bytes,
        key: SigningKey,
        /,
        *,
        header: dict[str, Any] | None = None,
    ) -> str: ...
    def verify(self, token: str, key: VerifyingKey, /) -> bool: ...
    def decode(self, token: str, key: VerifyingKey, /) -> bytes: ...

def unverified_header(token: str, /) -> dict[str, Any]: ...

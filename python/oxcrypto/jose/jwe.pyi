from typing import Any, ClassVar, Never, Self, final

from oxcrypto import SecretBytes

from ..exchange.ecdh import ECDHPrivateKey, ECDHPublicKey
from ..exchange.x448 import X448PrivateKey, X448PublicKey
from ..exchange.x25519 import X25519PrivateKey, X25519PublicKey
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

type _EncryptionKey = (
    bytes | SecretBytes | RSAPublicKey | ECDHPublicKey | X25519PublicKey | X448PublicKey
)
type _DecryptionKey = (
    bytes
    | SecretBytes
    | RSAPrivateKey
    | ECDHPrivateKey
    | X25519PrivateKey
    | X448PrivateKey
)

@final
class JWE_ENC:
    A128CBC_HS256: ClassVar[JWE_ENC]
    A192CBC_HS384: ClassVar[JWE_ENC]
    A256CBC_HS512: ClassVar[JWE_ENC]
    A128GCM: ClassVar[JWE_ENC]
    A192GCM: ClassVar[JWE_ENC]
    A256GCM: ClassVar[JWE_ENC]

    def __new__(cls, _: Never, /) -> Self: ...

@final
class JWE:
    RSA1_5: ClassVar[JWE]
    RSA_OAEP: ClassVar[JWE]
    RSA_OAEP_256: ClassVar[JWE]
    A128KW: ClassVar[JWE]
    A192KW: ClassVar[JWE]
    A256KW: ClassVar[JWE]
    DIR: ClassVar[JWE]
    ECDH_ES: ClassVar[JWE]
    ECDH_ES_A128KW: ClassVar[JWE]
    ECDH_ES_A192KW: ClassVar[JWE]
    ECDH_ES_A256KW: ClassVar[JWE]
    A128GCMKW: ClassVar[JWE]
    A192GCMKW: ClassVar[JWE]
    A256GCMKW: ClassVar[JWE]
    PBES2_HS256_A128KW: ClassVar[JWE]
    PBES2_HS384_A192KW: ClassVar[JWE]
    PBES2_HS512_A256KW: ClassVar[JWE]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def name(self) -> str: ...
    def encrypt(
        self,
        plaintext: bytes,
        key: _EncryptionKey,
        /,
        *,
        enc: JWE_ENC,
        header: dict[str, Any] | None = None,
    ) -> str: ...
    def decrypt(self, token: str, key: _DecryptionKey, /, *, enc: JWE_ENC) -> bytes: ...

def unverified_header(token: str, /) -> dict[str, Any]: ...

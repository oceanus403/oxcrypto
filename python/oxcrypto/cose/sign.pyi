from collections.abc import Sequence
from typing import ClassVar, Never, Self, final

from ..signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from ..signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from ..signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..signature.ml_dsa import MLDSAPrivateKey, MLDSAPublicKey
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

type _SigningKey = (
    RSAPrivateKey
    | ECDSAPrivateKey
    | Ed25519PrivateKey
    | Ed448PrivateKey
    | MLDSAPrivateKey
)
type _VerifyingKey = (
    RSAPublicKey | ECDSAPublicKey | Ed25519PublicKey | Ed448PublicKey | MLDSAPublicKey
)

@final
class COSE_SIGN:
    ES256: ClassVar[COSE_SIGN]
    ES384: ClassVar[COSE_SIGN]
    ES512: ClassVar[COSE_SIGN]
    EDDSA: ClassVar[COSE_SIGN]
    PS256: ClassVar[COSE_SIGN]
    PS384: ClassVar[COSE_SIGN]
    PS512: ClassVar[COSE_SIGN]
    ML_DSA_44: ClassVar[COSE_SIGN]
    ML_DSA_65: ClassVar[COSE_SIGN]
    ML_DSA_87: ClassVar[COSE_SIGN]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def value(self) -> int: ...
    def sign1(
        self,
        payload: bytes,
        key: _SigningKey,
        /,
        *,
        associated_data: bytes = b"",
        kid: bytes | None = None,
    ) -> bytes: ...
    def verify1(
        self, message: bytes, key: _VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bool: ...
    def decode1(
        self, message: bytes, key: _VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def verify(
        self, message: bytes, key: _VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bool: ...
    def decode(
        self, message: bytes, key: _VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bytes: ...

def sign(
    payload: bytes,
    signers: Sequence[tuple[COSE_SIGN, _SigningKey, bytes | None]],
    /,
    *,
    associated_data: bytes = b"",
) -> bytes: ...

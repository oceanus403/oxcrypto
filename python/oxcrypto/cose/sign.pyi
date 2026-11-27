from typing import ClassVar, TypeAlias, final

from ..signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from ..signature.ed448 import Ed448PrivateKey, Ed448PublicKey
from ..signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..signature.rsa import RSAPrivateKey, RSAPublicKey

SigningKey: TypeAlias = (
    RSAPrivateKey | ECDSAPrivateKey | Ed25519PrivateKey | Ed448PrivateKey
)
VerifyingKey: TypeAlias = (
    RSAPublicKey | ECDSAPublicKey | Ed25519PublicKey | Ed448PublicKey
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

    @property
    def value(self) -> int: ...
    def sign1(
        self,
        payload: bytes,
        key: SigningKey,
        /,
        *,
        associated_data: bytes = b"",
        kid: bytes | None = None,
    ) -> bytes: ...
    def verify1(
        self, message: bytes, key: VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bool: ...
    def decode1(
        self, message: bytes, key: VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def verify(
        self, message: bytes, key: VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bool: ...
    def decode(
        self, message: bytes, key: VerifyingKey, /, *, associated_data: bytes = b""
    ) -> bytes: ...

def sign(
    payload: bytes,
    signers: list[tuple[COSE_SIGN, SigningKey, bytes | None]],
    /,
    *,
    associated_data: bytes = b"",
) -> bytes: ...

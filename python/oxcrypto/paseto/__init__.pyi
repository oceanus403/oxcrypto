from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

from ..signature.ecdsa import ECDSAPrivateKey, ECDSAPublicKey
from ..signature.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

@final
class PASETO:
    V3_LOCAL: ClassVar[PASETO]
    V3_PUBLIC: ClassVar[PASETO]
    V4_LOCAL: ClassVar[PASETO]
    V4_PUBLIC: ClassVar[PASETO]

    def __new__(cls, _: Never, /) -> Self: ...
    def encode(
        self,
        message: bytes,
        key: bytes | SecretBytes | ECDSAPrivateKey | Ed25519PrivateKey,
        /,
        *,
        footer: bytes = b"",
        implicit_assertion: bytes = b"",
    ) -> str: ...
    def decode(
        self,
        token: str,
        key: bytes | SecretBytes | ECDSAPublicKey | Ed25519PublicKey,
        /,
        *,
        footer: bytes | None = None,
        implicit_assertion: bytes = b"",
    ) -> bytes: ...
    def verify(
        self,
        token: str,
        key: bytes | SecretBytes | ECDSAPublicKey | Ed25519PublicKey,
        /,
        *,
        footer: bytes | None = None,
        implicit_assertion: bytes = b"",
    ) -> bool: ...

def unverified_footer(token: str, /) -> bytes: ...

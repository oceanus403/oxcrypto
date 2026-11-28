from typing import ClassVar, final

from ..signature.ecdsa import ECDSAPrivateKey
from ..signature.ed25519 import Ed25519PrivateKey
from ..signature.rsa import RSAPrivateKey
from .openssh import PublicKey

@final
class SSHSIG:
    SHA256: ClassVar[SSHSIG]
    SHA512: ClassVar[SSHSIG]

    def sign(
        self,
        message: bytes,
        /,
        *,
        private_key: Ed25519PrivateKey | ECDSAPrivateKey | RSAPrivateKey,
        namespace: str,
    ) -> bytes: ...
    def verify(
        self,
        signature: bytes,
        message: bytes,
        /,
        *,
        public_key: PublicKey,
        namespace: str,
    ) -> bool: ...

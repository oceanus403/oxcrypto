from typing import ClassVar, final

from ..hash.sha2 import SHA2
from ..signature.rsa import RSA
from .x509 import Certificate, PrivateKey

@final
class CMS:
    SIGNED_DATA: ClassVar[CMS]

    def sign(
        self,
        message: bytes,
        /,
        *,
        certificate: Certificate,
        private_key: PrivateKey,
        algorithm: RSA | SHA2 | None = None,
        detached: bool = False,
        certificates: list[Certificate] = ...,
    ) -> bytes: ...
    def verify(
        self,
        signed_data: bytes,
        /,
        *,
        certificate: Certificate,
        content: bytes | None = None,
    ) -> bool: ...
    def content(self, signed_data: bytes, /) -> bytes | None: ...
    def certificates(self, signed_data: bytes, /) -> list[Certificate]: ...

from collections.abc import Sequence
from typing import ClassVar, Never, Self, final

from ..hash.sha2 import SHA2
from ..signature.rsa import RSA
from ._types import PrivateKey
from .x509 import Certificate

@final
class CMS:
    SIGNED_DATA: ClassVar[CMS]

    def __new__(cls, _: Never, /) -> Self: ...
    def sign(
        self,
        message: bytes,
        /,
        *,
        certificate: Certificate,
        private_key: PrivateKey,
        algorithm: RSA | SHA2 | None = None,
        detached: bool = False,
        certificates: Sequence[Certificate] = ...,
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

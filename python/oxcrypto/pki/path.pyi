import datetime
from collections.abc import Sequence
from typing import ClassVar, Never, Self, final

from .x509 import Certificate, CertificateRevocationList

@final
class WEBPKI:
    SERVER_AUTH: ClassVar[WEBPKI]
    CLIENT_AUTH: ClassVar[WEBPKI]

    def __new__(cls, _: Never, /) -> Self: ...
    def validate(
        self,
        certificate: Certificate,
        /,
        *,
        trust_anchors: Sequence[Certificate],
        time: datetime.datetime,
        intermediates: Sequence[Certificate] = ...,
        server_name: str | None = None,
        crls: Sequence[CertificateRevocationList] = ...,
    ) -> list[Certificate]: ...

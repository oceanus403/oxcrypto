import datetime
from typing import ClassVar, final

from .x509 import Certificate, CertificateRevocationList

@final
class WEBPKI:
    SERVER_AUTH: ClassVar[WEBPKI]
    CLIENT_AUTH: ClassVar[WEBPKI]

    def validate(
        self,
        certificate: Certificate,
        /,
        *,
        trust_anchors: list[Certificate],
        time: datetime.datetime,
        intermediates: list[Certificate] = ...,
        server_name: str | None = None,
        crls: list[CertificateRevocationList] = ...,
    ) -> list[Certificate]: ...

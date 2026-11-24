from typing import ClassVar, final

@final
class COSE_KEY:
    SYMMETRIC: ClassVar[COSE_KEY]
    ECDSA: ClassVar[COSE_KEY]
    ECDH: ClassVar[COSE_KEY]
    ED25519: ClassVar[COSE_KEY]
    ED448: ClassVar[COSE_KEY]
    X25519: ClassVar[COSE_KEY]
    X448: ClassVar[COSE_KEY]

    def load_private(self, data: bytes, /) -> object: ...
    def load_public(self, data: bytes, /) -> object: ...
    def dump(self, key: object, /) -> bytes: ...

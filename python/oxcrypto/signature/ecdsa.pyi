from typing import ClassVar, Literal, TypeAlias, final

from ..hash.sha2 import SHA2
from ..hash.sha3 import SHA3

_PrivateFormat: TypeAlias = Literal["pkcs8", "sec1"]
_Encoding: TypeAlias = Literal["der", "raw"]

@final
class ECDSAPublicKey:
    @property
    def curve(self) -> ECDSA: ...
    def verify(
        self,
        signature: bytes,
        data: bytes,
        /,
        *,
        hash: SHA2 | SHA3,
        prehashed: bool = False,
        encoding: _Encoding = "der",
    ) -> bool: ...
    def to_bytes(self, *, compressed: bool = False) -> bytes: ...
    def to_der(
        self, *, format: Literal["spki"] = "spki", compressed: bool = False
    ) -> bytes: ...
    def to_pem(
        self, *, format: Literal["spki"] = "spki", compressed: bool = False
    ) -> bytes: ...

@final
class ECDSAPrivateKey:
    @property
    def curve(self) -> ECDSA: ...
    def public_key(self) -> ECDSAPublicKey: ...
    def sign(
        self,
        data: bytes,
        /,
        *,
        hash: SHA2 | SHA3,
        prehashed: bool = False,
        encoding: _Encoding = "der",
        deterministic: bool = True,
    ) -> bytes: ...
    def sign_recoverable(
        self,
        data: bytes,
        /,
        *,
        hash: SHA2 | SHA3,
        prehashed: bool = False,
        encoding: _Encoding = "der",
        deterministic: bool = True,
    ) -> tuple[bytes, int]: ...
    def to_bytes(self) -> bytes: ...
    def to_der(
        self, *, format: _PrivateFormat = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    def to_pem(
        self, *, format: _PrivateFormat = "pkcs8", password: bytes | None = None
    ) -> bytes: ...

@final
class ECDSA:
    P224: ClassVar[ECDSA]
    P256: ClassVar[ECDSA]
    P384: ClassVar[ECDSA]
    P521: ClassVar[ECDSA]
    SECP256K1: ClassVar[ECDSA]
    BRAINPOOL_P256R1: ClassVar[ECDSA]
    BRAINPOOL_P384R1: ClassVar[ECDSA]
    BRAINPOOL_P256T1: ClassVar[ECDSA]
    BRAINPOOL_P384T1: ClassVar[ECDSA]

    def generate(self) -> ECDSAPrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> ECDSAPrivateKey: ...
    def private_key_from_bytes(self, data: bytes, /) -> ECDSAPrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> ECDSAPublicKey: ...
    def public_key_from_bytes(self, data: bytes, /) -> ECDSAPublicKey: ...
    def load_private_key_der(
        self,
        data: bytes,
        /,
        *,
        format: _PrivateFormat = "pkcs8",
        password: bytes | None = None,
    ) -> ECDSAPrivateKey: ...
    def load_private_key_pem(
        self, data: bytes, /, *, password: bytes | None = None
    ) -> ECDSAPrivateKey: ...
    def load_public_key_der(
        self, data: bytes, /, *, format: Literal["spki"] = "spki"
    ) -> ECDSAPublicKey: ...
    def load_public_key_pem(self, data: bytes, /) -> ECDSAPublicKey: ...
    def normalize_s(
        self, signature: bytes, /, *, encoding: _Encoding = "der"
    ) -> bytes: ...
    def recover_public_key(
        self,
        signature: bytes,
        data: bytes,
        /,
        *,
        recovery_id: int,
        hash: SHA2 | SHA3,
        prehashed: bool = False,
        encoding: _Encoding = "der",
    ) -> ECDSAPublicKey: ...

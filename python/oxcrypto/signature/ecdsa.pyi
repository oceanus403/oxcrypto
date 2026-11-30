from collections.abc import Buffer
from typing import ClassVar, Literal, Never, Self, final, override

from ..hash.sha2 import SHA2
from ..hash.sha3 import SHA3

type _PrivateFormat = Literal["pkcs8", "sec1"]
type _Encoding = Literal["der", "raw"]

@final
class ECDSAPublicKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> ECDSA: ...
    def verify(
        self,
        signature: bytes,
        message: Buffer,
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
    @override
    def __eq__(self, other: object, /) -> bool: ...
    @override
    def __hash__(self) -> int: ...

@final
class ECDSAPrivateKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> ECDSA: ...
    def public_key(self) -> ECDSAPublicKey: ...
    def sign(
        self,
        message: Buffer,
        /,
        *,
        hash: SHA2 | SHA3,
        prehashed: bool = False,
        encoding: _Encoding = "der",
        deterministic: bool = True,
    ) -> bytes: ...
    def sign_recoverable(
        self,
        message: Buffer,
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
    @override
    def __eq__(self, other: object, /) -> bool: ...
    __hash__: ClassVar[None]  # type: ignore[assignment]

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

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(self) -> ECDSAPrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> ECDSAPrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> ECDSAPublicKey: ...
    def load_private_der(
        self,
        data: bytes,
        /,
        *,
        format: _PrivateFormat = "pkcs8",
        password: bytes | None = None,
    ) -> ECDSAPrivateKey: ...
    def load_private_pem(
        self, data: bytes, /, *, password: bytes | None = None
    ) -> ECDSAPrivateKey: ...
    def load_public_der(
        self, data: bytes, /, *, format: Literal["spki"] = "spki"
    ) -> ECDSAPublicKey: ...
    def load_public_pem(self, data: bytes, /) -> ECDSAPublicKey: ...
    def normalize_s(
        self, signature: bytes, /, *, encoding: _Encoding = "der"
    ) -> bytes: ...
    def recover_public_key(
        self,
        signature: bytes,
        message: Buffer,
        /,
        *,
        recovery_id: int,
        hash: SHA2 | SHA3,
        prehashed: bool = False,
        encoding: _Encoding = "der",
    ) -> ECDSAPublicKey: ...

from collections.abc import Buffer
from typing import ClassVar, Literal, Never, Self, final, override

from ..hash.sha1 import SHA1
from ..hash.sha2 import SHA2
from ..hash.sha3 import SHA3

@final
class DSAPublicKey:
    def __new__(cls, _: Never, /) -> Self: ...
    def verify(
        self,
        signature: bytes,
        message: Buffer,
        /,
        *,
        hash: SHA1 | SHA2 | SHA3,
        prehashed: bool = False,
    ) -> bool: ...
    def to_der(self, *, format: Literal["spki"] = "spki") -> bytes: ...
    def to_pem(self, *, format: Literal["spki"] = "spki") -> bytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    @override
    def __hash__(self) -> int: ...

@final
class DSAPrivateKey:
    def __new__(cls, _: Never, /) -> Self: ...
    def sign(
        self, message: Buffer, /, *, hash: SHA1 | SHA2 | SHA3, prehashed: bool = False
    ) -> bytes: ...
    def public_key(self) -> DSAPublicKey: ...
    def to_der(
        self, *, format: Literal["pkcs8"] = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    def to_pem(
        self, *, format: Literal["pkcs8"] = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    __hash__: ClassVar[None]  # type: ignore[assignment]

@final
class DSA:
    DSA: ClassVar[Self]

    def __new__(cls, _: Never, /) -> Self: ...
    @staticmethod
    def generate(*, l: int = 2048, n: int = 256) -> DSAPrivateKey: ...
    @staticmethod
    def load_private_der(
        data: bytes,
        /,
        *,
        format: Literal["pkcs8"] = "pkcs8",
        password: bytes | None = None,
    ) -> DSAPrivateKey: ...
    @staticmethod
    def load_private_pem(
        data: bytes,
        /,
        *,
        format: Literal["pkcs8"] = "pkcs8",
        password: bytes | None = None,
    ) -> DSAPrivateKey: ...
    @staticmethod
    def load_public_der(
        data: bytes, /, *, format: Literal["spki"] = "spki"
    ) -> DSAPublicKey: ...
    @staticmethod
    def load_public_pem(
        data: bytes, /, *, format: Literal["spki"] = "spki"
    ) -> DSAPublicKey: ...

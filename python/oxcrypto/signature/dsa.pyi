from typing import ClassVar, Literal, final

from typing_extensions import override

@final
class DSAPublicKey:
    def verify(
        self, signature: bytes, message: bytes, /, *, hash: DSA, prehashed: bool = False
    ) -> bool: ...
    def to_der(self, *, format: Literal["spki"] = "spki") -> bytes: ...
    def to_pem(self, *, format: Literal["spki"] = "spki") -> bytes: ...
    @override
    def __eq__(self, other: object) -> bool: ...

@final
class DSAPrivateKey:
    def sign(
        self, message: bytes, /, *, hash: DSA, prehashed: bool = False
    ) -> bytes: ...
    def public_key(self) -> DSAPublicKey: ...
    def to_der(
        self, *, format: Literal["pkcs8"] = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    def to_pem(
        self, *, format: Literal["pkcs8"] = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    @override
    def __eq__(self, other: object) -> bool: ...

@final
class DSA:
    SHA1: ClassVar[DSA]
    SHA224: ClassVar[DSA]
    SHA256: ClassVar[DSA]
    SHA384: ClassVar[DSA]
    SHA512: ClassVar[DSA]
    SHA512_224: ClassVar[DSA]
    SHA512_256: ClassVar[DSA]
    SHA3_224: ClassVar[DSA]
    SHA3_256: ClassVar[DSA]
    SHA3_384: ClassVar[DSA]
    SHA3_512: ClassVar[DSA]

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

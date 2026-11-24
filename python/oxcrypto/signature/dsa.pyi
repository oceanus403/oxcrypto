from typing import ClassVar, Literal, final

@final
class DSAPublicKey:
    def to_der(self, *, format: Literal["spki"] = "spki") -> bytes: ...
    def to_pem(self, *, format: Literal["spki"] = "spki") -> bytes: ...
    def __eq__(self, other: object) -> bool: ...

@final
class DSAPrivateKey:
    def public_key(self) -> DSAPublicKey: ...
    def to_der(
        self, *, format: Literal["pkcs8"] = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    def to_pem(
        self, *, format: Literal["pkcs8"] = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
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
    def sign(self, private_key: DSAPrivateKey, message: bytes, /) -> bytes: ...
    def sign_prehash(self, private_key: DSAPrivateKey, digest: bytes, /) -> bytes: ...
    def verify(
        self, public_key: DSAPublicKey, signature: bytes, message: bytes, /
    ) -> bool: ...
    def verify_prehash(
        self, public_key: DSAPublicKey, signature: bytes, digest: bytes, /
    ) -> bool: ...

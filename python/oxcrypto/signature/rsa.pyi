from typing import ClassVar, Literal, final

@final
class RSAPublicKey:
    @property
    def key_size(self) -> int: ...
    def to_der(self, *, format: Literal["spki", "pkcs1"] = "spki") -> bytes: ...
    def to_pem(self, *, format: Literal["spki", "pkcs1"] = "spki") -> bytes: ...
    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

@final
class RSAPrivateKey:
    @property
    def key_size(self) -> int: ...
    def public_key(self) -> RSAPublicKey: ...
    def to_der(
        self,
        *,
        format: Literal["pkcs8", "pkcs1"] = "pkcs8",
        password: bytes | None = None,
    ) -> bytes: ...
    def to_pem(
        self,
        *,
        format: Literal["pkcs8", "pkcs1"] = "pkcs8",
        password: bytes | None = None,
    ) -> bytes: ...
    def __eq__(self, other: object) -> bool: ...

@final
class RSA:
    PKCS1V15_SHA1: ClassVar[RSA]
    PKCS1V15_SHA224: ClassVar[RSA]
    PKCS1V15_SHA256: ClassVar[RSA]
    PKCS1V15_SHA384: ClassVar[RSA]
    PKCS1V15_SHA512: ClassVar[RSA]
    PKCS1V15_SHA512_224: ClassVar[RSA]
    PKCS1V15_SHA512_256: ClassVar[RSA]
    PKCS1V15_SHA3_224: ClassVar[RSA]
    PKCS1V15_SHA3_256: ClassVar[RSA]
    PKCS1V15_SHA3_384: ClassVar[RSA]
    PKCS1V15_SHA3_512: ClassVar[RSA]
    PSS_SHA1: ClassVar[RSA]
    PSS_SHA224: ClassVar[RSA]
    PSS_SHA256: ClassVar[RSA]
    PSS_SHA384: ClassVar[RSA]
    PSS_SHA512: ClassVar[RSA]
    PSS_SHA512_224: ClassVar[RSA]
    PSS_SHA512_256: ClassVar[RSA]
    PSS_SHA3_224: ClassVar[RSA]
    PSS_SHA3_256: ClassVar[RSA]
    PSS_SHA3_384: ClassVar[RSA]
    PSS_SHA3_512: ClassVar[RSA]

    @staticmethod
    def generate(
        *, bits: int = 3072, public_exponent: int = 65537
    ) -> RSAPrivateKey: ...
    @staticmethod
    def load_private_der(
        data: bytes,
        /,
        *,
        format: Literal["pkcs8", "pkcs1"] = "pkcs8",
        password: bytes | None = None,
    ) -> RSAPrivateKey: ...
    @staticmethod
    def load_private_pem(
        data: bytes,
        /,
        *,
        format: Literal["pkcs8", "pkcs1"] = "pkcs8",
        password: bytes | None = None,
    ) -> RSAPrivateKey: ...
    @staticmethod
    def load_public_der(
        data: bytes, /, *, format: Literal["spki", "pkcs1"] = "spki"
    ) -> RSAPublicKey: ...
    @staticmethod
    def load_public_pem(
        data: bytes, /, *, format: Literal["spki", "pkcs1"] = "spki"
    ) -> RSAPublicKey: ...
    def sign(
        self,
        private_key: RSAPrivateKey,
        message: bytes,
        /,
        *,
        salt_length: int | None = None,
    ) -> bytes: ...
    def sign_prehash(
        self,
        private_key: RSAPrivateKey,
        digest: bytes,
        /,
        *,
        salt_length: int | None = None,
    ) -> bytes: ...
    def verify(
        self,
        public_key: RSAPublicKey,
        signature: bytes,
        message: bytes,
        /,
        *,
        salt_length: int | None = None,
    ) -> bool: ...
    def verify_prehash(
        self,
        public_key: RSAPublicKey,
        signature: bytes,
        digest: bytes,
        /,
        *,
        salt_length: int | None = None,
    ) -> bool: ...

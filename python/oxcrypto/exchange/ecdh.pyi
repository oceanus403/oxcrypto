from typing import ClassVar, Literal, TypeAlias, final

from oxcrypto import SecretBytes

_PrivateFormat: TypeAlias = Literal["pkcs8", "sec1"]

@final
class ECDHPublicKey:
    @property
    def curve(self) -> ECDH: ...
    def to_bytes(self, *, compressed: bool = False) -> bytes: ...
    def to_der(
        self, *, format: Literal["spki"] = "spki", compressed: bool = False
    ) -> bytes: ...
    def to_pem(
        self, *, format: Literal["spki"] = "spki", compressed: bool = False
    ) -> bytes: ...

@final
class ECDHPrivateKey:
    @property
    def curve(self) -> ECDH: ...
    def public_key(self) -> ECDHPublicKey: ...
    def exchange(self, peer: ECDHPublicKey, /) -> bytes: ...
    def exchange_secret(self, peer: ECDHPublicKey, /) -> SecretBytes: ...
    def to_bytes(self) -> bytes: ...
    def to_der(
        self, *, format: _PrivateFormat = "pkcs8", password: bytes | None = None
    ) -> bytes: ...
    def to_pem(
        self, *, format: _PrivateFormat = "pkcs8", password: bytes | None = None
    ) -> bytes: ...

@final
class ECDH:
    P224: ClassVar[ECDH]
    P256: ClassVar[ECDH]
    P384: ClassVar[ECDH]
    P521: ClassVar[ECDH]
    SECP256K1: ClassVar[ECDH]
    BRAINPOOL_P256R1: ClassVar[ECDH]
    BRAINPOOL_P384R1: ClassVar[ECDH]
    BRAINPOOL_P256T1: ClassVar[ECDH]
    BRAINPOOL_P384T1: ClassVar[ECDH]

    def generate(self) -> ECDHPrivateKey: ...
    def private_key_from_bytes(self, data: bytes, /) -> ECDHPrivateKey: ...
    def public_key_from_bytes(self, data: bytes, /) -> ECDHPublicKey: ...
    def load_private_key_der(
        self,
        data: bytes,
        /,
        *,
        format: _PrivateFormat = "pkcs8",
        password: bytes | None = None,
    ) -> ECDHPrivateKey: ...
    def load_private_key_pem(
        self, data: bytes, /, *, password: bytes | None = None
    ) -> ECDHPrivateKey: ...
    def load_public_key_der(
        self, data: bytes, /, *, format: Literal["spki"] = "spki"
    ) -> ECDHPublicKey: ...
    def load_public_key_pem(self, data: bytes, /) -> ECDHPublicKey: ...

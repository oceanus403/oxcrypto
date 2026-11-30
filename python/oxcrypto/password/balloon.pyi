from typing import ClassVar, Literal, Never, Self, final

from oxcrypto import SecretBytes

type _Digest = Literal["sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"]

@final
class BALLOON:
    BALLOON: ClassVar[Self]
    BALLOON_M: ClassVar[Self]

    def __new__(cls, _: Never, /) -> Self: ...
    def hash(
        self,
        password: bytes,
        /,
        *,
        space_cost: int = 1024,
        time_cost: int = 3,
        parallelism: int = 1,
        digest: _Digest = "sha256",
    ) -> str: ...
    def verify(
        self, password: bytes, encoded: str, /, *, digest: _Digest = "sha256"
    ) -> bool: ...
    def derive(
        self,
        password: bytes,
        /,
        *,
        salt: bytes,
        space_cost: int,
        time_cost: int,
        parallelism: int,
        digest: _Digest = "sha256",
    ) -> bytes: ...
    def derive_secret(
        self,
        password: bytes,
        /,
        *,
        salt: bytes,
        space_cost: int,
        time_cost: int,
        parallelism: int,
        digest: _Digest = "sha256",
    ) -> SecretBytes: ...

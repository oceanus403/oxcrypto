from typing import ClassVar, Never, Self, final, override

from oxcrypto import SecretBytes

@final
class Parameters:
    def __init__(
        self, memory_cost: int = 65536, time_cost: int = 3, parallelism: int = 4
    ) -> None: ...
    @property
    def memory_cost(self) -> int: ...
    @property
    def time_cost(self) -> int: ...
    @property
    def parallelism(self) -> int: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    @override
    def __hash__(self) -> int: ...

@final
class ARGON2:
    ARGON2D: ClassVar[ARGON2]
    ARGON2I: ClassVar[ARGON2]
    ARGON2ID: ClassVar[ARGON2]

    def __new__(cls, _: Never, /) -> Self: ...
    def hash(
        self,
        password: bytes,
        /,
        *,
        params: Parameters | None = None,
        version: int = 19,
        secret: bytes | None = None,
        associated_data: bytes | None = None,
    ) -> str: ...
    def verify(
        self, password: bytes, encoded: str, /, *, secret: bytes | None = None
    ) -> bool: ...
    def derive(
        self, password: bytes, /, *, salt: bytes, params: Parameters, length: int
    ) -> bytes: ...
    def derive_secret(
        self, password: bytes, /, *, salt: bytes, params: Parameters, length: int
    ) -> SecretBytes: ...

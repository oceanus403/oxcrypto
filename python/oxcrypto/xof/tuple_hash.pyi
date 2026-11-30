from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

@final
class TUPLE_HASH:
    TUPLE_HASH128: ClassVar[TUPLE_HASH]
    TUPLE_HASH256: ClassVar[TUPLE_HASH]
    TUPLE_HASH_XOF128: ClassVar[TUPLE_HASH]
    TUPLE_HASH_XOF256: ClassVar[TUPLE_HASH]

    def __new__(cls, _: Never, /) -> Self: ...
    def digest(
        self, items: Iterable[Buffer], length: int, /, *, customization: bytes = b""
    ) -> bytes: ...

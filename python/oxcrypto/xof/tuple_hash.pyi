from collections.abc import Iterable
from typing import ClassVar, final

@final
class TUPLE_HASH:
    TUPLE_HASH128: ClassVar[TUPLE_HASH]
    TUPLE_HASH256: ClassVar[TUPLE_HASH]
    TUPLE_HASH_XOF128: ClassVar[TUPLE_HASH]
    TUPLE_HASH_XOF256: ClassVar[TUPLE_HASH]

    def digest(
        self, items: Iterable[bytes], /, length: int, *, customization: bytes = b""
    ) -> bytes: ...

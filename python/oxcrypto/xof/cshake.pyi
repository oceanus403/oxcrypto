from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from . import XOFHasher

@final
class CSHAKE:
    CSHAKE128: ClassVar[CSHAKE]
    CSHAKE256: ClassVar[CSHAKE]

    def __new__(cls, _: Never, /) -> Self: ...
    def digest(
        self,
        data: Buffer,
        length: int,
        /,
        *,
        customization: bytes = b"",
        function_name: bytes = b"",
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[Buffer],
        length: int,
        /,
        *,
        customization: bytes = b"",
        function_name: bytes = b"",
    ) -> bytes: ...
    def new(
        self, *, customization: bytes = b"", function_name: bytes = b""
    ) -> XOFHasher: ...

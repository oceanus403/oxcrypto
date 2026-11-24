from collections.abc import Iterable
from typing import ClassVar, final

@final
class CSHAKE:
    CSHAKE128: ClassVar[CSHAKE]
    CSHAKE256: ClassVar[CSHAKE]

    def digest(
        self,
        data: bytes,
        /,
        length: int,
        *,
        customization: bytes = b"",
        function_name: bytes = b"",
    ) -> bytes: ...
    def digest_chunks(
        self,
        chunks: Iterable[bytes],
        /,
        length: int,
        *,
        customization: bytes = b"",
        function_name: bytes = b"",
    ) -> bytes: ...

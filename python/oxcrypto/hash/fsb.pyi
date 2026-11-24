from collections.abc import Iterable
from typing import ClassVar, final

@final
class FSB:
    FSB160: ClassVar[FSB]
    FSB224: ClassVar[FSB]
    FSB256: ClassVar[FSB]
    FSB384: ClassVar[FSB]
    FSB512: ClassVar[FSB]

    def digest(self, data: bytes, /) -> bytes: ...
    def digest_chunks(self, chunks: Iterable[bytes], /) -> bytes: ...

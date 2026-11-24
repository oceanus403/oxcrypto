from typing import ClassVar, final

@final
class BELT_KWP:
    BELT_KWP: ClassVar[BELT_KWP]

    def wrap(self, kek: bytes, key: bytes, /, *, header: bytes = ...) -> bytes: ...
    def unwrap(
        self, kek: bytes, wrapped: bytes, /, *, header: bytes = ...
    ) -> bytes: ...

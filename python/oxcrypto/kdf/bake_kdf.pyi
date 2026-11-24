from typing import ClassVar, final

@final
class BAKE_KDF:
    BAKE_KDF: ClassVar[BAKE_KDF]

    def derive(
        self, secret: bytes, /, *, info: bytes = b"", number: int = 0
    ) -> bytes: ...

@final
class BELT_KEYREP:
    BELT_KEYREP: ClassVar[BELT_KEYREP]

    def derive(
        self, key: bytes, /, *, level: bytes, header: bytes, length: int
    ) -> bytes: ...

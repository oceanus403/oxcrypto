from typing import final

@final
class StreamEncryptor:
    def encrypt_next(
        self, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def encrypt_last(
        self, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...

@final
class StreamDecryptor:
    def decrypt_next(
        self, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def decrypt_last(
        self, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...

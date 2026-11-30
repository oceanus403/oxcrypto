from collections.abc import Buffer
from typing import Never, Self, final

@final
class StreamEncryptor:
    def __new__(cls, _: Never, /) -> Self: ...
    def encrypt_next(
        self, plaintext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...
    def encrypt_last(
        self, plaintext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...

@final
class StreamDecryptor:
    def __new__(cls, _: Never, /) -> Self: ...
    def decrypt_next(
        self, ciphertext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...
    def decrypt_last(
        self, ciphertext: Buffer, /, *, associated_data: Buffer = b""
    ) -> bytes: ...

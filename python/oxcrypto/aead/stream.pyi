from typing import final

@final
class StreamEncryptor:
    def encrypt_next(
        self, plaintext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def encrypt_last(
        self, plaintext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...

@final
class StreamDecryptor:
    def decrypt_next(
        self, ciphertext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
    def decrypt_last(
        self, ciphertext: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...

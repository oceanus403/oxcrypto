from typing import ClassVar, final

@final
class CRYPTO_SECRETBOX:
    XSALSA20POLY1305: ClassVar[CRYPTO_SECRETBOX]
    XCHACHA20POLY1305: ClassVar[CRYPTO_SECRETBOX]

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, /) -> bytes: ...
    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, /) -> bytes: ...

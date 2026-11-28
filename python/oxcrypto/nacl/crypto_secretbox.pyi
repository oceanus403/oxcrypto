from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class CRYPTO_SECRETBOX:
    XSALSA20POLY1305: ClassVar[CRYPTO_SECRETBOX]
    XCHACHA20POLY1305: ClassVar[CRYPTO_SECRETBOX]

    def encrypt(
        self, key: bytes | SecretBytes, nonce: bytes, plaintext: bytes, /
    ) -> bytes: ...
    def decrypt(
        self, key: bytes | SecretBytes, nonce: bytes, ciphertext: bytes, /
    ) -> bytes: ...

from collections.abc import Buffer
from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class CRYPTO_SECRETBOX:
    XSALSA20POLY1305: ClassVar[CRYPTO_SECRETBOX]
    XCHACHA20POLY1305: ClassVar[CRYPTO_SECRETBOX]

    def __new__(cls, _: Never, /) -> Self: ...
    def encrypt(
        self, key: bytes | SecretBytes, nonce: bytes, plaintext: Buffer, /
    ) -> bytes: ...
    def decrypt(
        self, key: bytes | SecretBytes, nonce: bytes, ciphertext: Buffer, /
    ) -> bytes: ...

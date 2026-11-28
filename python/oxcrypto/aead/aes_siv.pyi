from collections.abc import Sequence
from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class AES_SIV:
    AES128: ClassVar[AES_SIV]
    AES256: ClassVar[AES_SIV]

    def generate(self) -> AesSivKey: ...
    def from_bytes(self, key: bytes, /) -> AesSivKey: ...
    def from_secret(self, key: SecretBytes, /) -> AesSivKey: ...

@final
class AesSivKey:
    @property
    def algorithm(self) -> AES_SIV: ...
    def to_bytes(self) -> bytes: ...
    def encrypt(
        self, plaintext: bytes, /, *, associated_data: Sequence[bytes] = ()
    ) -> bytes: ...
    def decrypt(
        self, ciphertext: bytes, /, *, associated_data: Sequence[bytes] = ()
    ) -> bytes: ...

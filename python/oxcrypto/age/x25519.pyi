from collections.abc import Sequence
from typing import ClassVar, final

from ..exchange.x25519 import X25519PrivateKey, X25519PublicKey

@final
class AGE:
    X25519: ClassVar[AGE]

    def load_identity(self, identity: str, /) -> X25519PrivateKey: ...
    def load_recipient(self, recipient: str, /) -> X25519PublicKey: ...
    def recipient(self, key: X25519PublicKey, /) -> str: ...
    def decrypt(
        self, ciphertext: bytes, identities: Sequence[X25519PrivateKey], /
    ) -> bytes: ...

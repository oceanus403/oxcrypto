from typing import ClassVar, final

@final
class Mnemonic:
    @property
    def language(self) -> BIP39: ...
    @property
    def words(self) -> int: ...
    def to_entropy(self) -> bytes: ...
    def to_phrase(self) -> str: ...
    def to_seed(self, *, passphrase: str = "") -> bytes: ...

@final
class BIP39:
    ENGLISH: ClassVar[BIP39]
    CHINESE_SIMPLIFIED: ClassVar[BIP39]
    CHINESE_TRADITIONAL: ClassVar[BIP39]
    CZECH: ClassVar[BIP39]
    FRENCH: ClassVar[BIP39]
    ITALIAN: ClassVar[BIP39]
    JAPANESE: ClassVar[BIP39]
    KOREAN: ClassVar[BIP39]
    PORTUGUESE: ClassVar[BIP39]
    SPANISH: ClassVar[BIP39]

    def generate(self, *, words: int = 24) -> Mnemonic: ...
    def load_entropy(self, entropy: bytes, /) -> Mnemonic: ...
    def load_phrase(self, phrase: str, /) -> Mnemonic: ...

from typing import ClassVar, TypeAlias, final

from .aes import AES
from .aria import ARIA
from .belt_block import BELT_BLOCK
from .blowfish import BLOWFISH
from .camellia import CAMELLIA
from .cast5 import CAST5
from .cast6 import CAST6
from .des import DES
from .gift import GIFT
from .idea import IDEA
from .kuznyechik import KUZNYECHIK
from .magma import MAGMA
from .rc2 import RC2
from .rc5 import RC5
from .serpent import SERPENT
from .sm4 import SM4
from .speck import SPECK
from .threefish import THREEFISH
from .twofish import TWOFISH
from .xtea import XTEA

BlockCipher: TypeAlias = (
    AES
    | ARIA
    | BELT_BLOCK
    | BLOWFISH
    | CAMELLIA
    | CAST5
    | CAST6
    | DES
    | GIFT
    | IDEA
    | KUZNYECHIK
    | MAGMA
    | RC2
    | RC5
    | SERPENT
    | SM4
    | SPECK
    | THREEFISH
    | TWOFISH
    | XTEA
)

@final
class BlockCipherKey: ...

@final
class Padding:
    PKCS7: ClassVar[Padding]
    ISO10126: ClassVar[Padding]
    ISO7816: ClassVar[Padding]
    ANSI_X923: ClassVar[Padding]
    NONE: ClassVar[Padding]

@final
class CipherContext:
    def update(self, data: bytes, /) -> bytes: ...
    def finalize(self) -> bytes: ...

@final
class SeekableContext:
    def update(self, data: bytes, /) -> bytes: ...
    def seek(self, offset: int, /) -> None: ...
    @property
    def position(self) -> int: ...

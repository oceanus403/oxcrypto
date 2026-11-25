from typing import ClassVar, final

from oxcrypto.mac import MacState

@final
class HMAC:
    BASH_HASH256: ClassVar[HMAC]
    BASH_HASH384: ClassVar[HMAC]
    BASH_HASH512: ClassVar[HMAC]
    BELT_HASH: ClassVar[HMAC]
    FSB160: ClassVar[HMAC]
    FSB224: ClassVar[HMAC]
    FSB256: ClassVar[HMAC]
    FSB384: ClassVar[HMAC]
    FSB512: ClassVar[HMAC]
    GOST94_CRYPTO_PRO: ClassVar[HMAC]
    GOST94_S2015: ClassVar[HMAC]
    GOST94_TEST: ClassVar[HMAC]
    GOST94_UA: ClassVar[HMAC]
    GROESTL224: ClassVar[HMAC]
    GROESTL256: ClassVar[HMAC]
    GROESTL384: ClassVar[HMAC]
    GROESTL512: ClassVar[HMAC]
    JH224: ClassVar[HMAC]
    JH256: ClassVar[HMAC]
    JH384: ClassVar[HMAC]
    JH512: ClassVar[HMAC]
    KUPYNA224: ClassVar[HMAC]
    KUPYNA256: ClassVar[HMAC]
    KUPYNA384: ClassVar[HMAC]
    KUPYNA512: ClassVar[HMAC]
    MD2: ClassVar[HMAC]
    MD4: ClassVar[HMAC]
    MD5: ClassVar[HMAC]
    RIPEMD128: ClassVar[HMAC]
    RIPEMD160: ClassVar[HMAC]
    RIPEMD256: ClassVar[HMAC]
    RIPEMD320: ClassVar[HMAC]
    SHA1: ClassVar[HMAC]
    SHA224: ClassVar[HMAC]
    SHA256: ClassVar[HMAC]
    SHA384: ClassVar[HMAC]
    SHA512: ClassVar[HMAC]
    SHA512_224: ClassVar[HMAC]
    SHA512_256: ClassVar[HMAC]
    SHABAL192: ClassVar[HMAC]
    SHABAL224: ClassVar[HMAC]
    SHABAL256: ClassVar[HMAC]
    SHABAL384: ClassVar[HMAC]
    SHABAL512: ClassVar[HMAC]
    SM3: ClassVar[HMAC]
    STREEBOG256: ClassVar[HMAC]
    STREEBOG512: ClassVar[HMAC]
    TIGER: ClassVar[HMAC]
    TIGER2: ClassVar[HMAC]
    WHIRLPOOL: ClassVar[HMAC]

    def mac(self, key: bytes, data: bytes, /) -> bytes: ...
    def verify_or_raise(self, key: bytes, data: bytes, tag: bytes, /) -> None: ...
    def verify(self, key: bytes, data: bytes, tag: bytes, /) -> bool: ...
    def new(self, key: bytes, /) -> MacState: ...
    def generate_key(self) -> bytes: ...

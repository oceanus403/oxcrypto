from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

@final
class HKDF:
    ASCON_HASH256: ClassVar[HKDF]
    BASH_HASH256: ClassVar[HKDF]
    BASH_HASH384: ClassVar[HKDF]
    BASH_HASH512: ClassVar[HKDF]
    BELT_HASH: ClassVar[HKDF]
    BLAKE2B128: ClassVar[HKDF]
    BLAKE2B256: ClassVar[HKDF]
    BLAKE2B512: ClassVar[HKDF]
    BLAKE2S128: ClassVar[HKDF]
    BLAKE2S256: ClassVar[HKDF]
    BLAKE3: ClassVar[HKDF]
    FSB160: ClassVar[HKDF]
    FSB224: ClassVar[HKDF]
    FSB256: ClassVar[HKDF]
    FSB384: ClassVar[HKDF]
    FSB512: ClassVar[HKDF]
    GOST94_CRYPTO_PRO: ClassVar[HKDF]
    GOST94_S2015: ClassVar[HKDF]
    GOST94_TEST: ClassVar[HKDF]
    GOST94_UA: ClassVar[HKDF]
    GROESTL224: ClassVar[HKDF]
    GROESTL256: ClassVar[HKDF]
    GROESTL384: ClassVar[HKDF]
    GROESTL512: ClassVar[HKDF]
    JH224: ClassVar[HKDF]
    JH256: ClassVar[HKDF]
    JH384: ClassVar[HKDF]
    JH512: ClassVar[HKDF]
    KECCAK224: ClassVar[HKDF]
    KECCAK256: ClassVar[HKDF]
    KECCAK256_FULL: ClassVar[HKDF]
    KECCAK384: ClassVar[HKDF]
    KECCAK512: ClassVar[HKDF]
    KUPYNA224: ClassVar[HKDF]
    KUPYNA256: ClassVar[HKDF]
    KUPYNA384: ClassVar[HKDF]
    KUPYNA512: ClassVar[HKDF]
    MD2: ClassVar[HKDF]
    MD4: ClassVar[HKDF]
    MD5: ClassVar[HKDF]
    RIPEMD128: ClassVar[HKDF]
    RIPEMD160: ClassVar[HKDF]
    RIPEMD256: ClassVar[HKDF]
    RIPEMD320: ClassVar[HKDF]
    SHA1: ClassVar[HKDF]
    SHA224: ClassVar[HKDF]
    SHA256: ClassVar[HKDF]
    SHA384: ClassVar[HKDF]
    SHA3_224: ClassVar[HKDF]
    SHA3_256: ClassVar[HKDF]
    SHA3_384: ClassVar[HKDF]
    SHA3_512: ClassVar[HKDF]
    SHA512: ClassVar[HKDF]
    SHA512_224: ClassVar[HKDF]
    SHA512_256: ClassVar[HKDF]
    SHABAL192: ClassVar[HKDF]
    SHABAL224: ClassVar[HKDF]
    SHABAL256: ClassVar[HKDF]
    SHABAL384: ClassVar[HKDF]
    SHABAL512: ClassVar[HKDF]
    SKEIN1024_1024: ClassVar[HKDF]
    SKEIN1024_256: ClassVar[HKDF]
    SKEIN1024_512: ClassVar[HKDF]
    SKEIN256_256: ClassVar[HKDF]
    SKEIN256_512: ClassVar[HKDF]
    SKEIN512_256: ClassVar[HKDF]
    SKEIN512_512: ClassVar[HKDF]
    SM3: ClassVar[HKDF]
    STREEBOG256: ClassVar[HKDF]
    STREEBOG512: ClassVar[HKDF]
    TIGER: ClassVar[HKDF]
    TIGER2: ClassVar[HKDF]
    WHIRLPOOL: ClassVar[HKDF]

    def __new__(cls, _: Never, /) -> Self: ...
    def extract(self, ikm: bytes, /, *, salt: bytes | None = None) -> bytes: ...
    def expand(self, prk: bytes, /, *, info: bytes = b"", length: int) -> bytes: ...
    def derive(
        self,
        secret: bytes,
        /,
        *,
        salt: bytes | None = None,
        info: bytes = b"",
        length: int,
    ) -> bytes: ...
    def derive_secret(
        self,
        secret: SecretBytes,
        /,
        *,
        salt: bytes | None = None,
        info: bytes = b"",
        length: int,
    ) -> SecretBytes: ...

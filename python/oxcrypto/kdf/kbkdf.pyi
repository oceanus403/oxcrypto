from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class KBKDF:
    CMAC_AES128: ClassVar[KBKDF]
    CMAC_AES192: ClassVar[KBKDF]
    CMAC_AES256: ClassVar[KBKDF]
    HMAC_SHA1: ClassVar[KBKDF]
    HMAC_SHA224: ClassVar[KBKDF]
    HMAC_SHA256: ClassVar[KBKDF]
    HMAC_SHA384: ClassVar[KBKDF]
    HMAC_SHA512: ClassVar[KBKDF]
    HMAC_SHA512_224: ClassVar[KBKDF]
    HMAC_SHA512_256: ClassVar[KBKDF]
    HMAC_SHA3_224: ClassVar[KBKDF]
    HMAC_SHA3_256: ClassVar[KBKDF]
    HMAC_SHA3_384: ClassVar[KBKDF]
    HMAC_SHA3_512: ClassVar[KBKDF]

    def counter(
        self,
        key: bytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        counter_bits: int = 32,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> bytes: ...
    def feedback(
        self,
        key: bytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        iv: bytes | None = None,
        counter_bits: int = 32,
        use_counter: bool = True,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> bytes: ...
    def double_pipeline(
        self,
        key: bytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        counter_bits: int = 32,
        use_counter: bool = True,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> bytes: ...
    def counter_secret(
        self,
        key: SecretBytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        counter_bits: int = 32,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> SecretBytes: ...
    def feedback_secret(
        self,
        key: SecretBytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        iv: bytes | None = None,
        counter_bits: int = 32,
        use_counter: bool = True,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> SecretBytes: ...
    def double_pipeline_secret(
        self,
        key: SecretBytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        counter_bits: int = 32,
        use_counter: bool = True,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> SecretBytes: ...

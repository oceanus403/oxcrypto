from typing import ClassVar, Never, Self, final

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

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def counter(self) -> CounterKBKDF: ...
    @property
    def feedback(self) -> FeedbackKBKDF: ...
    @property
    def double_pipeline(self) -> DoublePipelineKBKDF: ...

@final
class CounterKBKDF:
    def __new__(cls, _: Never, /) -> Self: ...
    def derive(
        self,
        secret: bytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        counter_bits: int = 32,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> bytes: ...
    def derive_secret(
        self,
        secret: SecretBytes,
        /,
        *,
        label: bytes = b"",
        context: bytes = b"",
        length: int,
        counter_bits: int = 32,
        use_l: bool = True,
        use_separator: bool = True,
    ) -> SecretBytes: ...

@final
class FeedbackKBKDF:
    def __new__(cls, _: Never, /) -> Self: ...
    def derive(
        self,
        secret: bytes,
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
    def derive_secret(
        self,
        secret: SecretBytes,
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

@final
class DoublePipelineKBKDF:
    def __new__(cls, _: Never, /) -> Self: ...
    def derive(
        self,
        secret: bytes,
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
    def derive_secret(
        self,
        secret: SecretBytes,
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

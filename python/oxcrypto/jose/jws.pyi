from typing import Any, ClassVar, Never, Self, final

from ._types import SigningKey, VerifyingKey

@final
class JWS:
    HS256: ClassVar[JWS]
    HS384: ClassVar[JWS]
    HS512: ClassVar[JWS]
    RS256: ClassVar[JWS]
    RS384: ClassVar[JWS]
    RS512: ClassVar[JWS]
    PS256: ClassVar[JWS]
    PS384: ClassVar[JWS]
    PS512: ClassVar[JWS]
    ES256: ClassVar[JWS]
    ES384: ClassVar[JWS]
    ES512: ClassVar[JWS]
    EDDSA: ClassVar[JWS]
    ML_DSA_44: ClassVar[JWS]
    ML_DSA_65: ClassVar[JWS]
    ML_DSA_87: ClassVar[JWS]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def name(self) -> str: ...
    def sign(
        self,
        payload: bytes,
        key: SigningKey,
        /,
        *,
        header: dict[str, Any] | None = None,
    ) -> str: ...
    def verify(self, token: str, key: VerifyingKey, /) -> bool: ...
    def decode(self, token: str, key: VerifyingKey, /) -> bytes: ...

def unverified_header(token: str, /) -> dict[str, Any]: ...

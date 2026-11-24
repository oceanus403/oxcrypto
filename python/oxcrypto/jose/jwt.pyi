from typing import Any

from .jws import JWS, SigningKey, VerifyingKey

def encode(
    claims: dict[str, Any],
    key: SigningKey,
    /,
    *,
    algorithm: JWS,
    header: dict[str, Any] | None = None,
) -> str: ...
def decode(
    token: str,
    key: VerifyingKey,
    /,
    *,
    algorithm: JWS,
    audience: str | None = None,
    issuer: str | None = None,
    subject: str | None = None,
    leeway: float = 0.0,
    now: float | None = None,
    required: list[str] = ...,
) -> dict[str, Any]: ...

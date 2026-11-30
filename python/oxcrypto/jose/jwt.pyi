from collections.abc import Sequence
from typing import Any

from ._types import SigningKey, VerifyingKey
from .jws import JWS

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
    required: Sequence[str] = ...,
) -> dict[str, Any]: ...

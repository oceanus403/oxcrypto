"""Apply cryptographic operations to independent records in input order."""

from collections.abc import Buffer, Iterable

from oxcrypto.hash import HashAlgorithm
from oxcrypto.signature import SigningKey, VerifyingKey

__all__ = ["digest_many", "sign_many", "verify_many"]


def digest_many(algorithm: HashAlgorithm, messages: Iterable[Buffer], /) -> list[bytes]:
    """Return one digest per message."""
    return [algorithm.digest(message) for message in messages]


def sign_many[**Options](
    key: SigningKey[Options],
    messages: Iterable[Buffer],
    /,
    *args: Options.args,
    **kwargs: Options.kwargs,
) -> list[bytes]:
    """Sign each message independently with the same key and options."""
    return [key.sign(message, *args, **kwargs) for message in messages]


def verify_many[**Options](
    key: VerifyingKey[Options],
    records: Iterable[tuple[bytes, Buffer]],
    /,
    *args: Options.args,
    **kwargs: Options.kwargs,
) -> list[bool]:
    """Return one verification result per (signature, message) pair."""
    return [
        key.verify(signature, message, *args, **kwargs)
        for signature, message in records
    ]

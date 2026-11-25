from typing import Literal, final

class InvalidTag(ValueError): ...

class PathValidationError(ValueError):
    reason: Literal[
        "unknown_issuer",
        "certificate_expired",
        "certificate_not_yet_valid",
        "name_mismatch",
        "certificate_revoked",
        "crl_expired",
        "unknown_revocation_status",
        "invalid_signature",
        "invalid_path",
    ]

@final
class SecretBytes:
    """Secret material held in a zeroizing Rust buffer."""

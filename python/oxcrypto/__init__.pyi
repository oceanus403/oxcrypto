from typing import final

class InvalidTag(ValueError): ...

@final
class SecretBytes:
    """Secret material held in a zeroizing Rust buffer."""

"""Raw block cipher operations and ECB mode.

These primitives provide no confidentiality for more than one block.
"""

from .._native import cipher as _cipher

ECB = _cipher.ECB
decrypt_block = _cipher.decrypt_block
encrypt_block = _cipher.encrypt_block

__all__ = ["ECB", "decrypt_block", "encrypt_block"]

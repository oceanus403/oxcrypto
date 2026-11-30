"""Key-based key derivation in counter, feedback and double-pipeline modes (NIST SP 800-108)."""

from .._native import kdf as _kdf

KBKDF = _kdf.KBKDF

CounterKBKDF = _kdf.CounterKBKDF
FeedbackKBKDF = _kdf.FeedbackKBKDF
DoublePipelineKBKDF = _kdf.DoublePipelineKBKDF

__all__ = ["KBKDF", "CounterKBKDF", "DoublePipelineKBKDF", "FeedbackKBKDF"]

"""Key-based key derivation in counter, feedback and double-pipeline modes (NIST SP 800-108)."""

from .._native import kdf as _kdf

KBKDF = _kdf.KBKDF

CounterKbkdf = _kdf.CounterKbkdf
FeedbackKbkdf = _kdf.FeedbackKbkdf
DoublePipelineKbkdf = _kdf.DoublePipelineKbkdf

__all__ = ["KBKDF", "CounterKbkdf", "DoublePipelineKbkdf", "FeedbackKbkdf"]

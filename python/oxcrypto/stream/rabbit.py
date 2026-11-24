"""Rabbit stream cipher."""

from .._native import stream as _stream

RABBIT = _stream.RABBIT
RabbitCipher = _stream.RabbitCipher

__all__ = ["RABBIT", "RabbitCipher"]

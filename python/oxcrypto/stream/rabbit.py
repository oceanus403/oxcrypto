"""Rabbit stream cipher."""

from .._native import stream as _stream

RABBIT = _stream.RABBIT
RabbitCipher = _stream.RabbitCipher
RabbitKey = _stream.RabbitKey

__all__ = ["RABBIT", "RabbitCipher", "RabbitKey"]

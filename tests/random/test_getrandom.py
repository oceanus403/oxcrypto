import pytest
from oxcrypto import random


def test_length():
    for n in (0, 1, 32, 1 << 20):
        assert len(random.bytes(n)) == n


def test_output_differs():
    assert random.bytes(32) != random.bytes(32)


def test_negative_length():
    with pytest.raises(ValueError):
        random.bytes(-1)


@pytest.mark.parametrize("n", ["32", 32.0, None])
def test_requires_int(n):
    with pytest.raises(TypeError):
        random.bytes(n)

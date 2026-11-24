import copy
import json
import pickle
from pathlib import Path

import pytest

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "data" / "nacl" / "vectors.json").read_text(
        encoding="utf-8"
    )
)


def check_key_contract(selector, private_type, public_type):
    key = selector.generate()
    assert isinstance(key, private_type)
    assert isinstance(key.public_key(), public_type)
    assert len(key.to_bytes()) == 32
    assert key.to_bytes() != selector.generate().to_bytes()
    loaded = selector.load_private_bytes(key.to_bytes())
    assert loaded.public_key().to_bytes() == key.public_key().to_bytes()
    public = selector.load_public_bytes(key.public_key().to_bytes())
    assert public.to_bytes() == key.public_key().to_bytes()
    assert key.to_bytes().hex() not in repr(key)
    for obj in (key, key.public_key()):
        with pytest.raises(TypeError):
            copy.copy(obj)
        with pytest.raises(TypeError):
            pickle.dumps(obj)
    for size in (0, 31, 33):
        with pytest.raises(ValueError):
            selector.load_private_bytes(bytes(size))
        with pytest.raises(ValueError):
            selector.load_public_bytes(bytes(size))
    for bad in ("text", bytearray(32), memoryview(bytes(32)), None):
        with pytest.raises(TypeError):
            selector.load_private_bytes(bad)
        with pytest.raises(TypeError):
            selector.load_public_bytes(bad)
    with pytest.raises(TypeError):
        selector.load_private_bytes(data=bytes(32))

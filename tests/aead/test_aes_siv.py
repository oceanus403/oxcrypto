import json
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
from oxcrypto.aead.aes_siv import AES_SIV

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data/aead/aes_siv_rfc5297.json").read_text()
)


@pytest.mark.parametrize("vector", VECTORS)
def test_rfc5297(vector):
    key = AES_SIV.AES128.from_bytes(bytes.fromhex(vector["key"]))
    associated_data = tuple(map(bytes.fromhex, vector["associated_data"]))
    plaintext = bytes.fromhex(vector["plaintext"])
    sealed = bytes.fromhex(vector["sealed"])

    assert key.encrypt(plaintext, associated_data=associated_data) == sealed
    assert key.decrypt(sealed, associated_data=associated_data) == plaintext
    with pytest.raises(InvalidTag):
        key.decrypt(sealed, associated_data=(*associated_data, b""))


@pytest.mark.parametrize("variant", [AES_SIV.AES128, AES_SIV.AES256])
def test_key_round_trip(variant):
    key = variant.generate()
    assert key.algorithm == variant
    assert (
        variant.from_bytes(key.to_bytes()).decrypt(key.encrypt(b"message"))
        == b"message"
    )
    assert key.decrypt(key.encrypt(b"")) == b""
    with pytest.raises(InvalidTag):
        key.decrypt(b"")
    with pytest.raises(ValueError, match="key"):
        variant.from_bytes(b"short")

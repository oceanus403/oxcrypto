"""Known-answer tests for oxcrypto.mac.

Each vector records its source: RFC 2104, RFC 4231 and R 50.1.113-2016 (HMAC);
NIST SP 800-38B, NIST CAVP and GOST R 34.13-2015 (CMAC); Wycheproof full-length
tags (HMAC, CMAC); RustCrypto/MACs PMAC data.
CBC-MAC, Retail MAC and CMAC over Camellia, SM4 and DES are cross-checked against
pyca/cryptography (OpenSSL).
"""

import json
from pathlib import Path

import oxcrypto
import pytest
from oxcrypto.mac.cbc_mac import CBC_MAC
from oxcrypto.mac.cmac import CMAC
from oxcrypto.mac.hmac import HMAC
from oxcrypto.mac.pmac import PMAC
from oxcrypto.mac.retail_mac import RETAIL_MAC

DATA = Path(__file__).resolve().parents[1] / "data" / "mac"
SELECTORS = {
    "cbc_mac": CBC_MAC,
    "cmac": CMAC,
    "hmac": HMAC,
    "pmac": PMAC,
    "retail_mac": RETAIL_MAC,
}
VECTORS = [
    pytest.param(selector, vector, id=f"{name}-{vector['algorithm']}-{index}")
    for name, selector in SELECTORS.items()
    for index, vector in enumerate(
        json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))
    )
]


@pytest.mark.parametrize(("selector", "vector"), VECTORS)
def test_vector(selector, vector):
    algorithm = getattr(selector, vector["algorithm"])
    key, message, tag = (
        bytes.fromhex(vector[field]) for field in ("key", "message", "tag")
    )

    assert algorithm.mac(key, message) == tag
    algorithm.verify_or_raise(key, message, tag)
    assert algorithm.verify(key, message, tag) is True
    assert algorithm.verify(key, message, bytes([tag[0] ^ 1]) + tag[1:]) is False

    state = algorithm.new(key)
    for start in range(0, len(message), 7):
        state.update(message[start : start + 7])
    assert state.copy().finalize() == tag
    state.verify_or_raise(tag)

    with pytest.raises(oxcrypto.InvalidTag):
        algorithm.verify_or_raise(key, message, bytes([tag[0] ^ 1]) + tag[1:])

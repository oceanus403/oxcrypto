import threading

import pytest
from oxcrypto.xof import XofHasher, XofReader
from oxcrypto.xof.ascon_xof128 import ASCON_CXOF128, ASCON_XOF128
from oxcrypto.xof.bash_prg_hash import BASH_PRG_HASH
from oxcrypto.xof.cshake import CSHAKE
from oxcrypto.xof.k12 import K12
from oxcrypto.xof.shake import SHAKE
from oxcrypto.xof.turboshake import TURBOSHAKE

SELECTORS = (ASCON_CXOF128, ASCON_XOF128, BASH_PRG_HASH, CSHAKE, K12, SHAKE, TURBOSHAKE)
ALGORITHMS = [
    getattr(selector, name)
    for selector in SELECTORS
    for name in dir(selector)
    if name.isupper() and isinstance(getattr(selector, name), selector)
]
OPTIONS = {
    ASCON_CXOF128: {"customization": b"app"},
    BASH_PRG_HASH: {"header": bytes(4)},
    CSHAKE: {"customization": b"app", "function_name": b"fn"},
    K12: {"customization": b"app"},
    TURBOSHAKE: {"domain_separation": 0x06},
}
DATA = bytes(range(256)) * 3


def options_for(algorithm):
    return OPTIONS.get(type(algorithm), {})


def test_every_variant_is_covered():
    assert len(ALGORITHMS) == 16


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=repr)
def test_incremental_matches_one_shot(algorithm):
    options = options_for(algorithm)
    expected = algorithm.digest(DATA, 300, **options)
    hasher = algorithm.new(**options)
    assert isinstance(hasher, XofHasher)
    for start in range(0, len(DATA), 100):
        hasher.update(DATA[start : start + 100])
    reader = hasher.finalize()
    assert isinstance(reader, XofReader)
    assert reader.read(0) == b""
    assert reader.read(1) + reader.read(150) + reader.read(149) == expected


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=repr)
def test_copy_reset_and_finalize_keep_state(algorithm):
    options = options_for(algorithm)
    hasher = algorithm.new(**options)
    hasher.update(DATA[:10])
    fork = hasher.copy()
    hasher.update(DATA[10:])
    fork.update(b"other")
    assert hasher.finalize().read(32) == algorithm.digest(DATA, 32, **options)
    assert hasher.finalize().read(32) == algorithm.digest(DATA, 32, **options)
    assert fork.finalize().read(32) == algorithm.digest(
        DATA[:10] + b"other", 32, **options
    )
    hasher.reset()
    assert hasher.finalize().read(32) == algorithm.digest(b"", 32, **options)
    hasher.update(b"abc")
    assert hasher.finalize().read(32) == algorithm.digest(b"abc", 32, **options)


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=repr)
def test_options_reach_incremental_state(algorithm):
    options = options_for(algorithm)
    if not options:
        pytest.skip("no options")
    hasher = algorithm.new(**options)
    hasher.update(b"abc")
    assert hasher.finalize().read(32) != algorithm.new().finalize().read(32)


def test_invalid_arguments():
    hasher = SHAKE.SHAKE128.new()
    with pytest.raises(TypeError):
        hasher.update("text")
    with pytest.raises(ValueError, match="length"):
        hasher.finalize().read(-1)
    with pytest.raises(ValueError, match="length"):
        SHAKE.SHAKE128.digest(b"", -1)
    with pytest.raises(TypeError):
        SHAKE.SHAKE128.new(customization=b"")
    with pytest.raises(ValueError):
        BASH_PRG_HASH.BASH_PRG128_1.new(header=bytes(3))


def test_concurrent_reads_do_not_deadlock():
    reader = SHAKE.SHAKE128.new().finalize()
    threads = [
        threading.Thread(
            target=lambda: [reader.read(1 << 16) for _ in range(200)], daemon=True
        )
        for _ in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads)

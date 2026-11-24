import pytest
from oxcrypto.xof.shake import SHAKE
from oxcrypto.xof.tuple_hash import TUPLE_HASH
from oxcrypto.xof.turboshake import TURBOSHAKE

OPTIONS = {
    "SHAKE.digest(length)": lambda n: SHAKE.SHAKE128.digest(b"", n),
    "SHAKE.digest_chunks(length)": lambda n: SHAKE.SHAKE128.digest_chunks([b""], n),
    "XofReader.read(length)": lambda n: SHAKE.SHAKE128.new().finalize().read(n),
    "TURBOSHAKE.digest(domain_separation)": lambda n: TURBOSHAKE.TURBOSHAKE128.digest(
        b"", 32, domain_separation=n
    ),
    "TURBOSHAKE.digest_chunks(domain_separation)": lambda n: (
        TURBOSHAKE.TURBOSHAKE128.digest_chunks([b""], 32, domain_separation=n)
    ),
    "TURBOSHAKE.new(domain_separation)": lambda n: TURBOSHAKE.TURBOSHAKE128.new(
        domain_separation=n
    ),
    "TUPLE_HASH.digest(length)": lambda n: TUPLE_HASH.TUPLE_HASH128.digest([b""], n),
    "TUPLE_HASH_XOF.digest(length)": lambda n: TUPLE_HASH.TUPLE_HASH_XOF128.digest(
        [b""], n
    ),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)

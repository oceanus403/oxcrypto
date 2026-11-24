import pytest
from oxcrypto.hash.bao import BAO
from oxcrypto.hash.blake2 import BLAKE2
from oxcrypto.hash.blake3 import BLAKE3
from oxcrypto.hash.groestl import GROESTL
from oxcrypto.hash.kupyna import KUPYNA

ENCODED, HASH = BAO.BAO.encode(b"data")
OUTBOARD = BAO.BAO.outboard(b"data")[0]
SLICE = BAO.BAO.extract_slice(ENCODED, start=0, length=4)
OPTIONS = {
    "BAO.extract_slice(start)": lambda n: BAO.BAO.extract_slice(
        ENCODED, start=n, length=4
    ),
    "BAO.extract_slice(length)": lambda n: BAO.BAO.extract_slice(
        ENCODED, start=0, length=n
    ),
    "BAO.extract_slice_outboard(start)": lambda n: BAO.BAO.extract_slice_outboard(
        b"data", OUTBOARD, start=n, length=4
    ),
    "BAO.extract_slice_outboard(length)": lambda n: BAO.BAO.extract_slice_outboard(
        b"data", OUTBOARD, start=0, length=n
    ),
    "BAO.decode_slice(start)": lambda n: BAO.BAO.decode_slice(
        SLICE, HASH, start=n, length=4
    ),
    "BAO.decode_slice(length)": lambda n: BAO.BAO.decode_slice(
        SLICE, HASH, start=0, length=n
    ),
}
for selector in (BLAKE2.BLAKE2B, BLAKE3.BLAKE3, GROESTL.GROESTL, KUPYNA.KUPYNA):
    OPTIONS |= {
        f"{selector!r}.digest(digest_size)": lambda n, s=selector: s.digest(
            b"", digest_size=n
        ),
        f"{selector!r}.digest_chunks(digest_size)": lambda n, s=selector: (
            s.digest_chunks([b""], digest_size=n)
        ),
        f"{selector!r}.new(digest_size)": lambda n, s=selector: s.new(digest_size=n),
    }


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)

import json
from pathlib import Path

from oxcrypto import InvalidTag

DATA = Path(__file__).resolve().parents[1] / "data" / "aead"


def vectors(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))["vectors"]


def check(
    test, algorithm, key, nonce, aad, msg, ct, tag, valid, prefix=False, **options
):
    """Check a known-answer vector through every one-shot entry point."""
    key, nonce, aad, msg, ct, tag = map(bytes.fromhex, (key, nonce, aad, msg, ct, tag))
    sealed = tag + ct if prefix else ct + tag
    bound = algorithm.from_bytes(key, **options)
    if valid:
        test.assertEqual(
            algorithm.encrypt(key, nonce, msg, associated_data=aad, **options), sealed
        )
        test.assertEqual(
            algorithm.decrypt(key, nonce, sealed, associated_data=aad, **options), msg
        )
        test.assertEqual(
            algorithm.encrypt_detached(key, nonce, msg, associated_data=aad, **options),
            (ct, tag),
        )
        test.assertEqual(
            algorithm.decrypt_detached(key, nonce, ct, tag, associated_data=aad), msg
        )
        test.assertEqual(bound.encrypt(nonce, msg, associated_data=aad), sealed)
        test.assertEqual(bound.decrypt(nonce, sealed, associated_data=aad), msg)
        test.assertEqual(
            bound.decrypt_detached(nonce, ct, tag, associated_data=aad), msg
        )
    else:
        with test.assertRaises(InvalidTag):
            algorithm.decrypt(key, nonce, sealed, associated_data=aad, **options)
        with test.assertRaises(InvalidTag):
            bound.decrypt_detached(nonce, ct, tag, associated_data=aad)


def check_wycheproof(test, name, algorithms, prefix=False, tag_option=False):
    """Run a Wycheproof file; `algorithms` maps key size in bytes to a selector."""
    for v in vectors(name):
        options = {"tag_length": v["tagSize"]} if tag_option else {}
        with test.subTest(tcId=v["tcId"]):
            if v["result"] == "acceptable":
                continue
            check(
                test,
                algorithms[len(v["key"]) // 2],
                v["key"],
                v["iv"],
                v["aad"],
                v["msg"],
                v["ct"],
                v["tag"],
                v["result"] == "valid",
                prefix,
                **options,
            )

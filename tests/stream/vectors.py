import copy
import json
import pickle
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data" / "stream"


def load(name):
    for vector in json.loads((DATA / name).read_text(encoding="utf-8")):
        yield (
            vector["variant"],
            bytes.fromhex(vector["key_hex"]),
            bytes.fromhex(vector["nonce_hex"]),
            vector["offset"],
            bytes.fromhex(vector["keystream_hex"]),
        )


def chunked(cipher, data, size=7):
    return b"".join(
        cipher.apply_keystream(data[i : i + size]) for i in range(0, len(data), size)
    )


def check_seekable_vectors(test, selector, name):
    for variant, key, nonce, offset, keystream in load(name):
        algorithm = getattr(selector, variant)
        zeros = bytes(len(keystream))
        with test.subTest(variant=variant, offset=offset):
            cipher = algorithm.from_bytes(key).new(nonce)
            cipher.seek(offset)
            test.assertEqual(chunked(cipher, zeros), keystream)
            test.assertEqual(cipher.position, offset + len(keystream))
            cipher.seek(offset)
            test.assertEqual(cipher.apply_keystream(zeros), keystream)
            if offset % 64 == 0:
                counter = offset // 64
                test.assertEqual(
                    algorithm.from_bytes(key).apply_keystream(
                        nonce, zeros, counter=counter
                    ),
                    keystream,
                )
                cipher = algorithm.from_bytes(key).new(nonce, counter=counter)
                test.assertEqual(cipher.position, offset)
                test.assertEqual(cipher.apply_keystream(zeros), keystream)


def check_forward_vectors(test, selector, name):
    for variant, key, nonce, offset, keystream in load(name):
        algorithm = getattr(selector, variant)
        zeros = bytes(len(keystream))
        with test.subTest(variant=variant, offset=offset):
            stream = algorithm.from_bytes(key).apply_keystream(
                nonce, bytes(offset) + zeros
            )
            test.assertEqual(stream[offset:], keystream)
            cipher = algorithm.from_bytes(key).new(nonce)
            cipher.apply_keystream(bytes(offset))
            test.assertEqual(chunked(cipher, zeros), keystream)
            test.assertEqual(cipher.position, offset + len(keystream))


def check_state_contract(test, algorithm, key, nonce):
    message = bytes(range(256)) * 3
    generated = algorithm.generate()
    encrypted = generated.apply_keystream(nonce, message)
    assert generated.new(nonce).apply_keystream(encrypted) == message

    ciphertext = algorithm.from_bytes(key).apply_keystream(nonce, message)
    test.assertNotEqual(ciphertext, message)
    test.assertEqual(
        algorithm.from_bytes(key).apply_keystream(nonce, ciphertext), message
    )
    test.assertEqual(algorithm.from_bytes(key).apply_keystream(nonce, b""), b"")

    cipher = algorithm.from_bytes(key).new(nonce)
    test.assertEqual(cipher.position, 0)
    test.assertEqual(cipher.apply_keystream(b""), b"")
    test.assertEqual(chunked(cipher, message, 13), ciphertext)
    test.assertEqual(cipher.position, len(message))
    test.assertNotIn(key.hex(), repr(cipher))
    test.assertFalse(hasattr(cipher, "copy"))
    with test.assertRaises(TypeError):
        copy.copy(cipher)
    with test.assertRaises(TypeError):
        pickle.dumps(cipher)

    for bad in ("text", bytearray(key), memoryview(key), None):
        with test.subTest(bad=type(bad)):
            with test.assertRaises(TypeError):
                algorithm.from_bytes(bad).apply_keystream(nonce, message)
            with test.assertRaises(TypeError):
                algorithm.from_bytes(key).apply_keystream(bad, message)
            with test.assertRaises(TypeError):
                algorithm.from_bytes(bad).new(nonce)
            with test.assertRaises(TypeError):
                cipher.apply_keystream(bad)
    with test.assertRaises(ValueError):
        algorithm.from_bytes(key + b"\x00" * 300).apply_keystream(nonce, message)
    with test.assertRaises(ValueError):
        algorithm.from_bytes(key).new(nonce + b"\x00")
    with test.assertRaises(TypeError):
        algorithm.from_bytes(key).apply_keystream(nonce=nonce, data=message)


def check_seek_contract(test, algorithm, key, nonce, max_blocks):
    """`max_blocks` is the number of usable 64-byte keystream blocks."""
    message = bytes(range(200))
    expected = algorithm.from_bytes(key).apply_keystream(nonce, bytes(64) + message)[
        64:
    ]
    test.assertEqual(
        algorithm.from_bytes(key).apply_keystream(nonce, message, counter=1), expected
    )

    cipher = algorithm.from_bytes(key).new(nonce)
    cipher.seek(64)
    test.assertEqual(cipher.position, 64)
    test.assertEqual(cipher.apply_keystream(message), expected)
    cipher.seek(70)
    test.assertEqual(cipher.apply_keystream(message[6:9]), expected[6:9])
    test.assertEqual(cipher.position, 73)
    cipher.seek(0)
    test.assertEqual(cipher.position, 0)

    for bad in (-1, 2**200):
        with test.subTest(bad=bad):
            with test.assertRaises(ValueError):
                cipher.seek(bad)
            with test.assertRaises(ValueError):
                algorithm.from_bytes(key).new(nonce, counter=bad)
            with test.assertRaises(ValueError):
                algorithm.from_bytes(key).apply_keystream(nonce, message, counter=bad)
    with test.assertRaises(TypeError):
        cipher.seek("1")
    with test.assertRaises(TypeError):
        algorithm.from_bytes(key).apply_keystream(nonce, message, 1)

    end = max_blocks * 64
    with test.assertRaises(ValueError):
        cipher.seek(end + 1)
    last = algorithm.from_bytes(key).new(nonce, counter=max_blocks - 1)
    test.assertEqual(len(last.apply_keystream(bytes(64))), 64)
    test.assertEqual(last.position, end)
    with test.assertRaises(ValueError):
        last.apply_keystream(b"\0")
    test.assertEqual(last.position, end)
    with test.assertRaises(ValueError):
        algorithm.from_bytes(key).apply_keystream(
            nonce, bytes(65), counter=max_blocks - 1
        )

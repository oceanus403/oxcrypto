import copy
import json
import pickle
from pathlib import Path

from oxcrypto import InvalidTag

DATA = Path(__file__).resolve().parents[1] / "data" / "kem"


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def check_vectors(test, selector, name):
    """Load each private key, check its public key, and decapsulate the KAT ciphertext."""
    for vector in load(name):
        algorithm = getattr(selector, vector["variant"])
        with test.subTest(source=vector["source"]):
            private = bytes.fromhex(vector["private_key_hex"])
            key = algorithm.load_private_bytes(private)
            serialized = vector.get(
                "serialized_private_key_hex", vector["private_key_hex"]
            )
            test.assertEqual(key.to_bytes(), bytes.fromhex(serialized))
            if "public_key_hex" in vector:
                public = bytes.fromhex(vector["public_key_hex"])
                test.assertEqual(key.public_key().to_bytes(), public)
                test.assertEqual(algorithm.load_public_bytes(public), key.public_key())
            if "ciphertext_hex" in vector:
                ciphertext = bytes.fromhex(vector["ciphertext_hex"])
                shared = bytes.fromhex(vector["shared_secret_hex"])
                test.assertEqual(key.decapsulate(ciphertext), shared)


def check_key_contract(test, algorithm, private_type, public_type, sizes):
    """Check the key-object contract; `sizes` is (private, public, ciphertext, secret)."""
    private_size, public_size = sizes[:2]
    key = algorithm.generate()
    test.assertIsInstance(key, private_type)
    test.assertEqual(key.algorithm, algorithm)
    public = key.public_key()
    test.assertIsInstance(public, public_type)
    test.assertEqual(public.algorithm, algorithm)

    ciphertext, shared = public.encapsulate()
    test.assertEqual(
        (len(key.to_bytes()), len(public.to_bytes()), len(ciphertext), len(shared)),
        sizes,
    )
    test.assertEqual(key.decapsulate(ciphertext), shared)
    test.assertNotEqual(public.encapsulate(), (ciphertext, shared))

    loaded = algorithm.load_private_bytes(key.to_bytes())
    test.assertEqual(algorithm.load_private_bytes(key.to_bytes()), loaded)
    test.assertEqual(loaded, key)
    test.assertEqual(loaded.decapsulate(ciphertext), shared)
    test.assertEqual(algorithm.load_public_bytes(public.to_bytes()), public)
    test.assertEqual(algorithm.load_public_bytes(public.to_bytes()), public)
    test.assertEqual(hash(algorithm.load_public_bytes(public.to_bytes())), hash(public))
    other = algorithm.generate()
    test.assertNotEqual(other, key)
    test.assertNotEqual(other.public_key(), public)
    test.assertNotEqual(key, public)
    test.assertNotEqual(key, key.to_bytes())

    secret = key.to_bytes().hex()
    test.assertNotIn(secret, repr(key))
    test.assertNotIn(secret[:16], repr(key))
    with test.assertRaises(TypeError):
        hash(key)
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with test.assertRaises(TypeError):
            operation(key)

    for data in (b"", bytes(private_size + 1)):
        with test.assertRaises(ValueError):
            algorithm.load_private_bytes(data)
    for data in (b"", bytes(public_size + 1)):
        with test.assertRaises(ValueError):
            algorithm.load_public_bytes(data)
    for data in (b"", ciphertext[:-1], ciphertext + b"\0"):
        with test.assertRaises(InvalidTag):
            key.decapsulate(data)
        with test.assertRaises(InvalidTag):
            key.decapsulate_secret(data)
    for call in (
        lambda: algorithm.load_private_bytes(key.to_bytes().hex()),
        lambda: algorithm.load_public_bytes(None),
        lambda: key.decapsulate(list(ciphertext)),
        lambda: key.decapsulate(data=ciphertext),
    ):
        with test.assertRaises(TypeError):
            call()


def check_implicit_rejection(test, algorithm):
    """A modified ciphertext yields a different, deterministic pseudorandom secret."""
    key = algorithm.generate()
    ciphertext, shared = key.public_key().encapsulate()
    modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    rejected = key.decapsulate(modified)
    test.assertNotEqual(rejected, shared)
    test.assertEqual(key.decapsulate(modified), rejected)

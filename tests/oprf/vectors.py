import copy
import json
import pickle
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data" / "oprf"
SUITES = ("RISTRETTO255_SHA512", "P256_SHA256", "P384_SHA384", "P521_SHA512")


def load(mode):
    for group in json.loads((DATA / "rfc9497.json").read_text(encoding="utf-8")):
        if group["mode"] == mode:
            yield group


def run(selector, key, client, input, info):
    """One protocol round trip; `info` is `None` for modes without it."""
    if info is None and not hasattr(key, "public_key"):
        return client.finalize(key.blind_evaluate(client.blinded_element))
    if info is None:
        evaluated, proof = key.blind_evaluate(client.blinded_element)
        return client.finalize(evaluated, proof, key.public_key())
    evaluated, proof = key.blind_evaluate(client.blinded_element, info=info)
    return client.finalize(evaluated, proof, key.public_key(), info=info)


def evaluate(key, input, info):
    return key.evaluate(input) if info is None else key.evaluate(input, info=info)


def check_vectors(test, selector, mode):
    """RFC 9497 Appendix A: key derivation, server evaluation and outputs.

    Client blinds and proof nonces are random here, so `BlindedElement`, `Proof`
    and `ProofRandomScalar` are covered by the upstream `voprf` test suite; client
    outputs are tied to the vectors by the round trip below.
    """
    groups = list(load(mode))
    test.assertEqual(sorted(g["suite"] for g in groups), sorted(SUITES))
    for group in groups:
        algorithm = getattr(selector, group["suite"])
        key = algorithm.derive_private_key(
            bytes.fromhex(group["Seed"]), bytes.fromhex(group["KeyInfo"])
        )
        test.assertEqual(key.to_bytes().hex(), group["skSm"])
        test.assertEqual(
            algorithm.load_private_bytes(bytes.fromhex(group["skSm"])), key
        )
        if "pkSm" in group:
            test.assertEqual(key.public_key().to_bytes().hex(), group["pkSm"])
            public = algorithm.load_public_bytes(bytes.fromhex(group["pkSm"]))
            test.assertEqual(public, key.public_key())
        for index, vector in enumerate(group["vectors"]):
            info = bytes.fromhex(vector["Info"]) if "Info" in vector else None
            for input, blinded, evaluated, output in zip(
                vector["Input"],
                vector["BlindedElement"],
                vector["EvaluationElement"],
                vector["Output"],
                strict=True,
            ):
                input = bytes.fromhex(input)
                with test.subTest(suite=group["suite"], vector=index, input=input):
                    if info is None:
                        result = key.blind_evaluate(bytes.fromhex(blinded))
                    else:
                        result = key.blind_evaluate(bytes.fromhex(blinded), info=info)
                    if isinstance(result, tuple):
                        result = result[0]
                    test.assertEqual(result.hex(), evaluated)
                    test.assertEqual(evaluate(key, input, info).hex(), output)
                    client = algorithm.blind(input)
                    test.assertEqual(
                        run(selector, key, client, input, info).hex(), output
                    )


def check_contract(test, selector, info=None):
    for suite in SUITES:
        algorithm = getattr(selector, suite)
        with test.subTest(suite=suite):
            key = algorithm.generate()
            test.assertIs(key.algorithm, algorithm)
            test.assertNotEqual(key, algorithm.generate())
            test.assertEqual(algorithm.load_private_bytes(key.to_bytes()), key)
            with test.assertRaisesRegex(ValueError, "invalid"):
                algorithm.load_private_bytes(key.to_bytes()[1:])
            with test.assertRaisesRegex(ValueError, "invalid"):
                algorithm.load_private_bytes(key.to_bytes() + b"\x00")
            for seed in (bytes(31), bytes(33)):
                with test.assertRaisesRegex(ValueError, "seed must be 32 bytes"):
                    algorithm.derive_private_key(seed, b"")

            client = algorithm.blind(b"input")
            with test.assertRaisesRegex(ValueError, "invalid"):
                key.blind_evaluate(client.blinded_element + b"\x00")
            test.assertNotIn(key.to_bytes().hex(), repr(key))
            test.assertIn(suite, repr(key))

            client = algorithm.blind(b"input")
            test.assertIs(client.algorithm, algorithm)
            output = run(selector, key, client, b"input", info)
            test.assertEqual(output, evaluate(key, b"input", info))
            with test.assertRaisesRegex(ValueError, "already finalized"):
                run(selector, key, client, b"input", info)

            other = algorithm.blind(b"other")
            test.assertNotEqual(run(selector, key, other, b"other", info), output)
            test.assertNotEqual(
                algorithm.blind(b"input").blinded_element,
                algorithm.blind(b"input").blinded_element,
            )

            for value in (key, client):
                with test.assertRaises(TypeError):
                    copy.copy(value)
                with test.assertRaises(TypeError):
                    pickle.dumps(value)

            for bad in ("text", bytearray(b"x"), memoryview(b"x"), None):
                with test.subTest(bad=type(bad)):
                    with test.assertRaises(TypeError):
                        algorithm.blind(bad)
                    with test.assertRaises(TypeError):
                        algorithm.load_private_bytes(bad)
                    with test.assertRaises(TypeError):
                        key.evaluate(bad)
                    with test.assertRaises(TypeError):
                        key.blind_evaluate(bad)
            with test.assertRaises(TypeError):
                algorithm.blind(input=b"x")

            empty = algorithm.blind(b"")
            test.assertEqual(
                run(selector, key, empty, b"", info), evaluate(key, b"", info)
            )
            with test.assertRaisesRegex(ValueError, "at most 65535 bytes"):
                evaluate(key, bytes(65536), info)
            long = algorithm.blind(bytes(65536))
            with test.assertRaisesRegex(ValueError, "at most 65535 bytes"):
                run(selector, key, long, bytes(65536), info)
            for bad in (b"", bytes(len(key.to_bytes())), b"\xff" * len(key.to_bytes())):
                with test.assertRaisesRegex(ValueError, "invalid"):
                    algorithm.load_private_bytes(bad)
            with test.assertRaisesRegex(ValueError, "invalid"):
                key.blind_evaluate(b"\0" * len(client.blinded_element))
            with test.assertRaisesRegex(ValueError, "invalid"):
                algorithm.blind(b"x").finalize(*bad_finalize_args(key, client))


def bad_finalize_args(key, client):
    args = [b"\0" * len(client.blinded_element)]
    if hasattr(key, "public_key"):
        _, proof = key.blind_evaluate(client.blinded_element)
        args += [proof, key.public_key()]
    return args


def check_verifiable(test, selector, info=None):
    """VOPRF/POPRF: public keys and proof verification."""
    kwargs = {} if info is None else {"info": info}
    for suite in SUITES:
        algorithm = getattr(selector, suite)
        with test.subTest(suite=suite):
            key = algorithm.generate()
            public = key.public_key()
            test.assertIs(public.algorithm, algorithm)
            test.assertEqual(algorithm.load_public_bytes(public.to_bytes()), public)
            test.assertNotEqual(algorithm.generate().public_key(), public)
            test.assertIn(suite, repr(public))
            with test.assertRaisesRegex(ValueError, "invalid"):
                algorithm.load_public_bytes(bytes(len(public.to_bytes())))
            with test.assertRaisesRegex(ValueError, "invalid"):
                algorithm.load_public_bytes(public.to_bytes()[:-1])

            client = algorithm.blind(b"input")
            evaluated, proof = key.blind_evaluate(client.blinded_element, **kwargs)
            with test.assertRaisesRegex(ValueError, "proof did not verify"):
                client.finalize(
                    evaluated, proof, algorithm.generate().public_key(), **kwargs
                )

            client = algorithm.blind(b"input")
            evaluated, proof = key.blind_evaluate(client.blinded_element, **kwargs)
            other = key.blind_evaluate(algorithm.blind(b"x").blinded_element, **kwargs)[
                0
            ]
            with test.assertRaisesRegex(ValueError, "proof did not verify"):
                client.finalize(other, proof, public, **kwargs)

            other_suite = getattr(selector, SUITES[SUITES.index(suite) - 1])
            client = algorithm.blind(b"input")
            with test.assertRaisesRegex(ValueError, "different ciphersuite"):
                client.finalize(
                    evaluated, proof, other_suite.generate().public_key(), **kwargs
                )
            with test.assertRaisesRegex(ValueError, "already finalized"):
                client.finalize(evaluated, proof, public, **kwargs)

            with test.assertRaisesRegex(ValueError, "invalid"):
                algorithm.load_public_bytes(public.to_bytes() + b"\x00")
            client = algorithm.blind(b"input")
            with test.assertRaisesRegex(ValueError, "invalid"):
                key.blind_evaluate(client.blinded_element + b"\x00", **kwargs)
            evaluated, proof = key.blind_evaluate(client.blinded_element, **kwargs)
            for bad in ((evaluated + b"\x00", proof), (evaluated, proof + b"\x00")):
                with test.assertRaisesRegex(ValueError, "invalid"):
                    algorithm.blind(b"input").finalize(*bad, public, **kwargs)
            with test.assertRaises(TypeError):
                client.finalize(evaluated, proof, public.to_bytes(), **kwargs)

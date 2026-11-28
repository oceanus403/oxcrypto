from oxcrypto.batch import digest_many, sign_many, verify_many
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.signature.ed25519 import ED25519


def test_digest_many_accepts_an_iterable_and_preserves_order():
    algorithm = SHA2.SHA256
    messages = [b"first", b"", b"second", b"first"]
    assert digest_many(algorithm, iter(messages)) == [
        algorithm.digest(message) for message in messages
    ]
    assert digest_many(algorithm, ()) == []


def test_signature_batches_forward_options_and_keep_individual_results():
    signer = ED25519.ED25519PH.generate()
    verifier = signer.public_key()
    messages = [b"first", b"second", b"third"]
    options = {"context": b"batch/v1"}
    signatures = sign_many(signer, iter(messages), **options)
    assert signatures == [signer.sign(message, **options) for message in messages]
    records = zip(signatures, [b"first", b"modified", b"third"], strict=True)
    assert verify_many(verifier, records, **options) == [True, False, True]
    assert sign_many(signer, (), **options) == []
    assert verify_many(verifier, (), **options) == []

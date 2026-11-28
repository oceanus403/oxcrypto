import copy
import json
import pickle
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
from oxcrypto.hpke import (
    AEAD,
    KDF,
    KEM,
    CipherSuite,
    HpkePrivateKey,
    HpkePublicKey,
    ReceiverContext,
    SenderContext,
)
from oxcrypto.mac.hmac import HMAC

# Vectors: RFC 9180 Appendix A (CFRG test-vectors.json at commit 5f503c5) and
# draft-ietf-hpke-pq (test-vectors at commit 6433c8f), as vendored by rust-hpke 0.15.1.
# The first three encryptions of each vector are kept to bound the file size. Vectors for
# DHKEM(X448) and ML-KEM-512 are dropped because hpke 0.15.1 does not implement them.
DATA = Path(__file__).resolve().parents[1] / "data" / "hpke"
KEMS = {
    0x10: KEM.DHKEM_P256_HKDF_SHA256,
    0x11: KEM.DHKEM_P384_HKDF_SHA384,
    0x12: KEM.DHKEM_P521_HKDF_SHA512,
    0x20: KEM.DHKEM_X25519_HKDF_SHA256,
    0x41: KEM.ML_KEM_768,
    0x42: KEM.ML_KEM_1024,
    0x50: KEM.MLKEM768_P256,
    0x51: KEM.MLKEM1024_P384,
    0x647A: KEM.X_WING,
}
KDFS = {
    0x01: KDF.HKDF_SHA256,
    0x02: KDF.HKDF_SHA384,
    0x03: KDF.HKDF_SHA512,
    0x10: KDF.SHAKE128,
    0x11: KDF.SHAKE256,
    0x12: KDF.TURBOSHAKE128,
    0x13: KDF.TURBOSHAKE256,
}
AEADS = {
    0x01: AEAD.AES_128_GCM,
    0x02: AEAD.AES_256_GCM,
    0x03: AEAD.CHACHA20_POLY1305,
    0xFFFF: AEAD.EXPORT_ONLY,
}
HKDFS = [KDF.HKDF_SHA256, KDF.HKDF_SHA384, KDF.HKDF_SHA512]
DH_KEMS = [KEMS[0x10], KEMS[0x11], KEMS[0x12], KEMS[0x20]]


VECTORS = [
    pytest.param(vector, id=f"{name}-{index}")
    for name in ("rfc9180.json", "pq.json")
    for index, vector in enumerate(
        json.loads((DATA / name).read_text(encoding="utf-8"))
    )
]


def clamp(kem_id, secret):
    # RFC 9180 §7.1.2: SerializePrivateKey clamps X25519 keys; the vectors list them unclamped.
    if kem_id != 0x20:
        return secret
    key = bytearray.fromhex(secret)
    key[0] &= 248
    key[31] = (key[31] & 127) | 64
    return key.hex()


def unhex(vector, key):
    return bytes.fromhex(vector[key]) if key in vector else None


@pytest.mark.parametrize("vector", VECTORS)
def test_vectors(vector):
    kem = KEMS[vector["kem_id"]]
    suite = CipherSuite(kem, KDFS[vector["kdf_id"]], AEADS[vector["aead_id"]])
    derived = kem.derive_key_pair(bytes.fromhex(vector["ikmR"]))
    assert derived.to_bytes().hex() == clamp(vector["kem_id"], vector["skRm"])
    assert derived.public_key().to_bytes().hex() == vector["pkRm"]
    private = kem.load_private_bytes(bytes.fromhex(vector["skRm"]))
    assert private.public_key().to_bytes().hex() == vector["pkRm"]
    sender = unhex(vector, "pkSm")
    options = {
        "info": bytes.fromhex(vector["info"]),
        "psk": unhex(vector, "psk"),
        "psk_id": unhex(vector, "psk_id"),
        "sender_public_key": sender and kem.load_public_bytes(sender),
    }
    enc = bytes.fromhex(vector["enc"])
    context = suite.setup_receiver(private, enc, **options)
    for encryption in vector["encryptions"]:
        ciphertext = bytes.fromhex(encryption["ct"])
        aad = bytes.fromhex(encryption["aad"])
        assert (
            context.decrypt(ciphertext, associated_data=aad).hex() == encryption["pt"]
        )
    first = vector["encryptions"][:1]
    for encryption in first:
        opened = suite.decrypt(
            private,
            enc,
            bytes.fromhex(encryption["ct"]),
            associated_data=bytes.fromhex(encryption["aad"]),
            **options,
        )
        assert opened.hex() == encryption["pt"]
    for export in vector["exports"]:
        exporter_context = bytes.fromhex(export["exporter_context"])
        assert (
            context.export(exporter_context, export["L"]).hex()
            == (export["exported_value"])
        )
        assert (
            suite.receive_export(
                private, enc, exporter_context, export["L"], **options
            ).hex()
            == export["exported_value"]
        )


def test_vectors_cover_every_algorithm():
    seen = set()
    for param in VECTORS:
        vector = param.values[0]
        seen.update(
            [
                ("kem", vector["kem_id"]),
                ("kdf", vector["kdf_id"]),
                ("aead", vector["aead_id"]),
            ]
        )
    for kind, table in (("kem", KEMS), ("kdf", KDFS), ("aead", AEADS)):
        assert {(kind, key) for key in table} <= seen


def modes(kem):
    sender = kem.generate()
    yield {}, {}
    psk = {"psk": b"p" * 32, "psk_id": b"id"}
    yield psk, psk
    if kem in DH_KEMS:
        yield {"sender_key": sender}, {"sender_public_key": sender.public_key()}
        yield (
            {"sender_key": sender, **psk},
            {"sender_public_key": sender.public_key(), **psk},
        )


@pytest.mark.parametrize("kem", KEMS.values())
@pytest.mark.parametrize("kdf", KDFS.values())
@pytest.mark.parametrize("aead", AEADS.values())
def test_round_trip(kem, kdf, aead):
    if aead == AEAD.EXPORT_ONLY and kdf not in HKDFS:
        with pytest.raises(ValueError):
            CipherSuite(kem, kdf, aead)
        return
    suite = CipherSuite(kem, kdf, aead)
    assert (suite.kem, suite.kdf, suite.aead) == (kem, kdf, aead)
    recipient = kem.generate()
    mode_list = list(modes(kem)) if kdf == KDF.HKDF_SHA256 else [({}, {})]
    for send, receive in mode_list:
        enc, secret = suite.send_export(
            recipient.public_key(), b"ctx", 48, info=b"info", **send
        )
        assert (
            suite.receive_export(recipient, enc, b"ctx", 48, info=b"info", **receive)
            == secret
        )
        if aead == AEAD.EXPORT_ONLY:
            with pytest.raises(ValueError):
                suite.encrypt(recipient.public_key(), b"m", **send)
            continue
        enc, ciphertext = suite.encrypt(
            recipient.public_key(),
            b"message",
            info=b"info",
            associated_data=b"aad",
            **send,
        )
        assert (
            suite.decrypt(
                recipient,
                enc,
                ciphertext,
                info=b"info",
                associated_data=b"aad",
                **receive,
            )
            == b"message"
        )
        with pytest.raises(InvalidTag):
            suite.decrypt(
                recipient,
                enc,
                ciphertext,
                info=b"other",
                associated_data=b"aad",
                **receive,
            )
        if receive:
            with pytest.raises(InvalidTag):
                suite.decrypt(
                    recipient, enc, ciphertext, info=b"info", associated_data=b"aad"
                )


def test_context_contract():
    kem = KEM.DHKEM_X25519_HKDF_SHA256
    suite = CipherSuite(kem, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)
    recipient = kem.generate()
    enc, sender = suite.setup_sender(recipient.public_key(), info=b"info")
    assert isinstance(sender, SenderContext)
    receiver = suite.setup_receiver(recipient, enc, info=b"info")
    assert isinstance(receiver, ReceiverContext)
    messages = [sender.encrypt(b"m%d" % i, associated_data=b"a") for i in range(3)]
    assert len(set(messages)) == 3
    with pytest.raises(InvalidTag):
        receiver.decrypt(messages[1], associated_data=b"a")
    with pytest.raises(InvalidTag):
        receiver.decrypt(messages[0], associated_data=b"b")
    with pytest.raises(InvalidTag):
        receiver.decrypt(messages[0][:-1], associated_data=b"a")
    assert [receiver.decrypt(m, associated_data=b"a") for m in messages] == [
        b"m0",
        b"m1",
        b"m2",
    ]
    with pytest.raises(InvalidTag):
        receiver.decrypt(messages[2], associated_data=b"a")
    assert sender.export(b"x", 32) == receiver.export(b"x", 32)
    assert sender.export(b"x", 0) == b""
    with pytest.raises(ValueError):
        sender.export(b"x", 255 * 32 + 1)
    for context in (sender, receiver):
        with pytest.raises(TypeError):
            copy.copy(context)
        with pytest.raises(TypeError):
            pickle.dumps(context)
        assert not hasattr(context, "copy")
    with pytest.raises(TypeError):
        sender.encrypt(b"m", b"a")
    with pytest.raises(TypeError):
        sender.encrypt(bytearray(b"m"))


def test_export_only_context():
    kem = KEM.ML_KEM_768
    suite = CipherSuite(kem, KDF.HKDF_SHA512, AEAD.EXPORT_ONLY)
    recipient = kem.generate()
    enc, sender = suite.setup_sender(recipient.public_key())
    receiver = suite.setup_receiver(recipient, enc)
    assert sender.export(b"", 64) == receiver.export(b"", 64)
    algorithm = HMAC.SHA256
    sender_key = algorithm.from_secret(sender.export_secret(b"authentication", 32))
    receiver_key = algorithm.from_secret(receiver.export_secret(b"authentication", 32))
    tag = sender_key.mac(b"message")
    assert receiver_key.verify(tag, b"message")
    assert algorithm.from_bytes(sender.export(b"authentication", 32)).verify(
        tag, b"message"
    )
    enc, sender_secret = suite.send_export_secret(
        recipient.public_key(), b"authentication", 32
    )
    receiver_secret = suite.receive_export_secret(recipient, enc, b"authentication", 32)
    tag = algorithm.from_secret(sender_secret).mac(b"message")
    assert algorithm.from_secret(receiver_secret).verify(tag, b"message")
    assert algorithm.from_bytes(
        suite.receive_export(recipient, enc, b"authentication", 32)
    ).verify(tag, b"message")
    with pytest.raises(ValueError):
        sender.encrypt(b"m")
    with pytest.raises(ValueError):
        receiver.decrypt(bytes(32))


def test_exported_secret_as_psk():
    kem = KEM.ML_KEM_768
    recipient = kem.generate()
    exporter = CipherSuite(kem, KDF.HKDF_SHA512, AEAD.EXPORT_ONLY)
    enc, sender_key = exporter.send_export_secret(recipient.public_key(), b"psk", 32)
    receiver_key = exporter.receive_export_secret(recipient, enc, b"psk", 32)

    suite = CipherSuite(kem, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    enc, ciphertext = suite.encrypt(
        recipient.public_key(), b"message", psk=sender_key, psk_id=b"session"
    )
    assert (
        suite.decrypt(recipient, enc, ciphertext, psk=receiver_key, psk_id=b"session")
        == b"message"
    )


@pytest.mark.parametrize("kem", KEMS.values())
def test_keys(kem):
    key = kem.generate()
    assert isinstance(key, HpkePrivateKey)
    assert isinstance(key.public_key(), HpkePublicKey)
    assert key.kem == kem == key.public_key().kem
    loaded = kem.load_private_bytes(key.to_bytes())
    assert loaded.to_bytes() == key.to_bytes()
    assert loaded.public_key().to_bytes() == key.public_key().to_bytes()
    public = kem.load_public_bytes(key.public_key().to_bytes())
    assert public.to_bytes() == key.public_key().to_bytes()
    assert kem.generate().to_bytes() != key.to_bytes()
    assert kem.derive_key_pair(b"i" * 64).to_bytes() == (
        kem.derive_key_pair(b"i" * 64).to_bytes()
    )
    assert key.to_bytes().hex() not in repr(key)
    for obj in (key, key.public_key()):
        with pytest.raises(TypeError):
            copy.copy(obj)
        with pytest.raises(TypeError):
            pickle.dumps(obj)
    with pytest.raises(ValueError):
        kem.load_private_bytes(key.to_bytes()[:-1])
    with pytest.raises(ValueError):
        kem.load_public_bytes(key.public_key().to_bytes() + b"\0")
    with pytest.raises(TypeError):
        kem.load_private_bytes(bytearray(key.to_bytes()))


def test_validation():
    kem = KEM.DHKEM_X25519_HKDF_SHA256
    suite = CipherSuite(kem, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    recipient = kem.generate()
    public = recipient.public_key()
    other = KEM.DHKEM_P256_HKDF_SHA256.generate()
    with pytest.raises(ValueError):
        suite.encrypt(other.public_key(), b"m")
    with pytest.raises(ValueError):
        suite.encrypt(public, b"m", sender_key=other)
    for psk, psk_id in (
        (b"p", None),
        (None, b"i"),
        (b"", b"i"),
        (b"p", b""),
        (b"", b""),
    ):
        with pytest.raises(ValueError):
            suite.encrypt(public, b"m", psk=psk, psk_id=psk_id)
    with pytest.raises(InvalidTag, match="encapsulated key"):
        suite.decrypt(recipient, b"short", bytes(32))
    pq = CipherSuite(KEM.ML_KEM_768, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    pq_key = KEM.ML_KEM_768.generate()
    with pytest.raises(ValueError):
        pq.encrypt(pq_key.public_key(), b"m", sender_key=pq_key)
    with pytest.raises(ValueError):
        pq.setup_receiver(pq_key, bytes(1088), sender_public_key=pq_key.public_key())
    with pytest.raises(ValueError):
        suite.setup_sender(public)[1].export(b"", 2**40)
    shake = CipherSuite(kem, KDF.SHAKE128, AEAD.AES_128_GCM)
    big = bytes(65536)
    for options in (
        {"info": big},
        {"psk": big, "psk_id": b"i"},
        {"psk": b"p", "psk_id": big},
    ):
        with pytest.raises(ValueError):
            shake.setup_sender(public, **options)
    enc, _ = shake.setup_sender(public, info=bytes(65535))
    assert shake.setup_receiver(recipient, enc, info=bytes(65535))
    with pytest.raises(TypeError):
        suite.encrypt(public, b"m", b"info")
    with pytest.raises(TypeError):
        suite.encrypt(public, b"m", info=bytearray(b"info"))
    with pytest.raises(TypeError):
        suite.encrypt(public.to_bytes(), b"m")
    with pytest.raises(TypeError):
        CipherSuite(kem, KDF.HKDF_SHA256, "AES_128_GCM")
    assert suite == CipherSuite(kem, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
    assert hash(suite) == hash(CipherSuite(kem, KDF.HKDF_SHA256, AEAD.AES_128_GCM))

from typing import ParamSpec

import pytest
from oxcrypto import InvalidTag, SecretBytes
from oxcrypto.aead import AEADKey
from oxcrypto.aead.aes_gcm import AES_GCM, AESGCMKey
from oxcrypto.aead.aes_siv import AES_SIV
from oxcrypto.cipher.aes import AES
from oxcrypto.cipher.ctr import CTR
from oxcrypto.cose.encrypt import COSE_ENC
from oxcrypto.cose.mac import COSE_MAC
from oxcrypto.exchange.bign import BIGN
from oxcrypto.exchange.ecdh import ECDH
from oxcrypto.exchange.x448 import X448
from oxcrypto.exchange.x25519 import X25519
from oxcrypto.jose.jwe import JWE, JWE_ENC
from oxcrypto.jose.jws import JWS
from oxcrypto.kdf import KeyDerivationFunction
from oxcrypto.kdf.ansi_x963_kdf import ANSI_X963_KDF
from oxcrypto.kdf.bake_kdf import BAKE_KDF, BELT_KEYREP
from oxcrypto.kdf.hkdf import HKDF
from oxcrypto.kdf.kbkdf import KBKDF
from oxcrypto.kdf.one_step_kdf import ONE_STEP_KDF
from oxcrypto.kem.ml_kem import ML_KEM
from oxcrypto.keywrap import KeyWrapAlgorithm
from oxcrypto.keywrap.aes_kw import AES_KW
from oxcrypto.keywrap.belt_kwp import BELT_KWP
from oxcrypto.mac import MACAlgorithm
from oxcrypto.mac.cmac import CMAC
from oxcrypto.mac.hmac import HMAC
from oxcrypto.oprf.oprf import OPRF
from oxcrypto.oprf.poprf import POPRF
from oxcrypto.oprf.voprf import VOPRF
from oxcrypto.otp.hotp import HOTP
from oxcrypto.otp.totp import TOTP
from oxcrypto.pake.opaque import OPAQUE
from oxcrypto.password.argon2 import ARGON2, Parameters
from oxcrypto.password.balloon import BALLOON
from oxcrypto.password.bcrypt_pbkdf import BCRYPT_PBKDF
from oxcrypto.password.pbkdf2 import PBKDF2
from oxcrypto.password.scrypt import SCRYPT
from oxcrypto.password.yescrypt import YESCRYPT
from oxcrypto.stream.chacha20 import CHACHA

P = ParamSpec("P")


def derive_key[**P](
    kdf: KeyDerivationFunction[P],
    secret: SecretBytes,
    /,
    *args: P.args,
    **kwargs: P.kwargs,
) -> SecretBytes:
    return kdf.derive_secret(secret, *args, **kwargs)


def seal[**P](key: AEADKey[P], /, *args: P.args, **kwargs: P.kwargs) -> bytes:
    return key.encrypt(*args, **kwargs)


def assert_same_secret(secret: SecretBytes, expected: bytes):
    tag = HMAC.SHA256.from_secret(secret).mac(b"message")
    assert HMAC.SHA256.from_bytes(expected).verify(tag, b"message")


def session_key(secret: SecretBytes) -> AESGCMKey:
    material = derive_key(HKDF.SHA256, secret, info=b"session key", length=32)
    return AES_GCM.AES256.from_secret(material)


def test_opaque_keys_in_jose_and_cose():
    recipient = ML_KEM.ML_KEM_768.generate()
    encapsulation, sender = recipient.public_key().encapsulate_secret()
    receiver = recipient.decapsulate_secret(encapsulation)

    def keys(info: bytes) -> tuple[SecretBytes, SecretBytes]:
        return (
            HKDF.SHA256.derive_secret(sender, info=info, length=32),
            HKDF.SHA256.derive_secret(receiver, info=info, length=32),
        )

    payload = b"message"
    outgoing, incoming = keys(b"JWS HS256")
    signed = JWS.HS256.sign(payload, outgoing)
    assert JWS.HS256.verify(signed, incoming)
    outgoing, incoming = keys(b"JWE A256GCM")
    token = JWE.DIR.encrypt(payload, outgoing, enc=JWE_ENC.A256GCM)
    assert JWE.DIR.decrypt(token, incoming, enc=JWE_ENC.A256GCM) == payload
    outgoing, incoming = keys(b"COSE HMAC 256/256")
    tagged = COSE_MAC.HMAC_256_256.mac0(payload, outgoing)
    assert COSE_MAC.HMAC_256_256.verify0(tagged, incoming)
    outgoing, incoming = keys(b"COSE A256GCM")
    encrypted = COSE_ENC.A256GCM.encrypt0(payload, outgoing)
    assert COSE_ENC.A256GCM.decrypt0(encrypted, incoming) == payload


def test_opaque_otp_secrets():
    alice, bob = X25519.X25519.generate(), X25519.X25519.generate()
    sender, receiver = (
        HKDF.SHA256.derive_secret(shared, info=b"otp seed", length=32)
        for shared in (
            alice.exchange_secret(bob.public_key()),
            bob.exchange_secret(alice.public_key()),
        )
    )
    hotp = HOTP.SHA256.generate(sender, counter=7)
    assert HOTP.SHA256.verify(hotp, receiver, counter=7)
    assert HOTP.SHA256.match(hotp, receiver, counter=7) == 7
    totp = TOTP.SHA256.generate(sender, time=210)
    assert TOTP.SHA256.verify(totp, receiver, time=210, skew=0)
    assert TOTP.SHA256.match(totp, receiver, time=210, skew=0) == 7


def test_kem_to_aead():
    recipient = ML_KEM.ML_KEM_768.generate()
    ciphertext, sender_secret = recipient.public_key().encapsulate_secret()
    recipient_secret = recipient.decapsulate_secret(ciphertext)
    sender_key = session_key(sender_secret)
    recipient_key = session_key(recipient_secret)
    nonce = bytes(12)

    assert (
        recipient_key.decrypt(nonce, seal(sender_key, nonce, b"message")) == b"message"
    )
    selector = AES_GCM.AES256
    sender_material, recipient_material = (
        derive_key(HKDF.SHA256, secret, info=b"detached session key", length=32)
        for secret in (sender_secret, recipient_secret)
    )
    ciphertext, tag = selector.encrypt_detached(sender_material, nonce, b"detached")
    assert (
        selector.decrypt_detached(recipient_material, nonce, ciphertext, tag)
        == b"detached"
    )
    sender_siv = AES_SIV.AES256.from_secret(
        derive_key(HKDF.SHA256, sender_secret, info=b"SIV session key", length=64)
    )
    recipient_siv = AES_SIV.AES256.from_secret(
        derive_key(HKDF.SHA256, recipient_secret, info=b"SIV session key", length=64)
    )
    associated_data = (b"header",)
    sealed = seal(sender_siv, b"message", associated_data=associated_data)
    assert recipient_siv.decrypt(sealed, associated_data=associated_data) == b"message"
    with pytest.raises(TypeError):
        bytes(sender_secret)
    with pytest.raises(InvalidTag, match="ciphertext"):
        recipient.decapsulate_secret(b"")
    with pytest.raises(ValueError, match="key"):
        AES_GCM.AES256.from_secret(HKDF.SHA256.derive_secret(sender_secret, length=16))


@pytest.mark.parametrize("algorithm", [X25519.X25519, X448.X448, ECDH.P256, BIGN.P256])
def test_key_exchange_to_aead_matches_bytes_api(algorithm):
    alice = algorithm.generate()
    bob = algorithm.generate()
    secret = alice.exchange_secret(bob.public_key())
    legacy_material = HKDF.SHA256.derive(
        bob.exchange(alice.public_key()), info=b"session key", length=32
    )
    legacy_key = AES_GCM.AES256.from_bytes(legacy_material)
    nonce = bytes(12)

    assert session_key(secret).encrypt(nonce, b"message") == legacy_key.encrypt(
        nonce, b"message"
    )


@pytest.mark.parametrize("algorithm", [HMAC.SHA256, CMAC.AES256])
def test_kem_to_mac(algorithm: MACAlgorithm):
    recipient = ML_KEM.ML_KEM_768.generate()
    ciphertext, sender_secret = recipient.public_key().encapsulate_secret()
    recipient_secret = recipient.decapsulate_secret(ciphertext)
    sender_key, recipient_key = (
        algorithm.from_secret(
            HKDF.SHA256.derive_secret(secret, info=b"authentication key", length=32)
        )
        for secret in (sender_secret, recipient_secret)
    )

    tag = sender_key.mac(b"message")
    assert recipient_key.verify(tag, b"message") is True
    assert recipient_key.verify(tag, b"other") is False


def test_key_exchange_to_block_cipher():
    alice = X25519.X25519.generate()
    bob = X25519.X25519.generate()
    secrets = (
        alice.exchange_secret(bob.public_key()),
        bob.exchange_secret(alice.public_key()),
    )
    sender_key, recipient_key = (
        AES.AES256.from_secret(
            HKDF.SHA256.derive_secret(secret, info=b"cipher key", length=32)
        )
        for secret in secrets
    )

    mode = CTR.CTR128BE
    iv = bytes(16)
    ciphertext = mode.encrypt(sender_key, b"message", iv=iv)
    assert mode.decrypt(recipient_key, ciphertext, iv=iv) == b"message"


def test_key_exchange_to_stream_cipher():
    alice = X25519.X25519.generate()
    bob = X25519.X25519.generate()
    sender_key, recipient_key = (
        CHACHA.CHACHA20.from_secret(
            HKDF.SHA256.derive_secret(secret, info=b"stream key", length=32)
        )
        for secret in (
            alice.exchange_secret(bob.public_key()),
            bob.exchange_secret(alice.public_key()),
        )
    )

    nonce = bytes(12)
    ciphertext = sender_key.apply_keystream(nonce, b"message")
    assert recipient_key.new(nonce).apply_keystream(ciphertext) == b"message"


@pytest.mark.parametrize(
    "wrapper", [AES_KW.KW_AES256, AES_KW.KWP_AES256, BELT_KWP.BELT_KWP]
)
def test_wrapped_key_composition(wrapper: KeyWrapAlgorithm[[]]):
    recipient = ML_KEM.ML_KEM_768.generate()
    ciphertext, sender = recipient.public_key().encapsulate_secret()
    receiver = recipient.decapsulate_secret(ciphertext)
    sender_kek, receiver_kek = (
        HKDF.SHA256.derive_secret(secret, info=b"wrapping key", length=32)
        for secret in (sender, receiver)
    )
    material = HKDF.SHA256.derive_secret(sender, info=b"session key", length=32)

    wrapped = wrapper.wrap(sender_kek, material)
    sender_key = AES_GCM.AES256.from_secret(material)
    receiver_key = AES_GCM.AES256.from_secret(
        wrapper.unwrap_secret(receiver_kek, wrapped)
    )

    nonce = bytes(12)
    assert (
        receiver_key.decrypt(nonce, sender_key.encrypt(nonce, b"message")) == b"message"
    )


@pytest.mark.parametrize(
    ("kdf", "options"),
    [
        (ANSI_X963_KDF.SHA256, {"info": b"context", "length": 32}),
        (ONE_STEP_KDF.SHA256, {"info": b"context", "length": 32}),
        (BAKE_KDF.BAKE_KDF, {"info": b"context", "number": 1}),
        (
            BELT_KEYREP.BELT_KEYREP,
            {"level": bytes(12), "header": bytes(16), "length": 32},
        ),
    ],
)
def test_kdf_secret_matches_bytes(kdf, options):
    alice = X25519.X25519.generate()
    bob = X25519.X25519.generate()
    sender = kdf.derive_secret(alice.exchange_secret(bob.public_key()), **options)
    receiver = kdf.derive(bob.exchange(alice.public_key()), **options)

    tag = HMAC.SHA256.from_secret(sender).mac(b"message")
    assert HMAC.SHA256.from_bytes(receiver).verify(tag, b"message")


@pytest.mark.parametrize("mode", ["counter", "feedback", "double_pipeline"])
def test_kbkdf_secret_matches_bytes(mode):
    alice = X25519.X25519.generate()
    bob = X25519.X25519.generate()
    kdf = KBKDF.HMAC_SHA256
    sender = getattr(kdf, mode).derive_secret(
        alice.exchange_secret(bob.public_key()), length=32
    )
    receiver = getattr(kdf, mode).derive(bob.exchange(alice.public_key()), length=32)

    tag = HMAC.SHA256.from_secret(sender).mac(b"message")
    assert HMAC.SHA256.from_bytes(receiver).verify(tag, b"message")


SALT = bytes(16)


@pytest.mark.parametrize(
    ("kdf", "options"),
    [
        (ARGON2.ARGON2ID, {"params": Parameters(8, 1, 1), "length": 32}),
        (BALLOON.BALLOON, {"space_cost": 8, "time_cost": 1, "parallelism": 1}),
        (BCRYPT_PBKDF.BCRYPT_PBKDF, {"rounds": 1, "length": 32}),
        (PBKDF2.PBKDF2_SHA256, {"rounds": 1, "length": 32}),
        (PBKDF2.PBKDF2_SHA3_256, {"rounds": 1, "length": 32}),
        (SCRYPT.SCRYPT, {"log_n": 1, "r": 1, "p": 1, "length": 32}),
        (YESCRYPT.YESCRYPT, {"n": 16, "r": 1, "p": 1, "length": 32}),
    ],
)
def test_password_secret_matches_bytes(kdf, options):
    secret = kdf.derive_secret(b"pw", salt=SALT, **options)
    assert_same_secret(secret, kdf.derive(b"pw", salt=SALT, **options))


@pytest.mark.parametrize("selector", [OPRF, VOPRF, POPRF])
def test_oprf_secret_matches_bytes(selector):
    algorithm = selector.RISTRETTO255_SHA512
    key = algorithm.generate()
    output = key.evaluate(b"input")
    assert_same_secret(key.evaluate_secret(b"input"), output)
    client = algorithm.blind(b"input")
    evaluated = key.blind_evaluate(client.blinded_element)
    arguments = (
        (evaluated,) if isinstance(evaluated, bytes) else (*evaluated, key.public_key())
    )
    assert_same_secret(client.finalize_secret(*arguments), output)
    with pytest.raises(ValueError):
        client.finalize(*arguments)


def test_opaque_secret_matches_bytes():
    suite = OPAQUE.RISTRETTO255_SHA512
    setup = suite.generate()
    client, request = suite.start_registration(b"pw")
    response = setup.registration_response(request, credential_identifier=b"id")
    record, registered = client.finish_secret(b"pw", response, ksf=None)

    client, ke1 = suite.start_login(b"pw")
    server, ke2 = setup.start_login(record, ke1, credential_identifier=b"id")
    restored = suite.load_client_login(client.to_bytes())
    restored_server = suite.load_server_login(server.to_bytes())
    ke3, session_key, export_key = restored.finish(b"pw", ke2, ksf=None)
    assert restored_server.finish(ke3) == session_key
    # The export key is the one set at registration.
    assert_same_secret(registered, export_key)
    ke3, *secrets = client.finish_secret(b"pw", ke2, ksf=None)
    for secret, expected in zip(secrets, (session_key, export_key), strict=True):
        assert_same_secret(secret, expected)
    assert_same_secret(server.finish_secret(ke3), session_key)

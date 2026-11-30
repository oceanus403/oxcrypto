"""Static interoperability checks for the public structural types."""

from oxcrypto import SecretBytes
from oxcrypto.aead import AEADKey
from oxcrypto.aead.aes_gcm import AES_GCM, AESGCMKey
from oxcrypto.aead.aes_siv import AESSIVKey
from oxcrypto.batch import digest_many, sign_many, verify_many
from oxcrypto.cose.key import COSE_KEY
from oxcrypto.exchange import KeyExchangePrivateKey
from oxcrypto.exchange.x25519 import X25519PrivateKey, X25519PublicKey
from oxcrypto.hash import HashAlgorithm, HashState
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.jose.jwk import JWK
from oxcrypto.kdf import KeyDerivationFunction
from oxcrypto.kdf.hkdf import HKDF
from oxcrypto.kdf.kbkdf import KBKDF
from oxcrypto.kem import DecapsulationKey, EncapsulationKey
from oxcrypto.kem.ml_kem import MLKEMPrivateKey
from oxcrypto.keywrap import KeyWrapAlgorithm
from oxcrypto.keywrap.aes_kw import AES_KW
from oxcrypto.keywrap.belt_kwp import BELT_KWP
from oxcrypto.mac import MACAlgorithm, MACKey
from oxcrypto.mac.cmac import CMAC
from oxcrypto.mac.hmac import HMAC
from oxcrypto.password import PasswordHasher, PasswordVerifier
from oxcrypto.password.argon2 import ARGON2
from oxcrypto.password.legacy_crypt import LEGACY_CRYPT
from oxcrypto.secret import SecretKeyFactory, derive_key
from oxcrypto.signature import SigningKey, VerifyingKey
from oxcrypto.signature.ed25519 import Ed25519PrivateKey
from oxcrypto.stream.chacha20 import CHACHA, ChaChaKey
from oxcrypto.xof import XOFAlgorithm
from oxcrypto.xof.shake import SHAKE


def import_key[K](factory: SecretKeyFactory[K], secret: SecretBytes) -> K:
    return factory.from_secret(secret)


def check_key_factories(secret: SecretBytes) -> tuple[AESGCMKey, MACKey, ChaChaKey]:
    return (
        import_key(AES_GCM.AES256, secret),
        import_key(HMAC.SHA256, secret),
        import_key(CHACHA.CHACHA20, secret),
    )


def check_kbkdf_modes(
    secret: SecretBytes,
) -> tuple[SecretBytes, SecretBytes, SecretBytes]:
    selector = KBKDF.HMAC_SHA256
    return (
        derive(selector.counter, secret, length=32),
        derive(selector.feedback, secret, length=32, iv=bytes(32)),
        derive(selector.double_pipeline, secret, length=32, use_counter=False),
    )


def derive[**P](
    kdf: KeyDerivationFunction[P],
    secret: SecretBytes,
    /,
    *args: P.args,
    **kwargs: P.kwargs,
) -> SecretBytes:
    return kdf.derive_secret(secret, *args, **kwargs)


def seal[**P](key: AEADKey[P], /, *args: P.args, **kwargs: P.kwargs) -> bytes:
    return key.encrypt(*args, **kwargs)


def transport[**P](
    wrapper: KeyWrapAlgorithm[P],
    secret: SecretBytes,
    /,
    *args: P.args,
    **kwargs: P.kwargs,
) -> SecretBytes:
    wrapped = wrapper.wrap(secret, secret, *args, **kwargs)
    return wrapper.unwrap_secret(secret, wrapped, *args, **kwargs)


def check_keys(
    mlkem: MLKEMPrivateKey,
    x25519: X25519PrivateKey,
    ed25519: Ed25519PrivateKey,
    gcm: AESGCMKey,
    siv: AESSIVKey,
) -> tuple[SecretBytes, SecretBytes, bytes, bytes, bool]:
    recipient: DecapsulationKey = mlkem
    public: EncapsulationKey = recipient.public_key()
    ciphertext, _ = public.encapsulate_secret()
    exchange: KeyExchangePrivateKey[X25519PublicKey] = x25519
    signer: SigningKey[[]] = ed25519
    verifier: VerifyingKey[[]] = ed25519.public_key()
    return (
        transport(AES_KW.KW_AES256, recipient.decapsulate_secret(ciphertext)),
        transport(
            BELT_KWP.BELT_KWP,
            derive(
                HKDF.SHA256, exchange.exchange_secret(exchange.public_key()), length=32
            ),
            header=bytes(16),
        ),
        seal(gcm, bytes(12), b"data"),
        seal(siv, b"data", associated_data=(b"header",)),
        verifier.verify(signer.sign(b"data"), b"data"),
    )


def check_hashes() -> tuple[bytes, bytes]:
    algorithm: HashAlgorithm = SHA2.SHA256
    state: HashState = algorithm.new()
    state.update(b"data")
    xof: XOFAlgorithm = SHAKE.SHAKE256
    return state.digest(), xof.digest_chunks([b"data"], 32)


def check_passwords(password: bytes, legacy_record: str) -> tuple[bool, bool]:
    hasher: PasswordHasher = ARGON2.ARGON2ID
    legacy: PasswordVerifier = LEGACY_CRYPT.MD5_CRYPT
    return hasher.verify(password, hasher.hash(password)), legacy.verify(
        password, legacy_record
    )


def check_macs(secret: SecretBytes) -> list[bytes]:
    algorithms: tuple[MACAlgorithm, ...] = (HMAC.SHA256, CMAC.AES128)
    return [algorithm.from_secret(secret).mac(b"data") for algorithm in algorithms]


def check_key_codecs(jwk: str, cose_key: bytes) -> bool:
    signer = JWK.ED25519.load_private(jwk)
    verifier = COSE_KEY.ED25519.load_public(cose_key)
    message = b"data"
    return verifier.verify(signer.sign(message), message)


def check_batch(signer: Ed25519PrivateKey) -> tuple[list[bytes], list[bool]]:
    messages = [b"message"]
    signed = sign_many(signer, messages, context=b"records")
    return (
        digest_many(SHA2.SHA256, messages),
        verify_many(signer.public_key(), zip(signed, messages), context=b"records"),
    )


def check_composition(secret: SecretBytes) -> AESGCMKey:
    return derive_key(AES_GCM.AES256, HKDF.SHA256, secret, length=32)

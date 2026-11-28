import pytest
from oxcrypto.aead.aes_gcm import AES_GCM
from oxcrypto.kdf.hkdf import HKDF
from oxcrypto.kem.ml_kem import ML_KEM
from oxcrypto.mac.hmac import HMAC
from oxcrypto.secret import derive_key


def test_compose_kem_kdf_and_aead():
    recipient = ML_KEM.ML_KEM_768.generate()
    encapsulation, sender_secret = recipient.public_key().encapsulate_secret()
    recipient_secret = recipient.decapsulate_secret(encapsulation)
    options = {"info": b"example/v1/aead", "length": 32}
    sender_key = derive_key(AES_GCM.AES256, HKDF.SHA256, sender_secret, **options)
    recipient_key = derive_key(AES_GCM.AES256, HKDF.SHA256, recipient_secret, **options)
    nonce = bytes(12)
    assert recipient_key.decrypt(nonce, sender_key.encrypt(nonce, b"data")) == b"data"


def test_compose_mac_and_preserve_destination_key_length_validation():
    _, secret = ML_KEM.ML_KEM_768.generate().public_key().encapsulate_secret()
    selector = HMAC.SHA256
    kdf = HKDF.SHA256
    mac = derive_key(selector, kdf, secret, info=b"mac", length=32)
    assert mac.mac(b"data") == selector.from_secret(
        kdf.derive_secret(secret, info=b"mac", length=32)
    ).mac(b"data")
    with pytest.raises(ValueError):
        derive_key(AES_GCM.AES256, kdf, secret, length=31)

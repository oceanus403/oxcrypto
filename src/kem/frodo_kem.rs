use frodo_kem::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use zeroize::Zeroizing;

use super::template::{Backend, Public, Secret, kem, os_rng};

pub(super) struct Frodo(Algorithm);

// frodo-kem 0.1.0 marks `DecryptionKey`/`SharedSecret` `ZeroizeOnDrop` without a `Drop`
// impl, so the binding wraps them in `Zeroizing`.
struct Private(Zeroizing<DecryptionKey>);
struct PublicKey(EncryptionKey);

impl Secret for Private {
    fn public_key(&self) -> Box<dyn Public> {
        let key = self
            .0
            .algorithm()
            .encryption_key_from_decryption_key(&self.0);
        Box::new(PublicKey(key))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let algorithm = self.0.algorithm();
        let ciphertext = algorithm.ciphertext_from_bytes(ciphertext).ok()?;
        let (shared, message) = algorithm.decapsulate(&self.0, &ciphertext).ok()?;
        let (shared, _message) = (Zeroizing::new(shared), Zeroizing::new(message));
        Some(Zeroizing::new(shared.value().to_vec()))
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.value().to_vec())
    }
}

impl Public for PublicKey {
    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (ciphertext, shared): (Ciphertext, _) = self
            .0
            .encapsulate_with_rng(&mut os_rng())
            .expect("encapsulation key matches its algorithm");
        let shared = Zeroizing::new(shared);
        (
            ciphertext.value().to_vec(),
            Zeroizing::new(shared.value().to_vec()),
        )
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.value().to_vec()
    }
}

impl Backend for Frodo {
    fn generate(&self) -> Result<Box<dyn Secret>, getrandom::Error> {
        let (_, key) = self.0.generate_keypair(&mut os_rng());
        Ok(Box::new(Private(Zeroizing::new(key))))
    }

    fn load_private(&self, data: &[u8]) -> Option<Box<dyn Secret>> {
        let key = self.0.decryption_key_from_bytes(data).ok()?;
        Some(Box::new(Private(Zeroizing::new(key))))
    }

    fn load_public(&self, data: &[u8]) -> Option<Box<dyn Public>> {
        Some(Box::new(PublicKey(
            self.0.encryption_key_from_bytes(data).ok()?,
        )))
    }
}

kem! {
    /// FrodoKEM (ISO/IEC 18033-2 amendment draft) and its ephemeral eFrodoKEM variants.
    /// Private keys serialize in the full FrodoKEM encoding.
    FrodoKem, "FRODOKEM", FrodoKemPrivateKey, "FrodoKEMPrivateKey", FrodoKemPublicKey,
    "FrodoKEMPublicKey", "oxcrypto.kem.frodo_kem" {
        FrodoKem640Aes = "FRODOKEM_640_AES" => &Frodo(Algorithm::FrodoKem640Aes),
        FrodoKem976Aes = "FRODOKEM_976_AES" => &Frodo(Algorithm::FrodoKem976Aes),
        FrodoKem1344Aes = "FRODOKEM_1344_AES" => &Frodo(Algorithm::FrodoKem1344Aes),
        FrodoKem640Shake = "FRODOKEM_640_SHAKE" => &Frodo(Algorithm::FrodoKem640Shake),
        FrodoKem976Shake = "FRODOKEM_976_SHAKE" => &Frodo(Algorithm::FrodoKem976Shake),
        FrodoKem1344Shake = "FRODOKEM_1344_SHAKE" => &Frodo(Algorithm::FrodoKem1344Shake),
        EfrodoKem640Aes = "EFRODOKEM_640_AES" => &Frodo(Algorithm::EphemeralFrodoKem640Aes),
        EfrodoKem976Aes = "EFRODOKEM_976_AES" => &Frodo(Algorithm::EphemeralFrodoKem976Aes),
        EfrodoKem1344Aes = "EFRODOKEM_1344_AES" => &Frodo(Algorithm::EphemeralFrodoKem1344Aes),
        EfrodoKem640Shake = "EFRODOKEM_640_SHAKE" => &Frodo(Algorithm::EphemeralFrodoKem640Shake),
        EfrodoKem976Shake = "EFRODOKEM_976_SHAKE" => &Frodo(Algorithm::EphemeralFrodoKem976Shake),
        EfrodoKem1344Shake =
            "EFRODOKEM_1344_SHAKE" => &Frodo(Algorithm::EphemeralFrodoKem1344Shake),
    }
}

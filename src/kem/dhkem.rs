use dhkem::{Expander, X25519DecapsulationKey, X25519EncapsulationKey, X25519Kem};
use kem::{Decapsulator, Encapsulate, Generate, KeyExport, KeyInit, TryDecapsulate};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::template::{Backend, Public, Secret, kem, os_rng};

pub(super) struct X25519;

struct Private(X25519DecapsulationKey);
struct PublicKey(X25519EncapsulationKey);

/// RFC 9180 §4.1 `ExtractAndExpand(dh, enc || pkR)` with HKDF-SHA256.
fn extract_and_expand(dh: &[u8], enc: &[u8], public: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut shared = Zeroizing::new(vec![0; 32]);
    Expander::<Sha256>::new_labeled_hpke::<X25519Kem>(b"", b"eae_prk", dh)
        .and_then(|prk| {
            prk.expand_labeled_hpke::<X25519Kem>(
                b"shared_secret",
                &[enc, public].concat(),
                &mut shared,
            )
        })
        .expect("fixed-size HPKE labels fit HKDF limits");
    shared
}

impl Secret for Private {
    fn public_key(&self) -> Box<dyn Public> {
        Box::new(PublicKey(*self.0.encapsulation_key()))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let ciphertext = ciphertext.try_into().ok()?;
        let dh = Zeroizing::new(self.0.try_decapsulate(ciphertext).ok()?);
        let public = self.0.encapsulation_key().to_bytes();
        Some(extract_and_expand(&dh, ciphertext, &public))
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(Zeroizing::new(self.0.to_bytes()).to_vec())
    }
}

impl Public for PublicKey {
    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (ciphertext, dh) = self.0.encapsulate_with_rng(&mut os_rng());
        let dh = Zeroizing::new(dh);
        let shared = extract_and_expand(&dh, &ciphertext, &self.0.to_bytes());
        (ciphertext.to_vec(), shared)
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl Backend for X25519 {
    fn generate(&self) -> Result<Box<dyn Secret>, getrandom::Error> {
        Ok(Box::new(Private(X25519DecapsulationKey::try_generate()?)))
    }

    fn load_private(&self, data: &[u8]) -> Option<Box<dyn Secret>> {
        Some(Box::new(Private(
            X25519DecapsulationKey::new_from_slice(data).ok()?,
        )))
    }

    fn load_public(&self, data: &[u8]) -> Option<Box<dyn Public>> {
        let point = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(data).ok()?);
        // RFC 9180 §7.1.4: a low-order key makes every DH output all-zero, so
        // `encapsulate` would derive the shared secret from public values only.
        x25519_dalek::StaticSecret::from([1; 32])
            .diffie_hellman(&point)
            .was_contributory()
            .then(|| Box::new(PublicKey(X25519EncapsulationKey::from(point))) as Box<dyn Public>)
    }
}

kem! {
    /// DHKEM (RFC 9180 §4.1). `decapsulate` and `encapsulate` return the HKDF-derived
    /// `shared_secret`, not the raw Diffie-Hellman output.
    DhKem, "DHKEM", DhKemPrivateKey, "DHKEMPrivateKey", DhKemPublicKey, "DHKEMPublicKey",
    "oxcrypto.kem.dhkem" {
        X25519HkdfSha256 = "X25519_HKDF_SHA256" => &X25519,
    }
}

use fn_dsa::{
    CryptoRng, DomainContext, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator,
    KeyPairGeneratorStandard, RngCore, RngError, SigningKey, SigningKeyStandard, VerifyingKey,
    VerifyingKeyStandard, sign_key_size, signature_size, vrfy_key_size,
};
use pkcs8::{Document, SecretDocument};
use pyo3::prelude::*;
use zeroize::Zeroizing;

use super::template::{Ops, Public, Secret, raw_signature_keys, value_error};

/// FN-DSA (draft FIPS 206) signatures over the pure (raw message) interface.
#[pyclass(
    name = "FN_DSA",
    module = "oxcrypto.signature.fn_dsa",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    #[pyo3(name = "FN_DSA_512")]
    FnDsa512,
    #[pyo3(name = "FN_DSA_1024")]
    FnDsa1024,
}

impl Variant {
    fn ops(self) -> &'static dyn Ops {
        match self {
            Self::FnDsa512 => &Logn(FN_DSA_LOGN_512),
            Self::FnDsa1024 => &Logn(FN_DSA_LOGN_1024),
        }
    }
}

raw_signature_keys!(
    Variant,
    PrivateKey,
    "FNDSAPrivateKey",
    PublicKey,
    "FNDSAPublicKey",
    "oxcrypto.signature.fn_dsa",
    {},
    {},
    {}
);

const NO_DER: &str = "FN-DSA has no standardized PKCS#8 or SPKI encoding yet";

/// Operating system CSPRNG behind the `rand_core` 0.6 traits that `fn-dsa` uses.
struct OsRng;

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    // shortcut: an OS CSPRNG failure panics (PanicException), as `fn-dsa` calls the infallible API.
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("operating system CSPRNG failed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for OsRng {}

/// The encoded signing key; it is decoded (and the decoded form zeroized on drop) per call.
struct Signer(Zeroizing<Vec<u8>>);

struct Verifier(Vec<u8>);

struct Logn(u32);

impl Signer {
    fn decode(&self) -> SigningKeyStandard {
        SigningKeyStandard::decode(&self.0).expect("validated at load")
    }
}

impl Secret for Signer {
    fn public(&self) -> Box<dyn Public> {
        let key = self.decode();
        let mut public = vec![0; vrfy_key_size(key.get_logn())];
        key.to_verifying_key(&mut public);
        Box::new(Verifier(public))
    }

    fn sign(&self, message: &[u8], context: &[u8], deterministic: bool) -> PyResult<Vec<u8>> {
        if deterministic {
            return Err(value_error("FN-DSA has no deterministic signing mode"));
        }
        if context.len() > 255 {
            return Err(value_error("FN-DSA context must be at most 255 bytes"));
        }
        let mut key = self.decode();
        let mut signature = vec![0; signature_size(key.get_logn())];
        key.sign(
            &mut OsRng,
            &DomainContext(context),
            &HASH_ID_RAW,
            message,
            &mut signature,
        )
        .ok_or_else(|| value_error("FN-DSA signing failed"))?;
        Ok(signature)
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.0.clone()
    }

    fn to_pkcs8(&self) -> PyResult<SecretDocument> {
        Err(value_error(NO_DER))
    }
}

impl Public for Verifier {
    fn verify(&self, signature: &[u8], message: &[u8], context: &[u8]) -> bool {
        context.len() <= 255
            && VerifyingKeyStandard::decode(&self.0).is_some_and(|key| {
                key.verify(signature, &DomainContext(context), &HASH_ID_RAW, message)
            })
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn to_spki(&self) -> PyResult<Document> {
        Err(value_error(NO_DER))
    }
}

impl Ops for Logn {
    fn generate(&self) -> PyResult<Box<dyn Secret>> {
        let mut private = Zeroizing::new(vec![0; sign_key_size(self.0)]);
        let mut public = vec![0; vrfy_key_size(self.0)];
        KeyPairGeneratorStandard::default().keygen(self.0, &mut OsRng, &mut private, &mut public);
        Ok(Box::new(Signer(private)))
    }

    fn load_private(&self, data: &[u8]) -> PyResult<Box<dyn Secret>> {
        match SigningKeyStandard::decode(data) {
            Some(key) if key.get_logn() == self.0 => {
                Ok(Box::new(Signer(Zeroizing::new(data.to_vec()))))
            }
            _ => Err(value_error("invalid FN-DSA private key")),
        }
    }

    fn load_public(&self, data: &[u8]) -> PyResult<Box<dyn Public>> {
        if data.len() == vrfy_key_size(self.0) && VerifyingKeyStandard::decode(data).is_some() {
            Ok(Box::new(Verifier(data.to_vec())))
        } else {
            Err(value_error("invalid FN-DSA public key"))
        }
    }

    fn load_pkcs8(&self, _der: &[u8]) -> PyResult<Box<dyn Secret>> {
        Err(value_error(NO_DER))
    }

    fn load_spki(&self, _der: &[u8]) -> PyResult<Box<dyn Public>> {
        Err(value_error(NO_DER))
    }
}

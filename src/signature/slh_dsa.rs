use std::marker::PhantomData;

use pkcs8::{
    DecodePrivateKey, DecodePublicKey, Document, EncodePrivateKey, EncodePublicKey, SecretDocument,
};
use pyo3::prelude::*;
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, SigningKey, VerifyingKey,
};
use zeroize::Zeroizing;

use super::template::{Ops, Public, Secret, random_seed, signature_keys, value_error};

/// SLH-DSA stateless hash-based signatures (FIPS 205), pure variant with context strings.
#[pyclass(
    name = "SLH_DSA",
    module = "oxcrypto.signature.slh_dsa",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    #[pyo3(name = "SLH_DSA_SHA2_128S")]
    Sha2_128s,
    #[pyo3(name = "SLH_DSA_SHA2_128F")]
    Sha2_128f,
    #[pyo3(name = "SLH_DSA_SHA2_192S")]
    Sha2_192s,
    #[pyo3(name = "SLH_DSA_SHA2_192F")]
    Sha2_192f,
    #[pyo3(name = "SLH_DSA_SHA2_256S")]
    Sha2_256s,
    #[pyo3(name = "SLH_DSA_SHA2_256F")]
    Sha2_256f,
    #[pyo3(name = "SLH_DSA_SHAKE_128S")]
    Shake128s,
    #[pyo3(name = "SLH_DSA_SHAKE_128F")]
    Shake128f,
    #[pyo3(name = "SLH_DSA_SHAKE_192S")]
    Shake192s,
    #[pyo3(name = "SLH_DSA_SHAKE_192F")]
    Shake192f,
    #[pyo3(name = "SLH_DSA_SHAKE_256S")]
    Shake256s,
    #[pyo3(name = "SLH_DSA_SHAKE_256F")]
    Shake256f,
}

impl Variant {
    fn ops(self) -> &'static dyn Ops {
        match self {
            Self::Sha2_128s => &Set::<Sha2_128s>(16, PhantomData),
            Self::Sha2_128f => &Set::<Sha2_128f>(16, PhantomData),
            Self::Sha2_192s => &Set::<Sha2_192s>(24, PhantomData),
            Self::Sha2_192f => &Set::<Sha2_192f>(24, PhantomData),
            Self::Sha2_256s => &Set::<Sha2_256s>(32, PhantomData),
            Self::Sha2_256f => &Set::<Sha2_256f>(32, PhantomData),
            Self::Shake128s => &Set::<Shake128s>(16, PhantomData),
            Self::Shake128f => &Set::<Shake128f>(16, PhantomData),
            Self::Shake192s => &Set::<Shake192s>(24, PhantomData),
            Self::Shake192f => &Set::<Shake192f>(24, PhantomData),
            Self::Shake256s => &Set::<Shake256s>(32, PhantomData),
            Self::Shake256f => &Set::<Shake256f>(32, PhantomData),
        }
    }
}

signature_keys!(
    Variant,
    PrivateKey,
    "SLHDSAPrivateKey",
    PublicKey,
    "SLHDSAPublicKey",
    "oxcrypto.signature.slh_dsa"
);

/// Parameter set marker carrying the security parameter n in bytes.
struct Set<P>(usize, PhantomData<P>);

impl<P: ParameterSet + Send + Sync + 'static> Secret for SigningKey<P> {
    fn public(&self) -> Box<dyn Public> {
        Box::new(self.as_ref().clone())
    }

    fn sign(&self, message: &[u8], context: &[u8], deterministic: bool) -> PyResult<Vec<u8>> {
        let randomness = random_seed::<32>()?;
        let opt_rand = (!deterministic).then(|| &randomness[..self.as_ref().to_bytes().len() / 2]);
        let signature = self
            .try_sign_with_context(message, context, opt_rand)
            .map_err(|_| value_error("SLH-DSA context must be at most 255 bytes"))?;
        Ok(signature.to_bytes().to_vec())
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(Zeroizing::new(self.to_bytes()).to_vec())
    }

    fn to_pkcs8(&self) -> PyResult<SecretDocument> {
        self.to_pkcs8_der().map_err(value_error)
    }
}

impl<P: ParameterSet + Send + Sync + 'static> Public for VerifyingKey<P> {
    fn verify(&self, signature: &[u8], message: &[u8], context: &[u8]) -> bool {
        Signature::<P>::try_from(signature).is_ok_and(|signature| {
            self.try_verify_with_context(message, context, &signature)
                .is_ok()
        })
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }

    fn to_spki(&self) -> PyResult<Document> {
        self.to_public_key_der().map_err(value_error)
    }
}

impl<P: ParameterSet + Send + Sync + 'static> Ops for Set<P> {
    fn generate(&self) -> PyResult<Box<dyn Secret>> {
        let seeds = random_seed::<96>()?;
        let (sk_seed, rest) = seeds[..3 * self.0].split_at(self.0);
        let (sk_prf, pk_seed) = rest.split_at(self.0);
        Ok(Box::new(SigningKey::<P>::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        )))
    }

    fn load_private(&self, data: &[u8]) -> PyResult<Box<dyn Secret>> {
        let invalid = || value_error("invalid SLH-DSA private key");
        let key = SigningKey::<P>::try_from(data).map_err(|_| invalid())?;
        // Rebuild PK.root so keys of another parameter set with the same length are rejected.
        let n = self.0;
        let derived =
            SigningKey::<P>::slh_keygen_internal(&data[..n], &data[n..2 * n], &data[2 * n..3 * n]);
        if derived.as_ref() != key.as_ref() {
            return Err(invalid());
        }
        Ok(Box::new(key))
    }

    fn load_public(&self, data: &[u8]) -> PyResult<Box<dyn Public>> {
        Ok(Box::new(
            VerifyingKey::<P>::try_from(data)
                .map_err(|_| value_error("invalid SLH-DSA public key"))?,
        ))
    }

    fn load_pkcs8(&self, der: &[u8]) -> PyResult<Box<dyn Secret>> {
        Ok(Box::new(
            SigningKey::<P>::from_pkcs8_der(der).map_err(value_error)?,
        ))
    }

    fn load_spki(&self, der: &[u8]) -> PyResult<Box<dyn Public>> {
        Ok(Box::new(
            VerifyingKey::<P>::from_public_key_der(der).map_err(value_error)?,
        ))
    }
}

use std::marker::PhantomData;

use getrandom::SysRng;
use ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier;
use ml_dsa::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey, der::AnyRef};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature,
    SigningKey, VerifyingKey,
};
use pkcs8::{Document, SecretDocument};
use pyo3::prelude::*;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::pkcs8 as pkcs8_seed;
use super::template::{Ops, Public, Secret, random_seed, signature_keys, value_error};

/// ML-DSA module-lattice signatures (FIPS 204), pure variant with context strings.
#[pyclass(
    name = "ML_DSA",
    module = "oxcrypto.signature.ml_dsa",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    #[pyo3(name = "ML_DSA_44")]
    MlDsa44,
    #[pyo3(name = "ML_DSA_65")]
    MlDsa65,
    #[pyo3(name = "ML_DSA_87")]
    MlDsa87,
}

impl Variant {
    fn ops(self) -> &'static dyn Ops {
        match self {
            Self::MlDsa44 => &PhantomData::<MlDsa44>,
            Self::MlDsa65 => &PhantomData::<MlDsa65>,
            Self::MlDsa87 => &PhantomData::<MlDsa87>,
        }
    }
}

signature_keys!(
    Variant,
    PrivateKey,
    "MLDSAPrivateKey",
    PublicKey,
    "MLDSAPublicKey",
    "oxcrypto.signature.ml_dsa"
);

impl Variant {
    pub(crate) fn alg(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub(crate) fn private(self, seed: &[u8]) -> PyResult<PrivateKey> {
        Ok(PrivateKey {
            variant: self,
            key: self.ops().load_private(seed)?,
        })
    }

    pub(crate) fn public(self, data: &[u8]) -> PyResult<PublicKey> {
        Ok(PublicKey {
            variant: self,
            key: self.ops().load_public(data)?,
        })
    }
}

impl PrivateKey {
    pub(crate) fn variant(&self) -> Variant {
        self.variant
    }

    pub(crate) fn state(&self) -> &dyn Secret {
        &*self.key
    }
}

impl PublicKey {
    pub(crate) fn variant(&self) -> Variant {
        self.variant
    }

    pub(crate) fn state(&self) -> &dyn Public {
        &*self.key
    }
}

trait Params:
    MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>> + Send + Sync + 'static
{
}
impl<
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>> + Send + Sync + 'static,
> Params for P
{
}

impl<P: Params> Secret for SigningKey<P> {
    fn public(&self) -> Box<dyn Public> {
        Box::new(self.verifying_key())
    }

    fn sign(&self, message: &[u8], context: &[u8], deterministic: bool) -> PyResult<Vec<u8>> {
        let key = self.expanded_key();
        let signature = if deterministic {
            key.sign_deterministic(message, context)
        } else {
            key.sign_randomized(message, context, &mut SysRng)
        };
        Ok(signature.map_err(value_error)?.encode().to_vec())
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.as_seed().to_vec())
    }

    fn to_pkcs8(&self) -> PyResult<SecretDocument> {
        self.to_pkcs8_der().map_err(value_error)
    }
}

impl<P: Params> Public for VerifyingKey<P> {
    fn verify(&self, signature: &[u8], message: &[u8], context: &[u8]) -> bool {
        Signature::<P>::try_from(signature)
            .is_ok_and(|signature| self.verify_with_context(message, context, &signature))
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.encode().to_vec()
    }

    fn to_spki(&self) -> PyResult<Document> {
        self.to_public_key_der().map_err(value_error)
    }
}

impl<P: Params> Ops for PhantomData<P> {
    fn generate(&self) -> PyResult<Box<dyn Secret>> {
        self.load_private(random_seed::<32>()?.as_slice())
    }

    fn load_private(&self, data: &[u8]) -> PyResult<Box<dyn Secret>> {
        let seed = Zeroizing::new(
            Seed::try_from(data)
                .map_err(|_| value_error("ML-DSA private key seed must be 32 bytes"))?,
        );
        Ok(Box::new(SigningKey::<P>::from_seed(&seed)))
    }

    fn load_public(&self, data: &[u8]) -> PyResult<Box<dyn Public>> {
        let encoded = EncodedVerifyingKey::<P>::try_from(data)
            .map_err(|_| value_error("invalid ML-DSA public key length"))?;
        Ok(Box::new(VerifyingKey::<P>::decode(&encoded)))
    }

    fn load_pkcs8(&self, der: &[u8]) -> PyResult<Box<dyn Secret>> {
        let (seed, expanded) = pkcs8_seed::seed_from_der(P::ALGORITHM_IDENTIFIER.oid, der)?;
        let seed = Zeroizing::new(
            Seed::try_from(seed.as_slice())
                .map_err(|_| value_error("ML-DSA private key seed must be 32 bytes"))?,
        );
        let key = SigningKey::<P>::from_seed(&seed);
        if let Some(expanded) = expanded {
            #[allow(
                deprecated,
                reason = "the stored expanded key is only compared, never loaded"
            )]
            let derived = Zeroizing::new(key.expanded_key().to_expanded().to_vec());
            if !bool::from(derived.ct_eq(&expanded)) {
                return Err(value_error("expanded private key does not match its seed"));
            }
        }
        Ok(Box::new(key))
    }

    fn load_spki(&self, der: &[u8]) -> PyResult<Box<dyn Public>> {
        Ok(Box::new(
            VerifyingKey::<P>::from_public_key_der(der).map_err(value_error)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! differential {
        ($name:ident, $params:ty, $libcrux:ident) => {
            #[test]
            fn $name() {
                use libcrux_ml_dsa::$libcrux as libcrux;
                for i in 0u8..4 {
                    let seed = [i; 32];
                    let rnd = [i ^ 0x5a; 32];
                    let message = [i; 100];
                    let context = [i; 7];
                    let ours = SigningKey::<$params>::from_seed(&seed.into());
                    let theirs = libcrux::generate_key_pair(seed);
                    let encoded = ours.verifying_key().encode();
                    assert_eq!(encoded.as_slice(), theirs.verification_key.as_ref());

                    let deterministic = ours
                        .expanded_key()
                        .sign_deterministic(&message, &context)
                        .unwrap();
                    let expected =
                        libcrux::sign(&theirs.signing_key, &message, &context, [0; 32]).unwrap();
                    assert_eq!(deterministic.encode().as_slice(), expected.as_ref());

                    let prefix = [0, context.len() as u8];
                    let hedged = ours
                        .expanded_key()
                        .sign_internal(&[&prefix, &context, &message], &rnd.into());
                    let expected =
                        libcrux::sign(&theirs.signing_key, &message, &context, rnd).unwrap();
                    assert_eq!(hedged.encode().as_slice(), expected.as_ref());
                    assert!(ours.verifying_key().verify_with_context(
                        &message,
                        &context,
                        &Signature::try_from(expected.as_ref().as_slice()).unwrap()
                    ));
                }
            }
        };
    }

    differential!(ml_dsa_44_matches_libcrux, MlDsa44, ml_dsa_44);
    differential!(ml_dsa_65_matches_libcrux, MlDsa65, ml_dsa_65);
    differential!(ml_dsa_87_matches_libcrux, MlDsa87, ml_dsa_87);
}

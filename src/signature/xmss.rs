use std::marker::PhantomData;
use std::sync::{Mutex, MutexGuard};

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use xmss::{DetachedSignature, KeyPair, SigningKey, VerifyingKey, XmssParameter};
use zeroize::Zeroizing;

use super::template::{random_seed, value_error};

const OID_LEN: usize = 4;

trait Secret: Send {
    fn sign(&mut self, message: &[u8]) -> PyResult<Vec<u8>>;
    fn public(&self) -> Box<dyn Public>;
    fn bytes(&self) -> &[u8];
}

trait Public: Send + Sync {
    fn verify(&self, signature: &[u8], message: &[u8]) -> bool;
    fn bytes(&self) -> &[u8];
}

trait Ops: Sync {
    fn generate(&self) -> PyResult<Box<dyn Secret>>;
    fn load_private(&self, data: &[u8]) -> PyResult<Box<dyn Secret>>;
    fn load_public(&self, data: &[u8]) -> PyResult<Box<dyn Public>>;
}

struct Set<P>(PhantomData<P>);

macro_rules! parameter_sets {
    ($($set:ident = $name:literal, $height:literal, $index_bytes:literal;)*) => {
        /// XMSS and XMSS^MT stateful hash-based signatures (RFC 8391, NIST SP 800-208).
        #[pyclass(name = "XMSS", module = "oxcrypto.signature.xmss", frozen, eq)]
        #[derive(Clone, Copy, PartialEq)]
        #[allow(non_camel_case_types)]
        pub(crate) enum Variant {
            $(#[pyo3(name = $name)] $set,)*
        }

        impl Variant {
            fn ops(self) -> &'static dyn Ops {
                match self {
                    $(Self::$set => &Set::<xmss::$set>(PhantomData),)*
                }
            }

            /// Total tree height and the width of the big-endian leaf index after the OID.
            fn layout(self) -> (u32, usize) {
                match self {
                    $(Self::$set => ($height, $index_bytes),)*
                }
            }
        }
    };
}

// Omitted XMSS^MT sets: height 40, whose exhausted-key marker equals the last valid
// index (https://github.com/RustCrypto/signatures/issues/1453), and raw OIDs 0x01..=0x15,
// whose keys `xmss` cannot reload (https://github.com/RustCrypto/signatures/issues/1442).
parameter_sets! {
    XmssMtSha2_20_2_192 = "XMSSMT_SHA2_20_2_192", 20, 3;
    XmssMtSha2_20_4_192 = "XMSSMT_SHA2_20_4_192", 20, 3;
    XmssMtSha2_60_3_192 = "XMSSMT_SHA2_60_3_192", 60, 8;
    XmssMtSha2_60_6_192 = "XMSSMT_SHA2_60_6_192", 60, 8;
    XmssMtSha2_60_12_192 = "XMSSMT_SHA2_60_12_192", 60, 8;
    XmssMtShake_20_2_512 = "XMSSMT_SHAKE_20_2_512", 20, 3;
    XmssMtShake_20_4_512 = "XMSSMT_SHAKE_20_4_512", 20, 3;
    XmssMtShake_60_3_256 = "XMSSMT_SHAKE_60_3_256", 60, 8;
    XmssMtShake_60_3_512 = "XMSSMT_SHAKE_60_3_512", 60, 8;
    XmssMtShake_60_6_256 = "XMSSMT_SHAKE_60_6_256", 60, 8;
    XmssMtShake_60_6_512 = "XMSSMT_SHAKE_60_6_512", 60, 8;
    XmssMtShake_60_12_256 = "XMSSMT_SHAKE_60_12_256", 60, 8;
    XmssMtShake_60_12_512 = "XMSSMT_SHAKE_60_12_512", 60, 8;
    XmssMtShake256_20_2_192 = "XMSSMT_SHAKE256_20_2_192", 20, 3;
    XmssMtShake256_20_2_256 = "XMSSMT_SHAKE256_20_2_256", 20, 3;
    XmssMtShake256_20_4_192 = "XMSSMT_SHAKE256_20_4_192", 20, 3;
    XmssMtShake256_20_4_256 = "XMSSMT_SHAKE256_20_4_256", 20, 3;
    XmssMtShake256_60_3_192 = "XMSSMT_SHAKE256_60_3_192", 60, 8;
    XmssMtShake256_60_3_256 = "XMSSMT_SHAKE256_60_3_256", 60, 8;
    XmssMtShake256_60_6_192 = "XMSSMT_SHAKE256_60_6_192", 60, 8;
    XmssMtShake256_60_6_256 = "XMSSMT_SHAKE256_60_6_256", 60, 8;
    XmssMtShake256_60_12_192 = "XMSSMT_SHAKE256_60_12_192", 60, 8;
    XmssMtShake256_60_12_256 = "XMSSMT_SHAKE256_60_12_256", 60, 8;
    XmssSha2_10_192 = "XMSS_SHA2_10_192", 10, 4;
    XmssSha2_10_256 = "XMSS_SHA2_10_256", 10, 4;
    XmssSha2_10_512 = "XMSS_SHA2_10_512", 10, 4;
    XmssSha2_16_192 = "XMSS_SHA2_16_192", 16, 4;
    XmssSha2_16_256 = "XMSS_SHA2_16_256", 16, 4;
    XmssSha2_16_512 = "XMSS_SHA2_16_512", 16, 4;
    XmssSha2_20_192 = "XMSS_SHA2_20_192", 20, 4;
    XmssSha2_20_256 = "XMSS_SHA2_20_256", 20, 4;
    XmssSha2_20_512 = "XMSS_SHA2_20_512", 20, 4;
    XmssShake_10_256 = "XMSS_SHAKE_10_256", 10, 4;
    XmssShake_10_512 = "XMSS_SHAKE_10_512", 10, 4;
    XmssShake_16_256 = "XMSS_SHAKE_16_256", 16, 4;
    XmssShake_16_512 = "XMSS_SHAKE_16_512", 16, 4;
    XmssShake_20_256 = "XMSS_SHAKE_20_256", 20, 4;
    XmssShake_20_512 = "XMSS_SHAKE_20_512", 20, 4;
    XmssShake256_10_192 = "XMSS_SHAKE256_10_192", 10, 4;
    XmssShake256_10_256 = "XMSS_SHAKE256_10_256", 10, 4;
    XmssShake256_16_192 = "XMSS_SHAKE256_16_192", 16, 4;
    XmssShake256_16_256 = "XMSS_SHAKE256_16_256", 16, 4;
    XmssShake256_20_192 = "XMSS_SHAKE256_20_192", 20, 4;
    XmssShake256_20_256 = "XMSS_SHAKE256_20_256", 20, 4;
}

impl<P: XmssParameter + Send + Sync> Secret for SigningKey<P> {
    fn sign(&mut self, message: &[u8]) -> PyResult<Vec<u8>> {
        let signature = self.sign_detached(message).map_err(value_error)?;
        Ok(signature.into())
    }

    fn public(&self) -> Box<dyn Public> {
        Box::new(VerifyingKey::from(self))
    }

    fn bytes(&self) -> &[u8] {
        self.as_ref()
    }
}

impl<P: XmssParameter + Send + Sync> Public for VerifyingKey<P> {
    fn verify(&self, signature: &[u8], message: &[u8]) -> bool {
        DetachedSignature::<P>::try_from(signature)
            .is_ok_and(|signature| self.verify_detached(&signature, message).is_ok())
    }

    fn bytes(&self) -> &[u8] {
        self.as_ref()
    }
}

impl<P: XmssParameter + Send + Sync> Ops for Set<P> {
    fn generate(&self) -> PyResult<Box<dyn Secret>> {
        let seed = random_seed::<192>()?;
        let mut pair = KeyPair::<P>::from_seed(&seed[..P::SEED_LEN]).map_err(value_error)?;
        // The pair's own copy is zeroized when it drops.
        Ok(Box::new(
            SigningKey::<P>::try_from(pair.signing_key().as_ref()).map_err(value_error)?,
        ))
    }

    fn load_private(&self, data: &[u8]) -> PyResult<Box<dyn Secret>> {
        Ok(Box::new(
            SigningKey::<P>::try_from(data).map_err(value_error)?,
        ))
    }

    fn load_public(&self, data: &[u8]) -> PyResult<Box<dyn Public>> {
        Ok(Box::new(
            VerifyingKey::<P>::try_from(data).map_err(value_error)?,
        ))
    }
}

#[pymethods]
impl Variant {
    /// Generate a private key from the operating system CSPRNG.
    fn generate(&self, py: Python<'_>) -> PyResult<PrivateKey> {
        let ops = self.ops();
        let key = py.detach(|| ops.generate())?;
        Ok(PrivateKey::new(*self, key))
    }

    /// Load a private key, including its signing index, from `to_bytes()` output.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        self.load_private_key(data)
    }

    fn load_private_key(&self, data: &[u8]) -> PyResult<PrivateKey> {
        Ok(PrivateKey::new(*self, self.ops().load_private(data)?))
    }

    /// Load a public key from its raw encoding.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        self.load_public_key(data)
    }

    fn load_public_key(&self, data: &[u8]) -> PyResult<PublicKey> {
        Ok(PublicKey {
            variant: *self,
            key: self.ops().load_public(data)?,
        })
    }
}

/// A stateful XMSS private key. Not picklable or copyable.
#[pyclass(name = "XMSSPrivateKey", module = "oxcrypto.signature.xmss", frozen)]
pub(crate) struct PrivateKey {
    variant: Variant,
    key: Mutex<Box<dyn Secret>>,
    // `xmss` wipes the root and public seed from the state after the last signature.
    public: Box<dyn Public>,
}

impl PrivateKey {
    fn new(variant: Variant, key: Box<dyn Secret>) -> Self {
        Self {
            variant,
            public: key.public(),
            key: Mutex::new(key),
        }
    }

    fn lock(&self) -> PyResult<MutexGuard<'_, Box<dyn Secret>>> {
        self.key
            .lock()
            .map_err(|_| value_error("XMSS key state is unusable after a panic"))
    }
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    /// Number of signatures left before the key is exhausted.
    #[getter]
    fn remaining(&self) -> PyResult<u64> {
        let (height, index_bytes) = self.variant.layout();
        let key = self.lock()?;
        let index = key.bytes()[OID_LEN..OID_LEN + index_bytes]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        Ok((1u64 << height).saturating_sub(index))
    }

    fn public_key(&self) -> PyResult<PublicKey> {
        let key = self.public.bytes();
        if key[OID_LEN..].iter().all(|&b| b == 0) {
            return Err(value_error(
                "an exhausted XMSS key loaded from bytes has no public key",
            ));
        }
        self.variant.load_public_key(key)
    }

    /// Sign a message, advancing the stored index first; persist `to_bytes()` before using the signature.
    #[pyo3(signature = (message, /))]
    fn sign<'py>(&self, py: Python<'py>, message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let signature = py.detach(|| self.lock()?.sign(message))?;
        Ok(PyBytes::new(py, &signature))
    }

    /// The private key and its current signing index.
    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.lock()?.bytes()))
    }

    fn __eq__(&self, other: &Self) -> PyResult<bool> {
        use subtle::ConstantTimeEq;
        if std::ptr::eq(self, other) {
            return Ok(true);
        }
        // Copy one side first: holding both locks deadlocks `a == b` against `b == a`.
        let mine = Zeroizing::new(self.lock()?.bytes().to_vec());
        Ok(self.variant == other.variant
            && self.public.bytes() == other.public.bytes()
            && bool::from(mine.ct_eq(other.lock()?.bytes())))
    }

    fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
        Ok(format!(
            "<XMSSPrivateKey {}>",
            slf.getattr("algorithm")?.repr()?
        ))
    }
}

/// An XMSS public key.
#[pyclass(name = "XMSSPublicKey", module = "oxcrypto.signature.xmss", frozen)]
pub(crate) struct PublicKey {
    variant: Variant,
    key: Box<dyn Public>,
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    /// Verify a detached signature over a message and return whether it is valid.
    #[pyo3(signature = (signature, message, /))]
    fn verify(&self, py: Python<'_>, signature: &[u8], message: &[u8]) -> bool {
        py.detach(|| self.key.verify(signature, message))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.bytes())
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.variant == other.variant && self.key.bytes() == other.key.bytes()
    }

    fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
        Ok(format!(
            "<XMSSPublicKey {}>",
            slf.getattr("algorithm")?.repr()?
        ))
    }
}

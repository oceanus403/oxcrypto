use blst::BLST_ERROR;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The proof-of-possession ciphersuites of draft-irtf-cfrg-bls-signature-05.
#[pyclass(name = "BLS", module = "oxcrypto.signature.bls", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Variant {
    /// Public keys in G1, signatures in G2.
    #[pyo3(name = "MIN_PK")]
    MinPk,
    /// Public keys in G2, signatures in G1.
    #[pyo3(name = "MIN_SIG")]
    MinSig,
}

// Runs `$body` with `$m` bound to the blst module of `$variant` and `$sig`/`$pop` to its DSTs.
macro_rules! with_variant {
    ($variant:expr, |$m:ident, $sig:ident, $pop:ident| $body:expr) => {
        match $variant {
            Variant::MinPk => {
                use blst::min_pk as $m;
                let $sig: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
                let $pop: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
                $body
            }
            Variant::MinSig => {
                use blst::min_sig as $m;
                let $sig: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";
                let $pop: &[u8] = b"BLS_POP_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";
                $body
            }
        }
    };
}

fn invalid(what: &str) -> PyErr {
    PyValueError::new_err(format!("invalid BLS {what}"))
}

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Self::MinPk => "MIN_PK",
            Self::MinSig => "MIN_SIG",
        }
    }

    fn private_key(self, data: &[u8]) -> PyResult<PrivateKey> {
        let key = with_variant!(self, |m, _s, _p| m::SecretKey::from_bytes(data)
            .map(|key| Zeroizing::new(key.to_bytes())))
        .map_err(|_| invalid("private key"))?;
        Ok(PrivateKey { variant: self, key })
    }

    fn public_key(self, data: &[u8]) -> PyResult<PublicKey> {
        let key = with_variant!(self, |m, _s, _p| m::PublicKey::key_validate(data)
            .map(|key| key.compress().to_vec()))
        .map_err(|_| invalid("public key"))?;
        Ok(PublicKey { variant: self, key })
    }

    fn check(self, keys: &[PyRef<'_, PublicKey>]) -> PyResult<()> {
        if keys.iter().any(|key| key.variant != self) {
            return Err(PyValueError::new_err(
                "public keys must match the BLS variant",
            ));
        }
        Ok(())
    }
}

#[pymethods]
impl Variant {
    /// Generate a private key from 32 bytes of operating system randomness.
    fn generate(&self) -> PyResult<PrivateKey> {
        let mut ikm = Zeroizing::new([0u8; 32]);
        getrandom::fill(ikm.as_mut()).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let key = with_variant!(self, |m, _s, _p| m::SecretKey::key_gen(ikm.as_ref(), &[])
            .map(|key| Zeroizing::new(key.to_bytes())))
        .map_err(|_| invalid("private key"))?;
        Ok(PrivateKey {
            variant: *self,
            key,
        })
    }

    /// Load a 32-byte big-endian private key.
    #[pyo3(signature = (data, /))]
    fn load_private_bytes(&self, data: &[u8]) -> PyResult<PrivateKey> {
        self.private_key(data)
    }

    /// Load a compressed public key, rejecting the identity and points outside the subgroup.
    #[pyo3(signature = (data, /))]
    fn load_public_bytes(&self, data: &[u8]) -> PyResult<PublicKey> {
        self.public_key(data)
    }

    /// Aggregate compressed signatures into one.
    #[pyo3(signature = (signatures, /))]
    fn aggregate<'py>(
        &self,
        py: Python<'py>,
        signatures: Vec<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let aggregate = with_variant!(self, |m, _s, _p| {
            let signatures = signatures
                .iter()
                .map(|sig| m::Signature::from_bytes(sig))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| invalid("signature"))?;
            let refs: Vec<_> = signatures.iter().collect();
            m::AggregateSignature::aggregate(&refs, true)
                .map(|agg| agg.to_signature().compress().to_vec())
                .map_err(|_| invalid("signature list"))?
        });
        Ok(PyBytes::new(py, &aggregate))
    }

    /// Verify an aggregate signature by `public_keys` over one shared `message`.
    ///
    /// Each public key's proof of possession must have been verified first.
    #[pyo3(signature = (signature, message, public_keys, /))]
    fn fast_aggregate_verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        message: crate::data::Data<'_>,
        public_keys: Vec<PyRef<'_, PublicKey>>,
    ) -> PyResult<bool> {
        self.check(&public_keys)?;
        let keys: Vec<&[u8]> = public_keys.iter().map(|key| key.key.as_slice()).collect();
        Ok(py.detach(|| {
            with_variant!(self, |m, dst, _p| {
                let (Ok(sig), Ok(keys)) = (
                    m::Signature::from_bytes(signature),
                    keys.iter()
                        .map(|key| m::PublicKey::from_bytes(key))
                        .collect::<Result<Vec<_>, _>>(),
                ) else {
                    return false;
                };
                let refs: Vec<_> = keys.iter().collect();
                sig.fast_aggregate_verify(true, &message, dst, &refs) == BLST_ERROR::BLST_SUCCESS
            })
        }))
    }

    /// Verify an aggregate signature where `public_keys[i]` signed `messages[i]`.
    #[pyo3(signature = (signature, messages, public_keys, /))]
    fn aggregate_verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        messages: Vec<Bound<'_, PyAny>>,
        public_keys: Vec<PyRef<'_, PublicKey>>,
    ) -> PyResult<bool> {
        self.check(&public_keys)?;
        if messages.len() != public_keys.len() {
            return Err(PyValueError::new_err(
                "messages and public_keys must have the same length",
            ));
        }
        let messages = crate::data::Data::list(&messages)?;
        let keys: Vec<&[u8]> = public_keys.iter().map(|key| key.key.as_slice()).collect();
        Ok(py.detach(|| {
            with_variant!(self, |m, dst, _p| {
                let (Ok(sig), Ok(keys)) = (
                    m::Signature::from_bytes(signature),
                    keys.iter()
                        .map(|key| m::PublicKey::from_bytes(key))
                        .collect::<Result<Vec<_>, _>>(),
                ) else {
                    return false;
                };
                let refs: Vec<_> = keys.iter().collect();
                let msgs: Vec<&[u8]> = messages.iter().map(|message| &**message).collect();
                sig.aggregate_verify(true, &msgs, dst, &refs, false) == BLST_ERROR::BLST_SUCCESS
            })
        }))
    }

    fn __repr__(&self) -> String {
        format!("BLS.{}", self.name())
    }
}

/// A BLS private key.
#[pyclass(name = "BLSPrivateKey", module = "oxcrypto.signature.bls", frozen)]
pub(super) struct PrivateKey {
    variant: Variant,
    key: Zeroizing<[u8; 32]>,
}

impl PrivateKey {
    fn sign_with(&self, message: &[u8], pop: bool) -> Vec<u8> {
        with_variant!(self.variant, |m, sig, pop_dst| {
            let key = m::SecretKey::from_bytes(self.key.as_ref()).expect("validated on load");
            let dst = if pop { pop_dst } else { sig };
            key.sign(message, dst, &[]).compress().to_vec()
        })
    }
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    fn public_key(&self) -> PublicKey {
        let key = with_variant!(self.variant, |m, _s, _p| m::SecretKey::from_bytes(
            self.key.as_ref()
        )
        .expect("validated on load")
        .sk_to_pk()
        .compress()
        .to_vec());
        PublicKey {
            variant: self.variant,
            key,
        }
    }

    #[pyo3(signature = (message, /))]
    fn sign<'py>(&self, py: Python<'py>, message: crate::data::Data<'_>) -> Bound<'py, PyBytes> {
        let signature = py.detach(|| self.sign_with(&message, false));
        PyBytes::new(py, &signature)
    }

    /// Sign this key's compressed public key under the proof-of-possession DST.
    fn prove_possession<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let public = self.public_key().key;
        PyBytes::new(py, &self.sign_with(&public, true))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.as_ref())
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.variant == other.variant && bool::from(self.key[..].ct_eq(&other.key[..]))
    }

    fn __repr__(&self) -> String {
        format!("BLSPrivateKey(algorithm={})", self.variant.name())
    }
}

/// A BLS public key, validated on load.
#[pyclass(name = "BLSPublicKey", module = "oxcrypto.signature.bls", frozen)]
pub(super) struct PublicKey {
    variant: Variant,
    key: Vec<u8>,
}

impl PublicKey {
    fn verify_with(&self, signature: &[u8], message: &[u8], pop: bool) -> bool {
        with_variant!(self.variant, |m, sig_dst, pop_dst| {
            let (Ok(signature), Ok(key)) = (
                m::Signature::from_bytes(signature),
                m::PublicKey::from_bytes(&self.key),
            ) else {
                return false;
            };
            let dst = if pop { pop_dst } else { sig_dst };
            signature.verify(true, message, dst, &[], &key, false) == BLST_ERROR::BLST_SUCCESS
        })
    }
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    #[pyo3(signature = (signature, message, /))]
    fn verify(&self, py: Python<'_>, signature: &[u8], message: crate::data::Data<'_>) -> bool {
        py.detach(|| self.verify_with(signature, &message, false))
    }

    /// Verify a proof of possession made by `BLSPrivateKey.prove_possession`.
    #[pyo3(signature = (proof, /))]
    fn verify_possession(&self, py: Python<'_>, proof: &[u8]) -> bool {
        py.detach(|| self.verify_with(proof, &self.key, true))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.key)
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.variant == other.variant && self.key == other.key
    }

    fn __hash__(&self) -> u64 {
        crate::signature::template::key_hash(&self.key)
    }

    fn __repr__(&self) -> String {
        format!("BLSPublicKey(algorithm={})", self.variant.name())
    }
}

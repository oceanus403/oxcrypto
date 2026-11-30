use std::sync::Mutex;

use blind_rsa_signatures::reexports::rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
use blind_rsa_signatures::reexports::rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use blind_rsa_signatures::reexports::rsa::{
    PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
};
use blind_rsa_signatures::{
    BlindSignature, BlindingResult, Deterministic, Error, KeyPair, MessageRandomizer, PSS, PSSZero,
    PublicKey as BrsaPublicKey, Randomized, SecretKey, Sha384, Signature,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::fmt::Display;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// `blind_sign` and key serialization do not depend on the variant's type parameters.
type Key = SecretKey<Sha384, PSS, Randomized>;

fn err(error: Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

fn encoding_err(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// rsa 0.10 does not zeroize its cached CRT values, so keep the key without them.
fn retained(key: Key) -> Key {
    let mut inner = key.as_ref().clone();
    inner.clear_precomputed();
    Key::new(inner)
}

fn utf8(data: &[u8]) -> PyResult<&str> {
    std::str::from_utf8(data).map_err(|_| PyValueError::new_err("PEM data is not UTF-8"))
}

/// Runs `$body` with `$pk` bound to the variant's typed public key.
macro_rules! with_public {
    ($variant:expr, $key:expr, |$pk:ident| $body:expr) => {
        match $variant {
            Variant::PssRandomized => {
                let $pk = BrsaPublicKey::<Sha384, PSS, Randomized>::new($key.clone());
                $body
            }
            Variant::PsszeroRandomized => {
                let $pk = BrsaPublicKey::<Sha384, PSSZero, Randomized>::new($key.clone());
                $body
            }
            Variant::PssDeterministic => {
                let $pk = BrsaPublicKey::<Sha384, PSS, Deterministic>::new($key.clone());
                $body
            }
            Variant::PsszeroDeterministic => {
                let $pk = BrsaPublicKey::<Sha384, PSSZero, Deterministic>::new($key.clone());
                $body
            }
        }
    };
}

/// RSA blind signatures (RFC 9474), RSABSSA-SHA384 variants.
#[pyclass(
    name = "BLIND_RSA",
    module = "oxcrypto.signature.blind_rsa",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "SHA384_PSS_RANDOMIZED")]
    PssRandomized,
    #[pyo3(name = "SHA384_PSSZERO_RANDOMIZED")]
    PsszeroRandomized,
    #[pyo3(name = "SHA384_PSS_DETERMINISTIC")]
    PssDeterministic,
    #[pyo3(name = "SHA384_PSSZERO_DETERMINISTIC")]
    PsszeroDeterministic,
}

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Variant::PssRandomized => "SHA384_PSS_RANDOMIZED",
            Variant::PsszeroRandomized => "SHA384_PSSZERO_RANDOMIZED",
            Variant::PssDeterministic => "SHA384_PSS_DETERMINISTIC",
            Variant::PsszeroDeterministic => "SHA384_PSSZERO_DETERMINISTIC",
        }
    }

    fn randomized(self) -> bool {
        matches!(self, Variant::PssRandomized | Variant::PsszeroRandomized)
    }

    fn public(self, key: BrsaPublicKey<Sha384, PSS, Randomized>) -> PublicKey {
        PublicKey {
            variant: self,
            key: key.as_ref().clone(),
        }
    }
}

#[pymethods]
impl Variant {
    /// Generate an RSA key with a `bits`-bit modulus (2048 to 4096) from the OS CSPRNG.
    #[pyo3(signature = (*, bits = 2048))]
    fn generate(
        &self,
        py: Python<'_>,
        #[pyo3(from_py_with = crate::int::bits)] bits: usize,
    ) -> PyResult<PrivateKey> {
        let pair = py
            .detach(|| KeyPair::<Sha384, PSS, Randomized>::generate(&mut rng(), bits))
            .map_err(err)?;
        Ok(PrivateKey {
            variant: *self,
            key: retained(pair.sk),
        })
    }

    /// Load a PKCS#8 or PKCS#1 DER private key.
    #[pyo3(signature = (data, /))]
    fn load_private_der(&self, data: &[u8]) -> PyResult<PrivateKey> {
        Ok(PrivateKey {
            variant: *self,
            key: retained(Key::from_der(data).map_err(err)?),
        })
    }

    /// Load a PKCS#8 or PKCS#1 PEM private key.
    #[pyo3(signature = (data, /))]
    fn load_private_pem(&self, data: &[u8]) -> PyResult<PrivateKey> {
        Ok(PrivateKey {
            variant: *self,
            key: retained(Key::from_pem(utf8(data)?).map_err(err)?),
        })
    }

    /// Load an SPKI or PKCS#1 DER public key.
    #[pyo3(signature = (data, /))]
    fn load_public_der(&self, data: &[u8]) -> PyResult<PublicKey> {
        Ok(self.public(BrsaPublicKey::from_der(data).map_err(err)?))
    }

    /// Load an SPKI or PKCS#1 PEM public key.
    #[pyo3(signature = (data, /))]
    fn load_public_pem(&self, data: &[u8]) -> PyResult<PublicKey> {
        Ok(self.public(BrsaPublicKey::from_pem(utf8(data)?).map_err(err)?))
    }
}

/// An RSA private key for blind signing; `rsa` zeroizes `d` and the primes on drop.
#[pyclass(
    name = "BlindRSAPrivateKey",
    module = "oxcrypto.signature.blind_rsa",
    frozen
)]
pub(super) struct PrivateKey {
    variant: Variant,
    key: Key,
}

impl PrivateKey {
    fn rsa(&self) -> &RsaPrivateKey {
        self.key.as_ref()
    }
}

#[pymethods]
impl PrivateKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    fn public_key(&self) -> PublicKey {
        PublicKey {
            variant: self.variant,
            key: RsaPublicKey::from(self.rsa()),
        }
    }

    /// Sign a blinded message from `BlindRSAPublicKey.blind`.
    #[pyo3(signature = (blinded_message, /))]
    fn blind_sign<'py>(
        &self,
        py: Python<'py>,
        blinded_message: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let signature = py
            .detach(|| {
                self.key
                    .blind_sign_with_rng(&mut getrandom::SysRng, blinded_message)
            })
            .map_err(err)?;
        Ok(PyBytes::new(py, &signature))
    }

    #[pyo3(signature = (*, format = "pkcs8"))]
    fn to_der<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let document = match format {
            "pkcs8" => self.rsa().to_pkcs8_der().map_err(encoding_err),
            "pkcs1" => self.rsa().to_pkcs1_der().map_err(encoding_err),
            _ => return Err(PyValueError::new_err("format must be 'pkcs8' or 'pkcs1'")),
        }?;
        Ok(PyBytes::new(py, document.as_bytes()))
    }

    #[pyo3(signature = (*, format = "pkcs8"))]
    fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let pem = match format {
            "pkcs8" => self
                .rsa()
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(encoding_err),
            "pkcs1" => self
                .rsa()
                .to_pkcs1_pem(LineEnding::LF)
                .map_err(encoding_err),
            _ => return Err(PyValueError::new_err("format must be 'pkcs8' or 'pkcs1'")),
        }?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    /// Compare the PKCS#8 encodings in constant time.
    fn __eq__(&self, other: &Self) -> PyResult<bool> {
        let encode = |key: &Self| key.rsa().to_pkcs8_der().map_err(encoding_err);
        let (a, b) = (encode(self)?, encode(other)?);
        Ok(self.variant == other.variant && bool::from(a.as_bytes().ct_eq(b.as_bytes())))
    }

    fn __repr__(&self) -> String {
        format!(
            "BlindRSAPrivateKey(algorithm=BLIND_RSA.{})",
            self.variant.name()
        )
    }
}

/// An RSA public key for blinding, finalizing and verifying.
#[pyclass(
    name = "BlindRSAPublicKey",
    module = "oxcrypto.signature.blind_rsa",
    frozen,
    eq
)]
#[derive(PartialEq)]
pub(super) struct PublicKey {
    variant: Variant,
    key: RsaPublicKey,
}

#[pymethods]
impl PublicKey {
    #[getter]
    fn algorithm(&self) -> Variant {
        self.variant
    }

    /// Blind `message` for the signer; returns the single-use client state.
    #[pyo3(signature = (message, /))]
    fn blind(&self, message: crate::data::Data<'_>) -> PyResult<Blinding> {
        let result = with_public!(self.variant, self.key, |pk| pk.blind(&mut rng(), &message))
            .map_err(err)?;
        Ok(Blinding {
            variant: self.variant,
            key: self.key.clone(),
            message: Zeroizing::new(message.to_vec()),
            blinded_message: result.blind_message.0.clone(),
            randomizer: result.msg_randomizer.map(|r| r.0),
            state: Mutex::new(Some(State(result))),
        })
    }

    /// Return whether `signature` is valid for `message` (and `randomizer`).
    #[pyo3(signature = (signature, message, /, *, randomizer = None))]
    fn verify(
        &self,
        signature: &[u8],
        message: crate::data::Data<'_>,
        randomizer: Option<&[u8]>,
    ) -> PyResult<bool> {
        let randomizer = match (self.variant.randomized(), randomizer) {
            (true, Some(r)) => {
                Some(MessageRandomizer(r.try_into().map_err(|_| {
                    PyValueError::new_err("randomizer must be 32 bytes")
                })?))
            }
            (false, None) => None,
            (true, None) => {
                return Err(PyValueError::new_err("this variant requires a randomizer"));
            }
            (false, Some(_)) => {
                return Err(PyValueError::new_err("this variant takes no randomizer"));
            }
        };
        let signature = Signature(signature.to_vec());
        Ok(with_public!(self.variant, self.key, |pk| pk
            .verify(&signature, randomizer, message)
            .is_ok()))
    }

    #[pyo3(signature = (*, format = "spki"))]
    fn to_der<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let der = match format {
            "spki" => self
                .key
                .to_public_key_der()
                .map(|d| d.into_vec())
                .map_err(encoding_err),
            "pkcs1" => self
                .key
                .to_pkcs1_der()
                .map(|d| d.into_vec())
                .map_err(encoding_err),
            _ => return Err(PyValueError::new_err("format must be 'spki' or 'pkcs1'")),
        }?;
        Ok(PyBytes::new(py, &der))
    }

    #[pyo3(signature = (*, format = "spki"))]
    fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let pem = match format {
            "spki" => self
                .key
                .to_public_key_pem(LineEnding::LF)
                .map_err(encoding_err),
            "pkcs1" => self.key.to_pkcs1_pem(LineEnding::LF).map_err(encoding_err),
            _ => return Err(PyValueError::new_err("format must be 'spki' or 'pkcs1'")),
        }?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    fn __hash__(&self) -> PyResult<u64> {
        let der = self.key.to_pkcs1_der().map_err(encoding_err)?;
        Ok(crate::signature::template::key_hash(der.as_bytes()))
    }

    fn __repr__(&self) -> String {
        format!(
            "BlindRSAPublicKey(algorithm=BLIND_RSA.{})",
            self.variant.name()
        )
    }
}

/// Wipes the blinding inverse, which upstream keeps in a plain `Vec<u8>`.
struct State(BlindingResult);

impl Drop for State {
    fn drop(&mut self) {
        self.0.secret.0.zeroize();
    }
}

/// Client state between blinding and finalizing; `finalize` consumes it.
#[pyclass(
    name = "BlindRSABlinding",
    module = "oxcrypto.signature.blind_rsa",
    frozen
)]
pub(super) struct Blinding {
    variant: Variant,
    key: RsaPublicKey,
    message: Zeroizing<Vec<u8>>,
    blinded_message: Vec<u8>,
    randomizer: Option<[u8; 32]>,
    state: Mutex<Option<State>>,
}

#[pymethods]
impl Blinding {
    /// The blinded message to send to the signer.
    #[getter]
    fn blinded_message<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.blinded_message)
    }

    /// The 32-byte message randomizer verifiers need, or `None` for deterministic variants.
    #[getter]
    fn randomizer<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.randomizer.map(|r| PyBytes::new(py, &r))
    }

    /// Unblind and verify the signer's blind signature, returning the message signature.
    #[pyo3(signature = (blind_signature, /))]
    fn finalize<'py>(
        &self,
        py: Python<'py>,
        blind_signature: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let state = self
            .state
            .lock()
            .expect("blinding state lock poisoned")
            .take()
            .ok_or_else(|| PyValueError::new_err("blinding state has already been used"))?;
        let blind_signature = BlindSignature(blind_signature.to_vec());
        let signature = with_public!(self.variant, self.key, |pk| pk.finalize(
            &blind_signature,
            &state.0,
            self.message.as_slice()
        ))
        .map_err(err)?;
        Ok(PyBytes::new(py, &signature))
    }

    fn __repr__(&self) -> String {
        format!(
            "BlindRSABlinding(algorithm=BLIND_RSA.{})",
            self.variant.name()
        )
    }
}

use std::sync::{Mutex, MutexGuard};

use getrandom::SysRng;
use p256::NistP256;
use p384::NistP384;
use p521::NistP521;
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use subtle::ConstantTimeEq;
use voprf::{
    BlindedElement, CipherSuite, Error, EvaluationElement, Group, OprfClient, OprfServer,
    PoprfClient, PoprfServer, Proof, Ristretto255, VoprfClient, VoprfServer,
};
use zeroize::{Zeroize, Zeroizing};

/// RFC 9497 ciphersuites implemented by `voprf`.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Suite {
    Ristretto255Sha512,
    P256Sha256,
    P384Sha384,
    P521Sha512,
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Oprf,
    Voprf,
    Poprf,
}

pub(super) enum Source<'a> {
    Generate,
    Key(&'a [u8]),
    Seed(&'a [u8], &'a [u8]),
}

/// Byte-level view of a `voprf` server; every mode and suite implements it.
pub(super) trait Server: Send + Sync {
    fn private_bytes(&self) -> Zeroizing<Vec<u8>>;
    fn public_bytes(&self) -> Option<Vec<u8>>;
    fn blind_evaluate(&self, blinded: &[u8], info: &[u8]) -> voprf::Result<(Vec<u8>, Vec<u8>)>;
    fn evaluate(&self, input: &[u8], info: &[u8]) -> voprf::Result<Zeroizing<Vec<u8>>>;
}

/// Byte-level view of a blinded `voprf` client.
pub(super) trait Client: Send + Sync {
    fn finalize(
        &self,
        input: &[u8],
        evaluated: &[u8],
        proof: &[u8],
        public_key: &[u8],
        info: &[u8],
    ) -> voprf::Result<Zeroizing<Vec<u8>>>;
}

fn secret(mut bytes: impl AsMut<[u8]>) -> Zeroizing<Vec<u8>> {
    let copy = Zeroizing::new(bytes.as_mut().to_vec());
    bytes.as_mut().zeroize();
    copy
}

/// Rejects trailing bytes and non-canonical encodings, which `voprf` parsers accept.
fn exact(canonical: &[u8], bytes: &[u8]) -> voprf::Result<()> {
    if canonical == bytes {
        Ok(())
    } else {
        Err(Error::Deserialization)
    }
}

fn elem<CS: CipherSuite>(bytes: &[u8]) -> voprf::Result<<CS::Group as Group>::Elem> {
    let elem = CS::Group::deserialize_elem(bytes)?;
    exact(&CS::Group::serialize_elem(elem), bytes)?;
    Ok(elem)
}

fn read_blinded<CS: CipherSuite>(bytes: &[u8]) -> voprf::Result<BlindedElement<CS>> {
    let blinded = BlindedElement::<CS>::deserialize(bytes)?;
    exact(&blinded.serialize(), bytes)?;
    Ok(blinded)
}

fn read_evaluated<CS: CipherSuite>(bytes: &[u8]) -> voprf::Result<EvaluationElement<CS>> {
    let evaluated = EvaluationElement::<CS>::deserialize(bytes)?;
    exact(&evaluated.serialize(), bytes)?;
    Ok(evaluated)
}

fn read_proof<CS: CipherSuite>(bytes: &[u8]) -> voprf::Result<Proof<CS>> {
    let proof = Proof::<CS>::deserialize(bytes)?;
    exact(&proof.serialize(), bytes)?;
    Ok(proof)
}

fn public<CS: CipherSuite>(pk: <CS::Group as Group>::Elem) -> Vec<u8> {
    CS::Group::serialize_elem(pk).to_vec()
}

impl<CS: CipherSuite> Server for OprfServer<CS>
where
    Self: Send + Sync,
{
    fn private_bytes(&self) -> Zeroizing<Vec<u8>> {
        secret(self.serialize())
    }

    fn public_bytes(&self) -> Option<Vec<u8>> {
        None
    }

    fn blind_evaluate(&self, blinded: &[u8], _: &[u8]) -> voprf::Result<(Vec<u8>, Vec<u8>)> {
        let blinded = read_blinded::<CS>(blinded)?;
        Ok((
            self.blind_evaluate(&blinded).serialize().to_vec(),
            Vec::new(),
        ))
    }

    fn evaluate(&self, input: &[u8], _: &[u8]) -> voprf::Result<Zeroizing<Vec<u8>>> {
        self.evaluate(input).map(secret)
    }
}

impl<CS: CipherSuite> Server for VoprfServer<CS>
where
    Self: Send + Sync,
{
    fn private_bytes(&self) -> Zeroizing<Vec<u8>> {
        // `serialize` is `sk || pk`.
        let mut bytes = secret(self.serialize());
        let len = bytes.len() - public::<CS>(self.get_public_key()).len();
        bytes.truncate(len);
        bytes
    }

    fn public_bytes(&self) -> Option<Vec<u8>> {
        Some(public::<CS>(self.get_public_key()))
    }

    fn blind_evaluate(&self, blinded: &[u8], _: &[u8]) -> voprf::Result<(Vec<u8>, Vec<u8>)> {
        let blinded = read_blinded::<CS>(blinded)?;
        let result = self.blind_evaluate(&mut SysRng, &blinded);
        Ok((
            result.message.serialize().to_vec(),
            result.proof.serialize().to_vec(),
        ))
    }

    fn evaluate(&self, input: &[u8], _: &[u8]) -> voprf::Result<Zeroizing<Vec<u8>>> {
        self.evaluate(input).map(secret)
    }
}

impl<CS: CipherSuite> Server for PoprfServer<CS>
where
    Self: Send + Sync,
{
    fn private_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = secret(self.serialize());
        let len = bytes.len() - public::<CS>(self.get_public_key()).len();
        bytes.truncate(len);
        bytes
    }

    fn public_bytes(&self) -> Option<Vec<u8>> {
        Some(public::<CS>(self.get_public_key()))
    }

    fn blind_evaluate(&self, blinded: &[u8], info: &[u8]) -> voprf::Result<(Vec<u8>, Vec<u8>)> {
        let blinded = read_blinded::<CS>(blinded)?;
        let result = self.blind_evaluate(&mut SysRng, &blinded, Some(info))?;
        Ok((
            result.message.serialize().to_vec(),
            result.proof.serialize().to_vec(),
        ))
    }

    fn evaluate(&self, input: &[u8], info: &[u8]) -> voprf::Result<Zeroizing<Vec<u8>>> {
        self.evaluate(input, Some(info)).map(secret)
    }
}

impl<CS: CipherSuite> Client for OprfClient<CS>
where
    Self: Send + Sync,
{
    fn finalize(
        &self,
        input: &[u8],
        evaluated: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> voprf::Result<Zeroizing<Vec<u8>>> {
        let evaluated = read_evaluated::<CS>(evaluated)?;
        self.finalize(input, &evaluated).map(secret)
    }
}

impl<CS: CipherSuite> Client for VoprfClient<CS>
where
    Self: Send + Sync,
{
    fn finalize(
        &self,
        input: &[u8],
        evaluated: &[u8],
        proof: &[u8],
        public_key: &[u8],
        _: &[u8],
    ) -> voprf::Result<Zeroizing<Vec<u8>>> {
        let evaluated = read_evaluated::<CS>(evaluated)?;
        let proof = read_proof::<CS>(proof)?;
        self.finalize(input, &evaluated, &proof, elem::<CS>(public_key)?)
            .map(secret)
    }
}

impl<CS: CipherSuite> Client for PoprfClient<CS>
where
    Self: Send + Sync,
{
    fn finalize(
        &self,
        input: &[u8],
        evaluated: &[u8],
        proof: &[u8],
        public_key: &[u8],
        info: &[u8],
    ) -> voprf::Result<Zeroizing<Vec<u8>>> {
        let evaluated = read_evaluated::<CS>(evaluated)?;
        let proof = read_proof::<CS>(proof)?;
        let public_key = elem::<CS>(public_key)?;
        self.finalize(input, &evaluated, &proof, public_key, Some(info))
            .map(secret)
    }
}

macro_rules! with_suite {
    ($suite:expr, $cs:ident => $body:expr) => {
        match $suite {
            Suite::Ristretto255Sha512 => {
                type $cs = Ristretto255;
                $body
            }
            Suite::P256Sha256 => {
                type $cs = NistP256;
                $body
            }
            Suite::P384Sha384 => {
                type $cs = NistP384;
                $body
            }
            Suite::P521Sha512 => {
                type $cs = NistP521;
                $body
            }
        }
    };
}

macro_rules! with_server {
    ($server:ty, $source:expr) => {
        match $source {
            Source::Generate => <$server>::new(&mut SysRng),
            Source::Key(key) => <$server>::new_with_key(key),
            Source::Seed(seed, info) => <$server>::new_from_seed(seed, info),
        }
        .map(|server| Box::new(server) as Box<dyn Server>)
    };
}

fn new_server(mode: Mode, suite: Suite, source: Source<'_>) -> voprf::Result<Box<dyn Server>> {
    with_suite!(suite, CS => match mode {
        Mode::Oprf => with_server!(OprfServer::<CS>, source),
        Mode::Voprf => with_server!(VoprfServer::<CS>, source),
        Mode::Poprf => with_server!(PoprfServer::<CS>, source),
    })
}

fn new_client(mode: Mode, suite: Suite, input: &[u8]) -> voprf::Result<(Box<dyn Client>, Vec<u8>)> {
    with_suite!(suite, CS => match mode {
        Mode::Oprf => OprfClient::<CS>::blind(input, &mut SysRng)
            .map(|r| (Box::new(r.state) as Box<dyn Client>, r.message.serialize().to_vec())),
        Mode::Voprf => VoprfClient::<CS>::blind(input, &mut SysRng)
            .map(|r| (Box::new(r.state) as Box<dyn Client>, r.message.serialize().to_vec())),
        Mode::Poprf => PoprfClient::<CS>::blind(input, &mut SysRng)
            .map(|r| (Box::new(r.state) as Box<dyn Client>, r.message.serialize().to_vec())),
    })
}

pub(super) fn validate_public(suite: Suite, bytes: &[u8]) -> PyResult<()> {
    with_suite!(suite, CS => elem::<CS>(bytes).map(drop)).map_err(error)
}

pub(super) fn error(err: Error) -> PyErr {
    match err {
        Error::Info => PyValueError::new_err("info must be at most 65535 bytes"),
        Error::Input => PyValueError::new_err("input must be at most 65535 bytes"),
        Error::DeriveKeyPair => PyValueError::new_err("seed and info are too long"),
        Error::Deserialization => PyValueError::new_err("invalid key, element or proof encoding"),
        Error::ProofVerification => PyValueError::new_err("proof did not verify"),
        Error::Rng => PyOSError::new_err("the operating system random number generator failed"),
        Error::Batch | Error::Protocol => PyValueError::new_err("the protocol failed"),
    }
}

/// A server private key with its mode and suite.
pub(super) struct Key {
    pub(super) suite: Suite,
    server: Box<dyn Server>,
}

impl Key {
    pub(super) fn new(
        py: Python<'_>,
        mode: Mode,
        suite: Suite,
        source: Source<'_>,
    ) -> PyResult<Self> {
        if let Source::Seed(seed, _) = source
            && seed.len() != 32
        {
            return Err(PyValueError::new_err("seed must be 32 bytes"));
        }
        let key = match source {
            Source::Key(key) => Some(key),
            _ => None,
        };
        let server = py
            .detach(|| new_server(mode, suite, source))
            .map_err(error)?;
        // `new_with_key` zero-pads short NIST scalars; require the exact Ns-byte encoding.
        if key.is_some_and(|key| !bool::from(server.private_bytes().ct_eq(key))) {
            return Err(error(Error::Deserialization));
        }
        Ok(Self { suite, server })
    }

    pub(super) fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.server.private_bytes())
    }

    /// Validated public key bytes; `None` in base mode.
    pub(super) fn public_bytes(&self) -> Option<Vec<u8>> {
        self.server.public_bytes()
    }

    pub(super) fn blind_evaluate(
        &self,
        py: Python<'_>,
        blinded: &[u8],
        info: &[u8],
    ) -> PyResult<(Vec<u8>, Vec<u8>)> {
        py.detach(|| self.server.blind_evaluate(blinded, info))
            .map_err(error)
    }

    pub(super) fn evaluate<'py>(
        &self,
        py: Python<'py>,
        input: &[u8],
        info: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = py
            .detach(|| self.server.evaluate(input, info))
            .map_err(error)?;
        Ok(PyBytes::new(py, &output))
    }

    pub(super) fn ct_eq(&self, other: &Self) -> bool {
        self.suite == other.suite
            && bool::from(
                self.server
                    .private_bytes()
                    .ct_eq(&other.server.private_bytes()),
            )
    }
}

struct Blinded {
    client: Box<dyn Client>,
    input: Zeroizing<Vec<u8>>,
}

/// Client state between `blind` and `finalize`; `finalize` consumes it.
pub(super) struct ClientState {
    pub(super) suite: Suite,
    pub(super) blinded_element: Vec<u8>,
    state: Mutex<Option<Blinded>>,
}

impl ClientState {
    pub(super) fn blind(py: Python<'_>, mode: Mode, suite: Suite, input: &[u8]) -> PyResult<Self> {
        let (client, blinded_element) = py
            .detach(|| new_client(mode, suite, input))
            .map_err(error)?;
        Ok(Self {
            suite,
            blinded_element,
            state: Mutex::new(Some(Blinded {
                client,
                input: Zeroizing::new(input.to_vec()),
            })),
        })
    }

    fn state(&self) -> MutexGuard<'_, Option<Blinded>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn finalize<'py>(
        &self,
        py: Python<'py>,
        public_suite: Suite,
        evaluated: &[u8],
        proof: &[u8],
        public_key: &[u8],
        info: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let blinded = self
            .state()
            .take()
            .ok_or_else(|| PyValueError::new_err("client state was already finalized"))?;
        if public_suite != self.suite {
            return Err(wrong_suite());
        }
        let output = py
            .detach(|| {
                blinded
                    .client
                    .finalize(&blinded.input, evaluated, proof, public_key, info)
            })
            .map_err(error)?;
        Ok(PyBytes::new(py, &output))
    }
}

/// Selector enum over every RFC 9497 suite `voprf` implements.
macro_rules! selector {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal) => {
        $(#[$meta])*
        #[::pyo3::pyclass(name = $python_name, module = $python_module, frozen, eq)]
        #[derive(Clone, Copy, PartialEq)]
        pub(crate) enum $name {
            #[pyo3(name = "RISTRETTO255_SHA512")]
            Ristretto255Sha512,
            #[pyo3(name = "P256_SHA256")]
            P256Sha256,
            #[pyo3(name = "P384_SHA384")]
            P384Sha384,
            #[pyo3(name = "P521_SHA512")]
            P521Sha512,
        }

        impl From<$name> for $crate::oprf::template::Suite {
            fn from(value: $name) -> Self {
                match value {
                    $name::Ristretto255Sha512 => Self::Ristretto255Sha512,
                    $name::P256Sha256 => Self::P256Sha256,
                    $name::P384Sha384 => Self::P384Sha384,
                    $name::P521Sha512 => Self::P521Sha512,
                }
            }
        }

        impl From<$crate::oprf::template::Suite> for $name {
            fn from(value: $crate::oprf::template::Suite) -> Self {
                use $crate::oprf::template::Suite;
                match value {
                    Suite::Ristretto255Sha512 => Self::Ristretto255Sha512,
                    Suite::P256Sha256 => Self::P256Sha256,
                    Suite::P384Sha384 => Self::P384Sha384,
                    Suite::P521Sha512 => Self::P521Sha512,
                }
            }
        }

        impl $name {
            fn repr(suite: $crate::oprf::template::Suite) -> String {
                let variant = match Self::from(suite) {
                    Self::Ristretto255Sha512 => "RISTRETTO255_SHA512",
                    Self::P256Sha256 => "P256_SHA256",
                    Self::P384Sha384 => "P384_SHA384",
                    Self::P521Sha512 => "P521_SHA512",
                };
                format!("{}.{variant}", $python_name)
            }
        }
    };
}

pub(super) use selector;

pub(super) fn wrong_suite() -> PyErr {
    PyValueError::new_err("public key belongs to a different ciphersuite")
}

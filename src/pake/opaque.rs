use std::any::Any;
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Block, Params, RECOMMENDED_SALT_LEN, Version};
use getrandom::SysRng;
use opaque_ke::errors::{InternalError, ProtocolError};
use opaque_ke::hybrid_array::{Array, ArraySize};
use opaque_ke::ksf::Ksf;
use opaque_ke::{
    ClientLoginFinishParameters, ClientRegistrationFinishParameters, CredentialFinalization,
    CredentialRequest, CredentialResponse, Curve25519, Identifiers, RegistrationRequest,
    RegistrationResponse, RegistrationUpload, Ristretto255, ServerLoginParameters,
    ServerRegistration, TripleDh,
};
use pyo3::exceptions::{PyMemoryError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};
use rand_core::UnwrapErr;
use zeroize::{Zeroize, Zeroizing};

use crate::errors::InvalidTag;
use crate::secret::SecretBytes;

/// OPAQUE key stretching: Argon2id with OPAQUE's all-zero salt, or Identity.
#[derive(Default)]
struct Stretch(Option<Params>);

impl Ksf for Stretch {
    fn hash<L: ArraySize>(&self, input: Array<u8, L>) -> Result<Array<u8, L>, InternalError> {
        let Some(params) = &self.0 else {
            return Ok(input);
        };
        let input = Zeroizing::new(input);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        // argon2's own block allocation is freed without being wiped.
        let mut blocks = Zeroizing::new(Vec::new());
        blocks
            .try_reserve_exact(params.block_count())
            .map_err(|_| InternalError::KsfError)?;
        blocks.resize(params.block_count(), Block::default());
        let mut output = Array::default();
        argon2
            .hash_password_into_with_memory(
                input.as_slice(),
                &[0; RECOMMENDED_SALT_LEN],
                &mut output,
                blocks.as_mut_slice(),
            )
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

mod suite {
    use opaque_ke::CipherSuite;
    use sha2::{Sha256, Sha384, Sha512};

    use super::{Curve25519, Ristretto255, Stretch, TripleDh};

    macro_rules! suite {
        ($name:ident, $oprf:ty, $group:ty, $hash:ty) => {
            pub(super) struct $name;

            impl CipherSuite for $name {
                type OprfCs = $oprf;
                type KeyExchange = TripleDh<$group, $hash>;
                type Ksf = Stretch;
            }
        };
    }

    suite!(Ristretto255Sha512, Ristretto255, Ristretto255, Sha512);
    suite!(X25519Sha512, Ristretto255, Curve25519, Sha512);
    suite!(P256Sha256, p256::NistP256, p256::NistP256, Sha256);
    suite!(P384Sha384, p384::NistP384, p384::NistP384, Sha384);
    suite!(P521Sha512, p521::NistP521, p521::NistP521, Sha512);
}

/// Runs `$body` with `$cs` bound to the concrete opaque-ke ciphersuite of `$suite`.
macro_rules! with_suite {
    ($suite:expr, |$cs:ident| $body:expr) => {
        match $suite {
            Opaque::RISTRETTO255_SHA512 => {
                type $cs = suite::Ristretto255Sha512;
                $body
            }
            Opaque::X25519_SHA512 => {
                type $cs = suite::X25519Sha512;
                $body
            }
            Opaque::P256_SHA256 => {
                type $cs = suite::P256Sha256;
                $body
            }
            Opaque::P384_SHA384 => {
                type $cs = suite::P384Sha384;
                $body
            }
            Opaque::P521_SHA512 => {
                type $cs = suite::P521Sha512;
                $body
            }
        }
    };
}

type Boxed = Box<dyn Any + Send + Sync>;

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn protocol_error<T>(error: ProtocolError<T>) -> PyErr {
    match error {
        ProtocolError::InvalidLoginError => InvalidTag::new_err("OPAQUE authentication failed"),
        // Parameters are validated up front, so Argon2 only fails to allocate its memory.
        ProtocolError::LibraryError(InternalError::KsfError) => {
            PyMemoryError::new_err("cannot allocate Argon2 memory")
        }
        ProtocolError::ReflectedValueError => {
            PyValueError::new_err("server reflected the OPRF blinded element")
        }
        ProtocolError::SizeError {
            name,
            len,
            actual_len,
        } => PyValueError::new_err(format!("{name} must be {len} bytes, got {actual_len}")),
        _ => PyValueError::new_err("invalid OPAQUE message or state"),
    }
}

fn identifiers<'a>(client: Option<&'a [u8]>, server: Option<&'a [u8]>) -> Identifiers<'a> {
    Identifiers { client, server }
}

/// Reads `oxcrypto.password.argon2.Parameters`, or `None` for the Identity KSF.
fn stretch(ksf: &Bound<'_, PyAny>) -> PyResult<Stretch> {
    if ksf.is_none() {
        return Ok(Stretch(None));
    }
    let parameters = ksf
        .py()
        .import("oxcrypto.password.argon2")?
        .getattr("Parameters")?;
    if !ksf.is_instance(&parameters)? {
        return Err(PyTypeError::new_err(
            "ksf must be oxcrypto.password.argon2.Parameters or None",
        ));
    }
    let cost = |name| ksf.getattr(name)?.extract::<u32>();
    Params::new(
        cost("memory_cost")?,
        cost("time_cost")?,
        cost("parallelism")?,
        None,
    )
    .map(|params| Stretch(Some(params)))
    .map_err(|error| PyValueError::new_err(error.to_string()))
}

/// Moves a secret into a zeroizing buffer and wipes the original.
fn secret_bytes(mut value: impl AsMut<[u8]>) -> SecretBytes {
    let bytes = Zeroizing::new(value.as_mut().to_vec());
    value.as_mut().zeroize();
    SecretBytes(bytes)
}

/// Copies a secret into Python `bytes` and wipes the Rust copy.
fn secret<'py>(py: Python<'py>, mut value: impl AsMut<[u8]>) -> Bound<'py, PyBytes> {
    let bytes = PyBytes::new(py, value.as_mut());
    value.as_mut().zeroize();
    bytes
}

// opaque-ke ignores trailing bytes; reject them so every input has one encoding.
macro_rules! parse {
    ($ty:ty, $data:expr) => {{
        let data: &[u8] = $data;
        let value = <$ty>::deserialize(data).map_err(protocol_error)?;
        let mut encoded = value.serialize();
        let exact = encoded.len() == data.len();
        encoded.as_mut_slice().zeroize();
        if !exact {
            return Err(PyValueError::new_err("invalid length"));
        }
        value
    }};
}

/// A single-use protocol round: the opaque-ke state is taken out by `finish`.
struct Round(Mutex<Option<Boxed>>);

impl Round {
    fn new(state: impl Any + Send + Sync) -> Self {
        Self(Mutex::new(Some(Box::new(state))))
    }

    fn take<T: 'static>(&self) -> PyResult<T> {
        let state = self.0.lock().expect("state lock poisoned").take();
        let state = state.ok_or_else(|| PyValueError::new_err("protocol state already used"))?;
        Ok(*state.downcast().expect("state matches its ciphersuite"))
    }

    fn to_bytes<'py, T: 'static, S: AsMut<[u8]>>(
        &self,
        py: Python<'py>,
        serialize: impl FnOnce(&T) -> S,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let state = self.0.lock().expect("state lock poisoned");
        let state = state
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("protocol state already used"))?;
        let state = state.downcast_ref().expect("state matches its ciphersuite");
        Ok(secret(py, serialize(state)))
    }
}

/// OPAQUE-3DH (RFC 9807) ciphersuites.
#[pyclass(name = "OPAQUE", module = "oxcrypto.pake.opaque", frozen, eq, hash)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
pub(super) enum Opaque {
    RISTRETTO255_SHA512,
    X25519_SHA512,
    P256_SHA256,
    P384_SHA384,
    P521_SHA512,
}

#[pymethods]
impl Opaque {
    /// Generate a server setup (OPRF seed and server key pair) from the OS RNG.
    fn generate(&self) -> ServerSetup {
        let setup: Boxed = with_suite!(self, |CS| Box::new(opaque_ke::ServerSetup::<CS>::new(
            &mut rng()
        )));
        ServerSetup {
            suite: *self,
            setup,
        }
    }

    #[pyo3(signature = (data, /))]
    fn load_server_setup(&self, data: &[u8]) -> PyResult<ServerSetup> {
        let setup: Boxed = with_suite!(self, |CS| Box::new(parse!(
            opaque_ke::ServerSetup<CS>,
            data
        )));
        Ok(ServerSetup {
            suite: *self,
            setup,
        })
    }

    /// Client registration round 1: returns the state and the request for the server.
    #[pyo3(signature = (password, /))]
    fn start_registration<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
    ) -> PyResult<(ClientRegistration, Bound<'py, PyBytes>)> {
        with_suite!(self, |CS| {
            let start = opaque_ke::ClientRegistration::<CS>::start(&mut rng(), password)
                .map_err(protocol_error)?;
            let state = ClientRegistration {
                suite: *self,
                round: Round::new(start.state),
            };
            Ok((state, PyBytes::new(py, &start.message.serialize())))
        })
    }

    /// Client login round 1: returns the state and KE1 for the server.
    #[pyo3(signature = (password, /))]
    fn start_login<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
    ) -> PyResult<(ClientLogin, Bound<'py, PyBytes>)> {
        with_suite!(self, |CS| {
            let start = opaque_ke::ClientLogin::<CS>::start(&mut rng(), password)
                .map_err(protocol_error)?;
            let state = ClientLogin {
                suite: *self,
                round: Round::new(start.state),
            };
            Ok((state, PyBytes::new(py, &start.message.serialize())))
        })
    }

    #[pyo3(signature = (data, /))]
    fn load_client_registration(&self, data: &[u8]) -> PyResult<ClientRegistration> {
        let round = with_suite!(self, |CS| Round::new(parse!(
            opaque_ke::ClientRegistration<CS>,
            data
        )));
        Ok(ClientRegistration {
            suite: *self,
            round,
        })
    }

    #[pyo3(signature = (data, /))]
    fn load_client_login(&self, data: &[u8]) -> PyResult<ClientLogin> {
        let round = with_suite!(self, |CS| Round::new(parse!(
            opaque_ke::ClientLogin<CS>,
            data
        )));
        Ok(ClientLogin {
            suite: *self,
            round,
        })
    }

    #[pyo3(signature = (data, /))]
    fn load_server_login(&self, data: &[u8]) -> PyResult<ServerLogin> {
        let round = with_suite!(self, |CS| Round::new(parse!(
            opaque_ke::ServerLogin<CS>,
            data
        )));
        Ok(ServerLogin {
            suite: *self,
            round,
        })
    }
}

/// Server key material: OPRF seed, server key pair and the dummy key for unknown users.
#[pyclass(module = "oxcrypto.pake.opaque", frozen)]
pub(super) struct ServerSetup {
    suite: Opaque,
    setup: Boxed,
}

impl ServerSetup {
    fn get<T: 'static>(&self) -> &T {
        self.setup
            .downcast_ref()
            .expect("setup matches its ciphersuite")
    }
}

#[pymethods]
impl ServerSetup {
    #[getter]
    fn algorithm(&self) -> Opaque {
        self.suite
    }

    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        with_suite!(self.suite, |CS| PyBytes::new(
            py,
            &self
                .get::<opaque_ke::ServerSetup<CS>>()
                .keypair()
                .public()
                .serialize()
        ))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        with_suite!(self.suite, |CS| secret(
            py,
            self.get::<opaque_ke::ServerSetup<CS>>().serialize()
        ))
    }

    /// Server registration: evaluate the client's request for `credential_identifier`.
    #[pyo3(signature = (request, /, *, credential_identifier))]
    fn registration_response<'py>(
        &self,
        py: Python<'py>,
        request: &[u8],
        credential_identifier: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        with_suite!(self.suite, |CS| {
            let request = parse!(RegistrationRequest<CS>, request);
            let start = ServerRegistration::<CS>::start(
                self.get::<opaque_ke::ServerSetup<CS>>(),
                request,
                credential_identifier,
            )
            .map_err(protocol_error)?;
            Ok(PyBytes::new(py, &start.message.serialize()))
        })
    }

    /// Server login round 1: `record` is the registration upload, or `None` for an
    /// unknown user (a dummy response is produced). Returns the state and KE2.
    #[pyo3(signature = (record, ke1, /, *, credential_identifier, context = b"".as_slice(), client_identity = None, server_identity = None))]
    #[allow(clippy::too_many_arguments)]
    fn start_login<'py>(
        &self,
        py: Python<'py>,
        record: Option<&[u8]>,
        ke1: &[u8],
        credential_identifier: &[u8],
        context: &[u8],
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<(ServerLogin, Bound<'py, PyBytes>)> {
        with_suite!(self.suite, |CS| {
            let record = record
                .map(|record| -> PyResult<_> {
                    Ok(ServerRegistration::finish(parse!(
                        RegistrationUpload<CS>,
                        record
                    )))
                })
                .transpose()?;
            let ke1 = parse!(CredentialRequest<CS>, ke1);
            let parameters = ServerLoginParameters {
                context: Some(context),
                identifiers: identifiers(client_identity, server_identity),
            };
            let start = opaque_ke::ServerLogin::start(
                &mut rng(),
                self.get(),
                record,
                ke1,
                credential_identifier,
                parameters,
            )
            .map_err(protocol_error)?;
            let state = ServerLogin {
                suite: self.suite,
                round: Round::new(start.state),
            };
            Ok((state, PyBytes::new(py, &start.message.serialize())))
        })
    }

    fn __repr__(&self) -> String {
        format!("<ServerSetup OPAQUE.{:?}>", self.suite)
    }
}

/// Client registration state after `start_registration`; single use.
#[pyclass(module = "oxcrypto.pake.opaque", frozen)]
pub(super) struct ClientRegistration {
    suite: Opaque,
    round: Round,
}

impl ClientRegistration {
    fn round_finish<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
        response: &[u8],
        ksf: &Bound<'_, PyAny>,
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<(Bound<'py, PyBytes>, SecretBytes)> {
        with_suite!(self.suite, |CS| {
            let state = self.round.take::<opaque_ke::ClientRegistration<CS>>()?;
            let ksf = stretch(ksf)?;
            let response = parse!(RegistrationResponse<CS>, response);
            let finish = py
                .detach(|| {
                    let parameters = ClientRegistrationFinishParameters::new(
                        identifiers(client_identity, server_identity),
                        Some(&ksf),
                    );
                    state.finish(&mut rng(), password, response, parameters)
                })
                .map_err(protocol_error)?;
            let record = PyBytes::new(py, &finish.message.serialize());
            Ok((record, secret_bytes(finish.export_key)))
        })
    }
}

#[pymethods]
impl ClientRegistration {
    /// Finish registration: returns `(record, export_key)`; send `record` to the server.
    #[pyo3(signature = (password, response, /, *, ksf, client_identity = None, server_identity = None))]
    fn finish<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
        response: &[u8],
        ksf: &Bound<'_, PyAny>,
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let (record, export_key) = self.round_finish(
            py,
            password,
            response,
            ksf,
            client_identity,
            server_identity,
        )?;
        PyTuple::new(py, [record, PyBytes::new(py, &export_key.0)])
    }

    /// Finish registration like `finish`, returning the export key as `SecretBytes`.
    #[pyo3(signature = (password, response, /, *, ksf, client_identity = None, server_identity = None))]
    fn finish_secret<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
        response: &[u8],
        ksf: &Bound<'_, PyAny>,
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<(Bound<'py, PyBytes>, SecretBytes)> {
        self.round_finish(
            py,
            password,
            response,
            ksf,
            client_identity,
            server_identity,
        )
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        with_suite!(self.suite, |CS| self
            .round
            .to_bytes(py, |state: &opaque_ke::ClientRegistration<CS>| state
                .serialize()))
    }

    fn __repr__(&self) -> String {
        format!("<ClientRegistration OPAQUE.{:?}>", self.suite)
    }
}

/// Client login state after `start_login`; single use.
#[pyclass(module = "oxcrypto.pake.opaque", frozen)]
pub(super) struct ClientLogin {
    suite: Opaque,
    round: Round,
}

impl ClientLogin {
    #[allow(clippy::too_many_arguments)]
    fn round_finish<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
        ke2: &[u8],
        ksf: &Bound<'_, PyAny>,
        context: &[u8],
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<(Bound<'py, PyBytes>, SecretBytes, SecretBytes)> {
        with_suite!(self.suite, |CS| {
            let state = self.round.take::<opaque_ke::ClientLogin<CS>>()?;
            let ksf = stretch(ksf)?;
            let ke2 = parse!(CredentialResponse<CS>, ke2);
            let finish = py
                .detach(|| {
                    let parameters = ClientLoginFinishParameters::new(
                        Some(context),
                        identifiers(client_identity, server_identity),
                        Some(&ksf),
                    );
                    state.finish(&mut rng(), password, ke2, parameters)
                })
                .map_err(protocol_error)?;
            let ke3 = PyBytes::new(py, &finish.message.serialize());
            let session_key = secret_bytes(finish.session_key);
            Ok((ke3, session_key, secret_bytes(finish.export_key)))
        })
    }
}

#[pymethods]
impl ClientLogin {
    /// Finish login: returns `(ke3, session_key, export_key)`. Raises `InvalidTag` when
    /// the password is wrong or the server cannot authenticate.
    #[pyo3(signature = (password, ke2, /, *, ksf, context = b"".as_slice(), client_identity = None, server_identity = None))]
    #[allow(clippy::too_many_arguments)]
    fn finish<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
        ke2: &[u8],
        ksf: &Bound<'_, PyAny>,
        context: &[u8],
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let (ke3, session_key, export_key) = self.round_finish(
            py,
            password,
            ke2,
            ksf,
            context,
            client_identity,
            server_identity,
        )?;
        PyTuple::new(
            py,
            [
                ke3,
                PyBytes::new(py, &session_key.0),
                PyBytes::new(py, &export_key.0),
            ],
        )
    }

    /// Finish login like `finish`, returning both keys as `SecretBytes`.
    #[pyo3(signature = (password, ke2, /, *, ksf, context = b"".as_slice(), client_identity = None, server_identity = None))]
    #[allow(clippy::too_many_arguments)]
    fn finish_secret<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
        ke2: &[u8],
        ksf: &Bound<'_, PyAny>,
        context: &[u8],
        client_identity: Option<&[u8]>,
        server_identity: Option<&[u8]>,
    ) -> PyResult<(Bound<'py, PyBytes>, SecretBytes, SecretBytes)> {
        self.round_finish(
            py,
            password,
            ke2,
            ksf,
            context,
            client_identity,
            server_identity,
        )
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        with_suite!(self.suite, |CS| self
            .round
            .to_bytes(py, |state: &opaque_ke::ClientLogin<CS>| state
                .serialize()))
    }

    fn __repr__(&self) -> String {
        format!("<ClientLogin OPAQUE.{:?}>", self.suite)
    }
}

/// Server login state after `ServerSetup.start_login`; single use.
#[pyclass(module = "oxcrypto.pake.opaque", frozen)]
pub(super) struct ServerLogin {
    suite: Opaque,
    round: Round,
}

impl ServerLogin {
    fn round_finish(&self, ke3: &[u8]) -> PyResult<SecretBytes> {
        with_suite!(self.suite, |CS| {
            let state = self.round.take::<opaque_ke::ServerLogin<CS>>()?;
            let ke3 = parse!(CredentialFinalization<CS>, ke3);
            // Context and identities are bound into KE2; opaque-ke ignores them here.
            let finish = state
                .finish(ke3, ServerLoginParameters::default())
                .map_err(protocol_error)?;
            Ok(secret_bytes(finish.session_key))
        })
    }
}

#[pymethods]
impl ServerLogin {
    /// Finish login with the client's KE3: returns the session key or raises `InvalidTag`.
    #[pyo3(signature = (ke3, /))]
    fn finish<'py>(&self, py: Python<'py>, ke3: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        self.round_finish(ke3).map(|key| PyBytes::new(py, &key.0))
    }

    /// Finish login like `finish`, returning the session key as `SecretBytes`.
    #[pyo3(signature = (ke3, /))]
    fn finish_secret(&self, ke3: &[u8]) -> PyResult<SecretBytes> {
        self.round_finish(ke3)
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        with_suite!(self.suite, |CS| self
            .round
            .to_bytes(py, |state: &opaque_ke::ServerLogin<CS>| state
                .serialize()))
    }

    fn __repr__(&self) -> String {
        format!("<ServerLogin OPAQUE.{:?}>", self.suite)
    }
}

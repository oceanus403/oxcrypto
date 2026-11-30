use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use ssh_key::authorized_keys::{self, AuthorizedKeys};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::known_hosts::{self, HostPatterns, KnownHosts};
use ssh_key::{HashAlg, Kdf, LineEnding, PrivateKey, PublicKey};

use super::convert::{self, Private, error};
use crate::errors::InvalidTag;

/// OpenSSH reads keys with any number of rounds; this bounds the work a crafted
/// key can demand (OpenSSH writes 16 by default).
const MAX_BCRYPT_ROUNDS: u32 = 1024;
const NONCE_SIZE: usize = 32;

/// OpenSSH key, `authorized_keys`, `known_hosts` and certificate formats.
#[pyclass(name = "OPENSSH", module = "oxcrypto.ssh.openssh", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Variant {
    #[pyo3(name = "OPENSSH")]
    OpenSsh,
}

fn text(data: &[u8]) -> PyResult<&str> {
    std::str::from_utf8(data).map_err(|_| PyValueError::new_err("data must be UTF-8 text"))
}

fn check_kdf(kdf: &Kdf) -> PyResult<()> {
    match kdf {
        Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS => Err(PyValueError::new_err(
            format!("bcrypt-pbkdf rounds must be at most {MAX_BCRYPT_ROUNDS}"),
        )),
        _ => Ok(()),
    }
}

fn os_error(error: impl std::fmt::Display) -> PyErr {
    pyo3::exceptions::PyOSError::new_err(error.to_string())
}

#[pymethods]
impl Variant {
    /// Load an `OPENSSH PRIVATE KEY` PEM block, decrypting it with `password`.
    #[pyo3(signature = (data, /, *, password = None))]
    fn load_private_key<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let key = PrivateKey::from_openssh(data).map_err(error)?;
        let key = match (key.is_encrypted(), password) {
            (false, None) => key,
            (false, Some(_)) => return Err(PyValueError::new_err("private key is not encrypted")),
            (true, None) => {
                return Err(PyValueError::new_err(
                    "private key is encrypted; pass password",
                ));
            }
            (true, Some(password)) => {
                check_kdf(key.kdf())?;
                py.detach(|| key.decrypt(password)).map_err(|e| match e {
                    ssh_key::Error::Crypto => {
                        InvalidTag::new_err("wrong password or corrupted key")
                    }
                    e => error(e),
                })?
            }
        };
        convert::private_object(py, key.key_data())
    }

    /// Encode as an `OPENSSH PRIVATE KEY` PEM block. With `password`, encrypt it with
    /// bcrypt-pbkdf (16 rounds) and AES-256-CTR, as `ssh-keygen` does.
    #[pyo3(signature = (private_key, /, *, password = None, comment = ""))]
    fn encode_private_key<'py>(
        &self,
        py: Python<'py>,
        private_key: &Bound<'py, PyAny>,
        password: Option<&[u8]>,
        comment: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key =
            PrivateKey::new(Private::extract(private_key)?.keypair()?, comment).map_err(error)?;
        let pem = match password {
            None => key.to_openssh(LineEnding::LF),
            Some([]) => return Err(PyValueError::new_err("password must not be empty")),
            Some(password) => py.detach(|| {
                key.encrypt(&mut getrandom::SysRng, password)?
                    .to_openssh(LineEnding::LF)
            }),
        }
        .map_err(error)?;
        Ok(PyBytes::new(py, pem.as_bytes()))
    }

    /// Load a public key line such as `ssh-ed25519 AAAA... comment`.
    #[pyo3(signature = (data, /))]
    fn load_public_key<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyAny>> {
        let key = PublicKey::from_openssh(text(data)?.trim()).map_err(error)?;
        convert::public_object(py, key.key_data())
    }

    /// Encode a public key line, without a trailing newline.
    #[pyo3(signature = (public_key, /, *, comment = ""))]
    fn encode_public_key<'py>(
        &self,
        py: Python<'py>,
        public_key: &Bound<'py, PyAny>,
        comment: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = PublicKey::new(convert::public_data(public_key)?, comment);
        Ok(PyBytes::new(
            py,
            key.to_openssh().map_err(error)?.as_bytes(),
        ))
    }

    /// The `SHA256:` fingerprint `ssh-keygen -l` prints.
    #[pyo3(signature = (public_key, /))]
    fn fingerprint(&self, public_key: &Bound<'_, PyAny>) -> PyResult<String> {
        Ok(convert::public_data(public_key)?
            .fingerprint(HashAlg::Sha256)
            .to_string())
    }

    /// Parse an `authorized_keys` file. Blank lines and comments are skipped.
    #[pyo3(signature = (data, /))]
    fn load_authorized_keys(&self, data: &[u8]) -> PyResult<Vec<AuthorizedKey>> {
        AuthorizedKeys::new(text(data)?)
            .map(|entry| entry.map(AuthorizedKey))
            .collect::<Result<_, _>>()
            .map_err(error)
    }

    /// Parse a `known_hosts` file. Blank lines and comments are skipped.
    #[pyo3(signature = (data, /))]
    fn load_known_hosts(&self, data: &[u8]) -> PyResult<Vec<KnownHost>> {
        KnownHosts::new(text(data)?)
            .map(|entry| entry.map(KnownHost))
            .collect::<Result<_, _>>()
            .map_err(error)
    }

    /// Load a certificate line such as `ssh-ed25519-cert-v01@openssh.com AAAA...`.
    #[pyo3(signature = (data, /))]
    fn load_certificate(&self, data: &[u8]) -> PyResult<Certificate> {
        ssh_key::Certificate::from_openssh(text(data)?.trim())
            .map(Certificate)
            .map_err(error)
    }

    /// Issue a certificate for `public_key`, signed by `ca_private_key`, with a random
    /// 32-byte nonce.
    #[pyo3(signature = (
        ca_private_key, public_key, /, *, principals, valid_after, valid_before,
        cert_type = "user", serial = 0, key_id = "", critical_options = None,
        extensions = None, comment = ""
    ))]
    #[allow(clippy::too_many_arguments)]
    fn sign_certificate(
        &self,
        py: Python<'_>,
        ca_private_key: &Bound<'_, PyAny>,
        public_key: &Bound<'_, PyAny>,
        principals: Vec<String>,
        #[pyo3(from_py_with = crate::int::valid_after)] valid_after: u64,
        #[pyo3(from_py_with = crate::int::valid_before)] valid_before: u64,
        cert_type: &str,
        #[pyo3(from_py_with = crate::int::serial)] serial: u64,
        key_id: &str,
        critical_options: Option<BTreeMap<String, String>>,
        extensions: Option<BTreeMap<String, String>>,
        comment: &str,
    ) -> PyResult<Certificate> {
        let cert_type = match cert_type {
            "user" => CertType::User,
            "host" => CertType::Host,
            _ => {
                return Err(PyValueError::new_err(
                    r#"cert_type must be "user" or "host""#,
                ));
            }
        };
        if principals.is_empty() {
            return Err(PyValueError::new_err("principals must not be empty"));
        }
        let signer = Private::extract(ca_private_key)?.signer()?;
        let mut nonce = vec![0; NONCE_SIZE];
        getrandom::fill(&mut nonce).map_err(os_error)?;
        let mut builder = Builder::new(
            nonce,
            convert::public_data(public_key)?,
            valid_after,
            valid_before,
        )
        .map_err(error)?;
        builder
            .serial(serial)
            .and_then(|b| b.cert_type(cert_type))
            .and_then(|b| b.key_id(key_id))
            .and_then(|b| b.comment(comment))
            .map_err(error)?;
        for principal in principals {
            builder.valid_principal(principal).map_err(error)?;
        }
        for (name, value) in critical_options.unwrap_or_default() {
            builder.critical_option(name, value).map_err(error)?;
        }
        for (name, value) in extensions.unwrap_or_default() {
            builder.extension(name, value).map_err(error)?;
        }
        py.detach(|| builder.sign(&signer))
            .map(Certificate)
            .map_err(error)
    }
}

/// One `authorized_keys` entry.
#[pyclass(name = "AuthorizedKey", module = "oxcrypto.ssh.openssh", frozen, eq)]
#[derive(PartialEq)]
pub(super) struct AuthorizedKey(authorized_keys::Entry);

#[pymethods]
impl AuthorizedKey {
    /// Options such as `no-pty` or `command="..."`, in file order.
    #[getter]
    fn options(&self) -> Vec<String> {
        self.0.config_opts().iter().map(str::to_owned).collect()
    }

    /// The key algorithm, for example `ssh-ed25519`.
    #[getter]
    fn algorithm(&self) -> String {
        self.0.public_key().algorithm().to_string()
    }

    #[getter]
    fn comment(&self) -> String {
        self.0.public_key().comment().as_str_lossy().to_owned()
    }

    /// The entry's key as an oxcrypto public key.
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        convert::public_object(py, self.0.public_key().key_data())
    }
}

/// One `known_hosts` entry.
#[pyclass(name = "KnownHost", module = "oxcrypto.ssh.openssh", frozen, eq)]
#[derive(PartialEq)]
pub(super) struct KnownHost(known_hosts::Entry);

#[pymethods]
impl KnownHost {
    /// `"@cert-authority"`, `"@revoked"` or `None`.
    #[getter]
    fn marker(&self) -> Option<&str> {
        self.0.marker().map(known_hosts::Marker::as_str)
    }

    /// Host patterns, empty when the host name is hashed.
    #[getter]
    fn hosts(&self) -> Vec<String> {
        match self.0.host_patterns() {
            HostPatterns::Patterns(patterns) => patterns.clone(),
            HostPatterns::HashedName { .. } => Vec::new(),
        }
    }

    /// `(salt, hash)` of a hashed `|1|` host name, or `None`.
    #[getter]
    fn hashed_host<'py>(
        &self,
        py: Python<'py>,
    ) -> Option<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        match self.0.host_patterns() {
            HostPatterns::HashedName { salt, hash } => {
                Some((PyBytes::new(py, salt), PyBytes::new(py, hash)))
            }
            HostPatterns::Patterns(_) => None,
        }
    }

    /// The key algorithm, for example `ssh-ed25519`.
    #[getter]
    fn algorithm(&self) -> String {
        self.0.public_key().algorithm().to_string()
    }

    #[getter]
    fn comment(&self) -> String {
        self.0.public_key().comment().as_str_lossy().to_owned()
    }

    /// The entry's key as an oxcrypto public key.
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        convert::public_object(py, self.0.public_key().key_data())
    }
}

/// An OpenSSH certificate (`*-cert-v01@openssh.com`).
#[pyclass(name = "Certificate", module = "oxcrypto.ssh.openssh", frozen, eq)]
#[derive(PartialEq)]
pub(super) struct Certificate(ssh_key::Certificate);

#[pymethods]
impl Certificate {
    /// The certified key's algorithm, for example `ssh-ed25519`.
    #[getter]
    fn algorithm(&self) -> String {
        self.0.algorithm().to_string()
    }

    #[getter]
    fn cert_type(&self) -> &'static str {
        match self.0.cert_type() {
            CertType::User => "user",
            CertType::Host => "host",
        }
    }

    #[getter]
    fn serial(&self) -> u64 {
        self.0.serial()
    }

    #[getter]
    fn key_id(&self) -> &str {
        self.0.key_id()
    }

    #[getter]
    fn principals(&self) -> Vec<String> {
        self.0.valid_principals().to_vec()
    }

    #[getter]
    fn valid_after(&self) -> u64 {
        self.0.valid_after()
    }

    #[getter]
    fn valid_before(&self) -> u64 {
        self.0.valid_before()
    }

    #[getter]
    fn critical_options(&self) -> BTreeMap<String, String> {
        self.0.critical_options().0.clone()
    }

    #[getter]
    fn extensions(&self) -> BTreeMap<String, String> {
        self.0.extensions().0.clone()
    }

    #[getter]
    fn comment(&self) -> &str {
        self.0.comment()
    }

    #[getter]
    fn nonce<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.nonce())
    }

    /// The certified key as an oxcrypto public key.
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        convert::public_object(py, self.0.public_key())
    }

    /// The signing CA's key as an oxcrypto public key.
    fn signature_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        convert::public_object(py, self.0.signature_key())
    }

    /// Return whether `ca_public_key` signed this certificate and `timestamp` (Unix
    /// seconds, default now) is within its validity period. Principals, critical
    /// options and revocation are not checked.
    #[pyo3(signature = (ca_public_key, /, *, timestamp = None))]
    fn verify(
        &self,
        py: Python<'_>,
        ca_public_key: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::timestamp)] timestamp: Option<u64>,
    ) -> PyResult<bool> {
        let ca = convert::public_data(ca_public_key)?.fingerprint(HashAlg::Sha256);
        let timestamp = match timestamp {
            Some(timestamp) => timestamp,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(os_error)?
                .as_secs(),
        };
        Ok(py.detach(|| self.0.validate_at(timestamp, [&ca]).is_ok()))
    }

    /// Encode as a certificate line.
    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            self.0.to_openssh().map_err(error)?.as_bytes(),
        ))
    }
}

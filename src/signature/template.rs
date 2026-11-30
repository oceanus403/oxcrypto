use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::hash::sha2::Sha2;
use crate::hash::sha3::Sha3;
use getrandom::SysRng;
use pkcs8::der::pem::LineEnding;
use pkcs8::{Document, EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef, SecretDocument};
use std::fmt::Display;

/// Hash selectors accepted for ECDSA message digests.
#[derive(Clone, Copy)]
pub(crate) enum HashKind {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl HashKind {
    pub(crate) fn extract(hash: &Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(hash) = hash.cast::<Sha2>() {
            return Ok(match *hash.get() {
                Sha2::Sha224 => Self::Sha224,
                Sha2::Sha256 => Self::Sha256,
                Sha2::Sha384 => Self::Sha384,
                Sha2::Sha512 => Self::Sha512,
                Sha2::Sha512_224 => Self::Sha512_224,
                Sha2::Sha512_256 => Self::Sha512_256,
            });
        }
        if let Ok(hash) = hash.cast::<Sha3>() {
            return Ok(match *hash.get() {
                Sha3::Sha3_224 => Self::Sha3_224,
                Sha3::Sha3_256 => Self::Sha3_256,
                Sha3::Sha3_384 => Self::Sha3_384,
                Sha3::Sha3_512 => Self::Sha3_512,
            });
        }
        Err(PyTypeError::new_err(
            "hash must be an oxcrypto.hash SHA2 or SHA3 selector",
        ))
    }
}

/// Run `$body` with `$digest` bound to the RustCrypto type selected by `$kind`.
macro_rules! with_digest {
    ($kind:expr, $digest:ident => $body:expr) => {{
        use $crate::signature::template::HashKind;
        match $kind {
            HashKind::Sha224 => {
                type $digest = ::sha2::Sha224;
                $body
            }
            HashKind::Sha256 => {
                type $digest = ::sha2::Sha256;
                $body
            }
            HashKind::Sha384 => {
                type $digest = ::sha2::Sha384;
                $body
            }
            HashKind::Sha512 => {
                type $digest = ::sha2::Sha512;
                $body
            }
            HashKind::Sha512_224 => {
                type $digest = ::sha2::Sha512_224;
                $body
            }
            HashKind::Sha512_256 => {
                type $digest = ::sha2::Sha512_256;
                $body
            }
            HashKind::Sha3_224 => {
                type $digest = ::sha3::Sha3_224;
                $body
            }
            HashKind::Sha3_256 => {
                type $digest = ::sha3::Sha3_256;
                $body
            }
            HashKind::Sha3_384 => {
                type $digest = ::sha3::Sha3_384;
                $body
            }
            HashKind::Sha3_512 => {
                type $digest = ::sha3::Sha3_512;
                $body
            }
        }
    }};
}

pub(crate) use with_digest;

/// Hash `data`, or check that it already has the digest length when `prehashed`.
pub(crate) fn message_digest<D: ::digest::Digest>(
    data: &[u8],
    prehashed: bool,
) -> PyResult<Vec<u8>> {
    if !prehashed {
        return Ok(D::digest(data).to_vec());
    }
    if data.len() != <D as ::digest::Digest>::output_size() {
        return Err(PyValueError::new_err(format!(
            "prehashed data must be {} bytes",
            <D as ::digest::Digest>::output_size()
        )));
    }
    Ok(data.to_vec())
}

pub(crate) fn invalid<E>(message: &'static str) -> impl FnOnce(E) -> PyErr {
    move |_| PyValueError::new_err(message)
}

pub(crate) fn der_signature(encoding: &str) -> PyResult<bool> {
    match encoding {
        "der" => Ok(true),
        "raw" => Ok(false),
        _ => Err(PyValueError::new_err("encoding must be 'der' or 'raw'")),
    }
}

pub(crate) fn pem<'py>(py: Python<'py>, label: &str, der: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let pem = Zeroizing::new(
        pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, der)
            .map_err(|error| PyValueError::new_err(error.to_string()))?,
    );
    Ok(PyBytes::new(py, pem.as_bytes()))
}

/// Decode PEM and return its label and DER contents.
pub(crate) fn unpem(data: &[u8]) -> PyResult<(String, Zeroizing<Vec<u8>>)> {
    let (label, der) =
        pem_rfc7468::decode_vec(data).map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok((label.to_owned(), Zeroizing::new(der)))
}

/// Replace the subject public key of a DER SPKI document with `point`.
pub(crate) fn spki_with_point(spki: &[u8], point: &[u8]) -> PyResult<Vec<u8>> {
    use spki::der::Encode;

    let mut info = spki::SubjectPublicKeyInfoRef::try_from(spki)
        .map_err(invalid("invalid SubjectPublicKeyInfo"))?;
    info.subject_public_key = spki::der::asn1::BitStringRef::from_bytes(point)
        .map_err(invalid("invalid SubjectPublicKeyInfo"))?;
    info.to_der()
        .map_err(invalid("invalid SubjectPublicKeyInfo"))
}

pub(crate) fn os_error(error: getrandom::Error) -> PyErr {
    pyo3::exceptions::PyOSError::new_err(error.to_string())
}

/// Encode a private key as DER and return it with its PEM label.
pub(crate) fn private_der<K>(
    key: &K,
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<(&'static str, Zeroizing<Vec<u8>>)>
where
    K: pkcs8::EncodePrivateKey + sec1::EncodeEcPrivateKey,
{
    let (label, document) = match (format, password) {
        ("pkcs8", None) => (
            "PRIVATE KEY",
            key.to_pkcs8_der()
                .map_err(invalid("private key encoding failed"))?,
        ),
        ("pkcs8", Some(password)) => (
            "ENCRYPTED PRIVATE KEY",
            key.to_pkcs8_encrypted_der(password)
                .map_err(invalid("private key encoding failed"))?,
        ),
        ("sec1", None) => (
            "EC PRIVATE KEY",
            key.to_sec1_der()
                .map_err(invalid("private key encoding failed"))?,
        ),
        ("sec1", Some(_)) => {
            return Err(PyValueError::new_err("password requires format='pkcs8'"));
        }
        _ => return Err(PyValueError::new_err("format must be 'pkcs8' or 'sec1'")),
    };
    Ok((label, Zeroizing::new(document.as_bytes().to_vec())))
}

/// Reject PBES2 parameters that would panic or exhaust memory or time before key derivation.
pub(crate) fn check_pbes2(der: &[u8]) -> PyResult<()> {
    use pkcs8::der::Decode;
    use pkcs8::pkcs5::{EncryptionScheme, pbes2::Kdf};

    let Ok(info) = pkcs8::EncryptedPrivateKeyInfoRef::from_der(der) else {
        return Ok(());
    };
    let EncryptionScheme::Pbes2(params) = info.encryption_algorithm else {
        return Ok(());
    };
    match params.kdf {
        Kdf::Pbkdf2(kdf) if kdf.iteration_count > MAX_PBKDF2_ITERATIONS => Err(
            PyValueError::new_err("PBKDF2 iteration count exceeds 10000000"),
        ),
        Kdf::Scrypt(kdf) => {
            let n = kdf.cost_parameter;
            let rp = u64::from(kdf.block_size) * u64::from(kdf.parallelization);
            if n < 2
                || !n.is_power_of_two()
                || n > MAX_SCRYPT_N
                || rp >= 1 << 30
                || 128 * u64::from(kdf.block_size) * (n + u64::from(kdf.parallelization))
                    > MAX_SCRYPT_MEMORY
            {
                Err(PyValueError::new_err(
                    "scrypt parameters must have N a power of two in [2, 2**20], \
                     r * p < 2**30 and 128 * r * (N + p) <= 2**30",
                ))
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_SCRYPT_N: u64 = 1 << 20;
const MAX_SCRYPT_MEMORY: u64 = 1 << 30;

/// Decode a DER private key in `format`, decrypting PKCS#8 when `password` is given.
pub(crate) fn private_from_der<K>(der: &[u8], format: &str, password: Option<&[u8]>) -> PyResult<K>
where
    K: pkcs8::DecodePrivateKey + sec1::DecodeEcPrivateKey,
{
    match (format, password) {
        ("pkcs8", None) => {
            K::from_pkcs8_der(der).map_err(invalid("invalid or wrong-curve private key"))
        }
        ("pkcs8", Some(password)) => {
            check_pbes2(der)?;
            K::from_pkcs8_encrypted_der(der, password)
                .map_err(invalid("invalid or wrong-curve private key"))
        }
        ("sec1", None) => {
            K::from_sec1_der(der).map_err(invalid("invalid or wrong-curve private key"))
        }
        ("sec1", Some(_)) => Err(PyValueError::new_err("password requires format='pkcs8'")),
        _ => Err(PyValueError::new_err("format must be 'pkcs8' or 'sec1'")),
    }
}

/// Decode a PEM private key, choosing the format from its label.
pub(crate) fn private_from_pem<K>(data: &[u8], password: Option<&[u8]>) -> PyResult<K>
where
    K: pkcs8::DecodePrivateKey + sec1::DecodeEcPrivateKey,
{
    let (label, der) = unpem(data)?;
    match (label.as_str(), password) {
        ("PRIVATE KEY", None) | ("ENCRYPTED PRIVATE KEY", Some(_)) => {
            private_from_der(&der, "pkcs8", password)
        }
        ("EC PRIVATE KEY", None) => private_from_der(&der, "sec1", None),
        ("ENCRYPTED PRIVATE KEY", None) => Err(PyValueError::new_err("password is required")),
        ("PRIVATE KEY" | "EC PRIVATE KEY", Some(_)) => {
            Err(PyValueError::new_err("private key is not encrypted"))
        }
        _ => Err(PyValueError::new_err(format!(
            "unexpected PEM label {label:?}"
        ))),
    }
}

/// Encode a public key as DER SPKI with the given SEC1 point encoding.
pub(crate) fn public_der<K: spki::EncodePublicKey>(
    key: &K,
    format: &str,
    point: &[u8],
) -> PyResult<Vec<u8>> {
    if format != "spki" {
        return Err(PyValueError::new_err("format must be 'spki'"));
    }
    let document = key
        .to_public_key_der()
        .map_err(|_| PyValueError::new_err("public key encoding failed"))?;
    spki_with_point(document.as_bytes(), point)
}

pub(crate) fn public_from_der<K: spki::DecodePublicKey>(der: &[u8], format: &str) -> PyResult<K> {
    if format != "spki" {
        return Err(PyValueError::new_err("format must be 'spki'"));
    }
    K::from_public_key_der(der)
        .map_err(|_| PyValueError::new_err("invalid or wrong-curve public key"))
}

pub(crate) fn public_from_pem<K: spki::DecodePublicKey>(data: &[u8]) -> PyResult<K> {
    let (label, der) = unpem(data)?;
    if label != "PUBLIC KEY" {
        return Err(PyValueError::new_err(format!(
            "unexpected PEM label {label:?}"
        )));
    }
    public_from_der(&der, "spki")
}

/// Hash the encoding of a public key for `__hash__`.
pub(crate) fn key_hash(encoding: &(impl std::hash::Hash + ?Sized)) -> u64 {
    use std::hash::Hasher;

    let mut hasher = std::hash::DefaultHasher::new();
    encoding.hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

pub(crate) trait Secret: Send + Sync {
    fn public(&self) -> Box<dyn Public>;
    fn sign(&self, message: &[u8], context: &[u8], deterministic: bool) -> PyResult<Vec<u8>>;
    fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
    fn to_pkcs8(&self) -> PyResult<SecretDocument>;
}

pub(crate) trait Public: Send + Sync {
    fn verify(&self, signature: &[u8], message: &[u8], context: &[u8]) -> bool;
    fn to_bytes(&self) -> Vec<u8>;
    fn to_spki(&self) -> PyResult<Document>;
}

pub(crate) trait Ops: Sync {
    fn generate(&self) -> PyResult<Box<dyn Secret>>;
    fn load_private(&self, data: &[u8]) -> PyResult<Box<dyn Secret>>;
    fn load_public(&self, data: &[u8]) -> PyResult<Box<dyn Public>>;
    fn load_pkcs8(&self, der: &[u8]) -> PyResult<Box<dyn Secret>>;
    fn load_spki(&self, der: &[u8]) -> PyResult<Box<dyn Public>>;
}

pub(crate) fn random_seed<const N: usize>() -> PyResult<Zeroizing<[u8; N]>> {
    let mut seed = Zeroizing::new([0u8; N]);
    getrandom::fill(seed.as_mut()).map_err(value_error)?;
    Ok(seed)
}

fn check_format(format: &str, expected: &str) -> PyResult<()> {
    if format == expected {
        Ok(())
    } else {
        Err(value_error(format!(
            "unsupported format {format:?}, expected {expected:?}"
        )))
    }
}

pub(crate) fn encode_private(
    document: SecretDocument,
    format: &str,
    password: Option<&[u8]>,
    pem: bool,
) -> PyResult<Zeroizing<Vec<u8>>> {
    check_format(format, "pkcs8")?;
    let (label, document) = match password {
        None => ("PRIVATE KEY", document),
        Some(password) => (
            "ENCRYPTED PRIVATE KEY",
            PrivateKeyInfoRef::try_from(document.as_bytes())
                .and_then(|info| info.encrypt_with_rng(&mut SysRng, password))
                .map_err(value_error)?,
        ),
    };
    if pem {
        let pem = document
            .to_pem(label, LineEnding::LF)
            .map_err(value_error)?;
        Ok(Zeroizing::new(pem.as_bytes().to_vec()))
    } else {
        Ok(Zeroizing::new(document.as_bytes().to_vec()))
    }
}

pub(crate) fn decode_private(
    data: &[u8],
    password: Option<&[u8]>,
    pem: bool,
) -> PyResult<SecretDocument> {
    let document = if pem {
        let text = std::str::from_utf8(data).map_err(value_error)?;
        let (label, document) = SecretDocument::from_pem(text).map_err(value_error)?;
        let expected = if password.is_some() {
            "ENCRYPTED PRIVATE KEY"
        } else {
            "PRIVATE KEY"
        };
        if label != expected {
            return Err(value_error(format!(
                "unexpected PEM label {label:?}, expected {expected:?}"
            )));
        }
        document
    } else {
        SecretDocument::try_from(data).map_err(value_error)?
    };
    match password {
        None => Ok(document),
        Some(password) => {
            let info =
                EncryptedPrivateKeyInfoRef::try_from(document.as_bytes()).map_err(value_error)?;
            check_kdf(&info)?;
            info.decrypt(password).map_err(value_error)
        }
    }
}

// A crafted key must not abort the process (scrypt panics on N = 0) or run an unbounded KDF.
fn check_kdf(info: &EncryptedPrivateKeyInfoRef<'_>) -> PyResult<()> {
    let Some(kdf) = info.encryption_algorithm.pbes2().map(|params| &params.kdf) else {
        return Ok(());
    };
    if let Some(scrypt) = kdf.scrypt() {
        let n = scrypt.cost_parameter;
        let rp = u64::from(scrypt.block_size) * u64::from(scrypt.parallelization);
        // The memory product is evaluated only once N <= 2**20, so it cannot overflow.
        if n < 2
            || !n.is_power_of_two()
            || n > 1 << 20
            || rp >= 1 << 30
            || 128 * u64::from(scrypt.block_size) * n > 1 << 30
        {
            return Err(value_error(
                "unsupported scrypt parameters: N must be a power of two from 2 to 2**20, r * p below 2**30 and 128 * r * N at most 2**30",
            ));
        }
    }
    if kdf
        .pbkdf2()
        .is_some_and(|pbkdf2| pbkdf2.iteration_count > 10_000_000)
    {
        return Err(value_error(
            "unsupported PBKDF2 iteration count above 10,000,000",
        ));
    }
    Ok(())
}

pub(crate) fn encode_public(document: Document, format: &str, pem: bool) -> PyResult<Vec<u8>> {
    check_format(format, "spki")?;
    if pem {
        let pem = document
            .to_pem("PUBLIC KEY", LineEnding::LF)
            .map_err(value_error)?;
        Ok(pem.into_bytes())
    } else {
        Ok(document.into_vec())
    }
}

pub(crate) fn decode_public(data: &[u8], pem: bool) -> PyResult<Document> {
    if !pem {
        return Document::try_from(data).map_err(value_error);
    }
    let text = std::str::from_utf8(data).map_err(value_error)?;
    let (label, document) = Document::from_pem(text).map_err(value_error)?;
    if label != "PUBLIC KEY" {
        return Err(value_error(format!(
            "unexpected PEM label {label:?}, expected \"PUBLIC KEY\""
        )));
    }
    Ok(document)
}

/// Generates the selector methods and key classes shared by ML-DSA, SLH-DSA and FN-DSA.
macro_rules! raw_signature_keys {
    ($variant:ident, $private:ident, $private_name:literal, $public:ident, $public_name:literal, $module:literal,
     { $($selector_methods:tt)* }, { $($private_methods:tt)* }, { $($public_methods:tt)* }) => {
        #[pymethods]
        impl $variant {
            /// Generate a private key from the operating system CSPRNG.
            fn generate(&self, py: Python<'_>) -> PyResult<$private> {
                let ops = self.ops();
                let key = py.detach(|| ops.generate())?;
                Ok($private {
                    variant: *self,
                    key,
                })
            }

            /// Load a private key from its raw encoding.
            #[pyo3(signature = (data, /))]
            fn load_private_bytes(&self, py: Python<'_>, data: &[u8]) -> PyResult<$private> {
                let ops = self.ops();
                let key = py.detach(|| ops.load_private(data))?;
                Ok($private {
                    variant: *self,
                    key,
                })
            }

            /// Load a public key from its raw encoding.
            #[pyo3(signature = (data, /))]
            fn load_public_bytes(&self, data: &[u8]) -> PyResult<$public> {
                Ok($public {
                    variant: *self,
                    key: self.ops().load_public(data)?,
                })
            }

            $($selector_methods)*
        }

        #[doc = concat!("A ", $private_name, " private key. Not picklable or copyable.")]
        #[pyclass(name = $private_name, module = $module, frozen)]
        pub(crate) struct $private {
            variant: $variant,
            key: Box<dyn $crate::signature::template::Secret>,
        }

        #[pymethods]
        impl $private {
            #[getter]
            fn algorithm(&self) -> $variant {
                self.variant
            }

            fn public_key(&self) -> $public {
                $public {
                    variant: self.variant,
                    key: self.key.public(),
                }
            }

            /// Sign a message; hedged (randomized) unless `deterministic` is set.
            #[pyo3(signature = (message, /, *, context = b"".as_slice(), deterministic = false))]
            fn sign<'py>(
                &self,
                py: Python<'py>,
                message: crate::data::Data<'_>,
                context: &[u8],
                deterministic: bool,
            ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
                let signature = py.detach(|| self.key.sign(&message, context, deterministic))?;
                Ok(pyo3::types::PyBytes::new(py, &signature))
            }

            fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, pyo3::types::PyBytes> {
                pyo3::types::PyBytes::new(py, &self.key.to_bytes())
            }

            $($private_methods)*

            fn __eq__(&self, other: &Self) -> bool {
                use subtle::ConstantTimeEq;
                self.variant == other.variant
                    && bool::from(self.key.to_bytes().ct_eq(&other.key.to_bytes()))
            }

            fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
                Ok(format!(
                    "<{} {}>",
                    $private_name,
                    slf.getattr("algorithm")?.repr()?
                ))
            }
        }

        #[doc = concat!("A ", $public_name, " public key.")]
        #[pyclass(name = $public_name, module = $module, frozen)]
        pub(crate) struct $public {
            variant: $variant,
            key: Box<dyn $crate::signature::template::Public>,
        }

        #[pymethods]
        impl $public {
            #[getter]
            fn algorithm(&self) -> $variant {
                self.variant
            }

            /// Verify a signature over a message and return whether it is valid.
            #[pyo3(signature = (signature, message, /, *, context = b"".as_slice()))]
            fn verify(
                &self,
                py: Python<'_>,
                signature: &[u8],
                message: crate::data::Data<'_>,
                context: &[u8],
            ) -> PyResult<bool> {
                if context.len() > 255 {
                    return Err(::pyo3::exceptions::PyValueError::new_err(
                        "context must be at most 255 bytes",
                    ));
                }
                Ok(py.detach(|| self.key.verify(signature, &message, context)))
            }

            fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, pyo3::types::PyBytes> {
                pyo3::types::PyBytes::new(py, &self.key.to_bytes())
            }

            $($public_methods)*

            fn __eq__(&self, other: &Self) -> bool {
                self.variant == other.variant && self.key.to_bytes() == other.key.to_bytes()
            }

            fn __hash__(&self) -> u64 {
                $crate::signature::template::key_hash(&self.key.to_bytes())
            }

            fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
                Ok(format!(
                    "<{} {}>",
                    $public_name,
                    slf.getattr("algorithm")?.repr()?
                ))
            }
        }
    };
}

pub(crate) use raw_signature_keys;

/// [`raw_signature_keys`] with PKCS#8 and SPKI encodings.
macro_rules! signature_keys {
    ($variant:ident, $private:ident, $private_name:literal, $public:ident, $public_name:literal, $module:literal) => {
        $crate::signature::template::raw_signature_keys!(
            $variant,
            $private,
            $private_name,
            $public,
            $public_name,
            $module,
            {
                /// Load a PKCS#8 DER private key, optionally PBES2-encrypted.
                #[pyo3(signature = (data, /, *, password = None))]
                fn load_private_der(
                    &self,
                    py: Python<'_>,
                    data: &[u8],
                    password: Option<&[u8]>,
                ) -> PyResult<$private> {
                    self.load_pkcs8(py, data, password, false)
                }

                /// Load a PKCS#8 PEM private key, optionally PBES2-encrypted.
                #[pyo3(signature = (data, /, *, password = None))]
                fn load_private_pem(
                    &self,
                    py: Python<'_>,
                    data: &[u8],
                    password: Option<&[u8]>,
                ) -> PyResult<$private> {
                    self.load_pkcs8(py, data, password, true)
                }

                /// Load an SPKI DER public key.
                #[pyo3(signature = (data, /))]
                fn load_public_der(&self, data: &[u8]) -> PyResult<$public> {
                    let document = $crate::signature::template::decode_public(data, false)?;
                    Ok($public {
                        variant: *self,
                        key: self.ops().load_spki(document.as_bytes())?,
                    })
                }

                /// Load an SPKI PEM public key.
                #[pyo3(signature = (data, /))]
                fn load_public_pem(&self, data: &[u8]) -> PyResult<$public> {
                    let document = $crate::signature::template::decode_public(data, true)?;
                    Ok($public {
                        variant: *self,
                        key: self.ops().load_spki(document.as_bytes())?,
                    })
                }
            },
            {
                #[pyo3(signature = (*, format = "pkcs8", password = None))]
                fn to_der<'py>(
                    &self,
                    py: Python<'py>,
                    format: &str,
                    password: Option<&[u8]>,
                ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
                    let der = py.detach(|| {
                        $crate::signature::template::encode_private(
                            self.key.to_pkcs8()?,
                            format,
                            password,
                            false,
                        )
                    })?;
                    Ok(pyo3::types::PyBytes::new(py, &der))
                }

                #[pyo3(signature = (*, format = "pkcs8", password = None))]
                fn to_pem<'py>(
                    &self,
                    py: Python<'py>,
                    format: &str,
                    password: Option<&[u8]>,
                ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
                    let pem = py.detach(|| {
                        $crate::signature::template::encode_private(
                            self.key.to_pkcs8()?,
                            format,
                            password,
                            true,
                        )
                    })?;
                    Ok(pyo3::types::PyBytes::new(py, &pem))
                }
            },
            {
                #[pyo3(signature = (*, format = "spki"))]
                fn to_der<'py>(
                    &self,
                    py: Python<'py>,
                    format: &str,
                ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
                    let der = $crate::signature::template::encode_public(
                        self.key.to_spki()?,
                        format,
                        false,
                    )?;
                    Ok(pyo3::types::PyBytes::new(py, &der))
                }

                #[pyo3(signature = (*, format = "spki"))]
                fn to_pem<'py>(
                    &self,
                    py: Python<'py>,
                    format: &str,
                ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
                    let pem = $crate::signature::template::encode_public(
                        self.key.to_spki()?,
                        format,
                        true,
                    )?;
                    Ok(pyo3::types::PyBytes::new(py, &pem))
                }
            }
        );

        impl $variant {
            fn load_pkcs8(
                &self,
                py: Python<'_>,
                data: &[u8],
                password: Option<&[u8]>,
                pem: bool,
            ) -> PyResult<$private> {
                let ops = self.ops();
                let key = py.detach(|| {
                    let document =
                        $crate::signature::template::decode_private(data, password, pem)?;
                    ops.load_pkcs8(document.as_bytes())
                })?;
                Ok($private {
                    variant: *self,
                    key,
                })
            }
        }
    };
}

pub(crate) use signature_keys;

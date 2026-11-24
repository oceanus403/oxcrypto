use std::hash::{DefaultHasher, Hasher as _};

use digest::{Digest, FixedOutputReset, const_oid::AssociatedOid};
use getrandom::SysRng;
use pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};
use rsa::pkcs1::{
    DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey,
};
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, Pss, PublicKey};

use super::support::{self, Hash, value_error, with_digest};

const PKCS8_OR_PKCS1: &str = r#""pkcs8" or "pkcs1""#;
const SPKI_OR_PKCS1: &str = r#""spki" or "pkcs1""#;

/// An RSA private key. The private exponent and primes are zeroized when it is freed.
#[pyclass(name = "RSAPrivateKey", module = "oxcrypto.signature.rsa", frozen)]
pub(crate) struct RsaPrivateKey(pub(crate) PrivateKey);

/// An RSA public key.
#[pyclass(name = "RSAPublicKey", module = "oxcrypto.signature.rsa", frozen, eq)]
#[derive(PartialEq)]
pub(crate) struct RsaPublicKey(pub(crate) PublicKey);

impl RsaPrivateKey {
    fn new(mut key: PrivateKey) -> Self {
        // rsa 0.10 does not zeroize the cached CRT coefficient, so do not retain it.
        key.clear_precomputed();
        Self(key)
    }
}

pub(crate) fn loaded(key: PrivateKey) -> PyResult<RsaPrivateKey> {
    let bits = key.n().bit_width() as usize;
    if (PublicKey::MIN_SIZE..=PublicKey::MAX_SIZE).contains(&bits) {
        Ok(RsaPrivateKey::new(key))
    } else {
        Err(PyValueError::new_err(
            "key size must be between 1024 and 8192 bits",
        ))
    }
}

fn pkcs1_password(password: Option<&[u8]>) -> PyResult<()> {
    match password {
        Some(_) => Err(PyValueError::new_err(r#"password requires format="pkcs8""#)),
        None => Ok(()),
    }
}

#[pymethods]
impl RsaPrivateKey {
    /// The matching public key.
    fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey(self.0.to_public_key())
    }

    /// Modulus size in bits.
    #[getter]
    fn key_size(&self) -> u32 {
        self.0.n().bit_width()
    }

    /// Encode as DER: PKCS#8 (optionally encrypted with PBES2) or PKCS#1.
    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_der<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        match format {
            "pkcs8" => support::pkcs8_der(py, &self.0, password),
            "pkcs1" => {
                pkcs1_password(password)?;
                let document = self.0.to_pkcs1_der().map_err(value_error)?;
                Ok(PyBytes::new(py, document.as_bytes()))
            }
            _ => Err(support::unsupported_format(format, PKCS8_OR_PKCS1)),
        }
    }

    /// Encode as PEM: PKCS#8 (optionally encrypted with PBES2) or PKCS#1.
    #[pyo3(signature = (*, format = "pkcs8", password = None))]
    fn to_pem<'py>(
        &self,
        py: Python<'py>,
        format: &str,
        password: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        match format {
            "pkcs8" => support::pkcs8_pem(py, &self.0, password),
            "pkcs1" => {
                pkcs1_password(password)?;
                let document = self.0.to_pkcs1_pem(LineEnding::LF).map_err(value_error)?;
                Ok(PyBytes::new(py, document.as_bytes()))
            }
            _ => Err(support::unsupported_format(format, PKCS8_OR_PKCS1)),
        }
    }

    fn __eq__(&self, other: &Self) -> bool {
        support::private_eq(&self.0, &other.0)
    }
}

#[pymethods]
impl RsaPublicKey {
    /// Modulus size in bits.
    #[getter]
    fn key_size(&self) -> u32 {
        self.0.n().bit_width()
    }

    fn __hash__(&self) -> u64 {
        // `BoxedUint` hashes its limb count, which can differ between equal keys.
        let mut hasher = DefaultHasher::new();
        if let Ok(der) = self.0.to_pkcs1_der() {
            hasher.write(der.as_bytes());
        }
        hasher.finish()
    }

    /// Encode as DER: SubjectPublicKeyInfo or PKCS#1.
    #[pyo3(signature = (*, format = "spki"))]
    fn to_der<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let document = match format {
            "spki" => self.0.to_public_key_der().map_err(value_error)?,
            "pkcs1" => self.0.to_pkcs1_der().map_err(value_error)?,
            _ => return Err(support::unsupported_format(format, SPKI_OR_PKCS1)),
        };
        Ok(PyBytes::new(py, document.as_bytes()))
    }

    /// Encode as PEM: SubjectPublicKeyInfo or PKCS#1.
    #[pyo3(signature = (*, format = "spki"))]
    fn to_pem<'py>(&self, py: Python<'py>, format: &str) -> PyResult<Bound<'py, PyBytes>> {
        let document = match format {
            "spki" => self
                .0
                .to_public_key_pem(LineEnding::LF)
                .map_err(value_error)?,
            "pkcs1" => self.0.to_pkcs1_pem(LineEnding::LF).map_err(value_error)?,
            _ => return Err(support::unsupported_format(format, SPKI_OR_PKCS1)),
        };
        Ok(PyBytes::new(py, document.as_bytes()))
    }
}

/// Generate a key from the operating system CSPRNG.
pub(crate) fn generate(
    py: Python<'_>,
    bits: &Bound<'_, PyInt>,
    public_exponent: &Bound<'_, PyInt>,
) -> PyResult<RsaPrivateKey> {
    let bits = support::int_in(bits, 2048, 8192, "bits must be between 2048 and 8192")?;
    let exponent = support::int_in(
        public_exponent,
        65537,
        (1 << 33) - 1,
        "public_exponent must be odd and between 65537 and 2**33 - 1",
    )?;
    if exponent % 2 == 0 {
        return Err(PyValueError::new_err(
            "public_exponent must be odd and between 65537 and 2**33 - 1",
        ));
    }
    py.detach(|| PrivateKey::new_with_exp(&mut SysRng, bits as usize, BoxedUint::from(exponent)))
        .map(RsaPrivateKey::new)
        .map_err(|error| match error {
            rsa::Error::Rng => support::os_error(error),
            error => value_error(error),
        })
}

pub(crate) fn load_private_der(
    py: Python<'_>,
    data: &[u8],
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<RsaPrivateKey> {
    let key = match format {
        "pkcs8" => py.detach(|| support::from_pkcs8_der(data, password))?,
        "pkcs1" => {
            pkcs1_password(password)?;
            py.detach(|| PrivateKey::from_pkcs1_der(data))
                .map_err(value_error)?
        }
        _ => return Err(support::unsupported_format(format, PKCS8_OR_PKCS1)),
    };
    loaded(key)
}

pub(crate) fn load_private_pem(
    py: Python<'_>,
    data: &[u8],
    format: &str,
    password: Option<&[u8]>,
) -> PyResult<RsaPrivateKey> {
    let key = match format {
        "pkcs8" => py.detach(|| support::from_pkcs8_pem(data, password))?,
        "pkcs1" => {
            pkcs1_password(password)?;
            let text = support::pem_text(data)?;
            py.detach(|| PrivateKey::from_pkcs1_pem(text))
                .map_err(value_error)?
        }
        _ => return Err(support::unsupported_format(format, PKCS8_OR_PKCS1)),
    };
    loaded(key)
}

pub(crate) fn load_public_der(data: &[u8], format: &str) -> PyResult<RsaPublicKey> {
    match format {
        "spki" => PublicKey::from_public_key_der(data).map_err(value_error),
        "pkcs1" => PublicKey::from_pkcs1_der(data).map_err(value_error),
        _ => Err(support::unsupported_format(format, SPKI_OR_PKCS1)),
    }
    .map(RsaPublicKey)
}

pub(crate) fn load_public_pem(data: &[u8], format: &str) -> PyResult<RsaPublicKey> {
    let text = support::pem_text(data)?;
    match format {
        "spki" => PublicKey::from_public_key_pem(text).map_err(value_error),
        "pkcs1" => PublicKey::from_pkcs1_pem(text).map_err(value_error),
        _ => Err(support::unsupported_format(format, SPKI_OR_PKCS1)),
    }
    .map(RsaPublicKey)
}

/// `#[pymethods]` for an RSA selector: key generation and loading, then `$methods`.
macro_rules! rsa_selector {
    ($name:ident { $($methods:tt)* }) => {
        #[::pyo3::pymethods]
        impl $name {
        /// Generate a private key with a modulus of `bits` bits.
        #[staticmethod]
        #[pyo3(signature = (*, bits = None, public_exponent = None))]
        fn generate(
            py: ::pyo3::Python<'_>,
            bits: Option<&::pyo3::Bound<'_, ::pyo3::types::PyInt>>,
            public_exponent: Option<&::pyo3::Bound<'_, ::pyo3::types::PyInt>>,
        ) -> ::pyo3::PyResult<$crate::signature::rsa::RsaPrivateKey> {
            let bits = bits.cloned().unwrap_or_else(|| ::pyo3::types::PyInt::new(py, 3072));
            let exponent = public_exponent
                .cloned()
                .unwrap_or_else(|| ::pyo3::types::PyInt::new(py, 65537));
            $crate::signature::rsa::generate(py, &bits, &exponent)
        }

        /// Load a DER private key: PKCS#8 (optionally encrypted) or PKCS#1.
        #[staticmethod]
        #[pyo3(signature = (data, /, *, format = "pkcs8", password = None))]
        fn load_private_der(
            py: ::pyo3::Python<'_>,
            data: &[u8],
            format: &str,
            password: Option<&[u8]>,
        ) -> ::pyo3::PyResult<$crate::signature::rsa::RsaPrivateKey> {
            $crate::signature::rsa::load_private_der(py, data, format, password)
        }

        /// Load a PEM private key: PKCS#8 (optionally encrypted) or PKCS#1.
        #[staticmethod]
        #[pyo3(signature = (data, /, *, format = "pkcs8", password = None))]
        fn load_private_pem(
            py: ::pyo3::Python<'_>,
            data: &[u8],
            format: &str,
            password: Option<&[u8]>,
        ) -> ::pyo3::PyResult<$crate::signature::rsa::RsaPrivateKey> {
            $crate::signature::rsa::load_private_pem(py, data, format, password)
        }

        /// Load a DER public key: SubjectPublicKeyInfo or PKCS#1.
        #[staticmethod]
        #[pyo3(signature = (data, /, *, format = "spki"))]
        fn load_public_der(
            data: &[u8],
            format: &str,
        ) -> ::pyo3::PyResult<$crate::signature::rsa::RsaPublicKey> {
            $crate::signature::rsa::load_public_der(data, format)
        }

        /// Load a PEM public key: SubjectPublicKeyInfo or PKCS#1.
        #[staticmethod]
        #[pyo3(signature = (data, /, *, format = "spki"))]
        fn load_public_pem(
            data: &[u8],
            format: &str,
        ) -> ::pyo3::PyResult<$crate::signature::rsa::RsaPublicKey> {
            $crate::signature::rsa::load_public_pem(data, format)
        }

        $($methods)*
        }
    };
}

pub(crate) use rsa_selector;

pub(crate) enum Padding {
    Pkcs1v15,
    Pss,
}

macro_rules! signature_variants {
    ($($variant:ident = $python_name:literal => $padding:ident, $hash:ident;)+) => {
        /// RSA signature schemes (RFC 8017): RSASSA-PKCS1-v1_5 and RSASSA-PSS with MGF1.
        #[pyclass(name = "RSA", module = "oxcrypto.signature.rsa", frozen, eq)]
        #[derive(PartialEq)]
        pub(super) enum Rsa {
            $(#[pyo3(name = $python_name)] $variant),+
        }

        impl Rsa {
            fn scheme(&self) -> (Padding, Hash) {
                match self {
                    $(Self::$variant => (Padding::$padding, Hash::$hash)),+
                }
            }
        }
    };
}

signature_variants! {
    Pkcs1v15Sha1 = "PKCS1V15_SHA1" => Pkcs1v15, Sha1;
    Pkcs1v15Sha224 = "PKCS1V15_SHA224" => Pkcs1v15, Sha224;
    Pkcs1v15Sha256 = "PKCS1V15_SHA256" => Pkcs1v15, Sha256;
    Pkcs1v15Sha384 = "PKCS1V15_SHA384" => Pkcs1v15, Sha384;
    Pkcs1v15Sha512 = "PKCS1V15_SHA512" => Pkcs1v15, Sha512;
    Pkcs1v15Sha512_224 = "PKCS1V15_SHA512_224" => Pkcs1v15, Sha512_224;
    Pkcs1v15Sha512_256 = "PKCS1V15_SHA512_256" => Pkcs1v15, Sha512_256;
    Pkcs1v15Sha3_224 = "PKCS1V15_SHA3_224" => Pkcs1v15, Sha3_224;
    Pkcs1v15Sha3_256 = "PKCS1V15_SHA3_256" => Pkcs1v15, Sha3_256;
    Pkcs1v15Sha3_384 = "PKCS1V15_SHA3_384" => Pkcs1v15, Sha3_384;
    Pkcs1v15Sha3_512 = "PKCS1V15_SHA3_512" => Pkcs1v15, Sha3_512;
    PssSha1 = "PSS_SHA1" => Pss, Sha1;
    PssSha224 = "PSS_SHA224" => Pss, Sha224;
    PssSha256 = "PSS_SHA256" => Pss, Sha256;
    PssSha384 = "PSS_SHA384" => Pss, Sha384;
    PssSha512 = "PSS_SHA512" => Pss, Sha512;
    PssSha512_224 = "PSS_SHA512_224" => Pss, Sha512_224;
    PssSha512_256 = "PSS_SHA512_256" => Pss, Sha512_256;
    PssSha3_224 = "PSS_SHA3_224" => Pss, Sha3_224;
    PssSha3_256 = "PSS_SHA3_256" => Pss, Sha3_256;
    PssSha3_384 = "PSS_SHA3_384" => Pss, Sha3_384;
    PssSha3_512 = "PSS_SHA3_512" => Pss, Sha3_512;
}

/// The PSS salt length (default: the hash output size); PKCS#1 v1.5 takes none.
fn salt<D: Digest>(padding: &Padding, salt_length: Option<&Bound<'_, PyInt>>) -> PyResult<usize> {
    match (padding, salt_length) {
        (Padding::Pss, Some(length)) => length
            .extract()
            .map_err(|_| PyValueError::new_err("salt_length must be non-negative")),
        (Padding::Pss, None) => Ok(<D as Digest>::output_size()),
        (Padding::Pkcs1v15, None) => Ok(0),
        (Padding::Pkcs1v15, Some(_)) => {
            Err(PyValueError::new_err("salt_length is only valid for PSS"))
        }
    }
}

/// `rsa` allocates the salt before checking that it fits the key.
fn check_salt(key: &PrivateKey, salt: usize) -> PyResult<()> {
    if salt <= key.size() {
        Ok(())
    } else {
        Err(PyValueError::new_err(
            "salt_length is too large for the key",
        ))
    }
}

pub(crate) fn sign_hashed<D: Digest + FixedOutputReset + AssociatedOid>(
    key: &PrivateKey,
    padding: &Padding,
    salt: usize,
    hashed: &[u8],
) -> rsa::Result<Vec<u8>> {
    match padding {
        Padding::Pkcs1v15 => key.sign(Pkcs1v15Sign::new::<D>(), hashed),
        Padding::Pss => key.sign(Pss::<D>::new_with_salt(salt), hashed),
    }
}

pub(crate) fn verify_hashed<D: Digest + FixedOutputReset + AssociatedOid>(
    key: &PublicKey,
    padding: &Padding,
    salt: usize,
    hashed: &[u8],
    signature: &[u8],
) -> bool {
    match padding {
        Padding::Pkcs1v15 => key.verify(Pkcs1v15Sign::new::<D>(), hashed, signature),
        Padding::Pss => key.verify(Pss::<D>::new_with_salt(salt), hashed, signature),
    }
    .is_ok()
}

rsa_selector!(Rsa {
    /// Hash `message` and sign it. Signing is blinded with the operating system CSPRNG.
    #[pyo3(signature = (private_key, message, /, *, salt_length = None))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        private_key: &Bound<'py, RsaPrivateKey>,
        message: &[u8],
        salt_length: Option<&Bound<'_, PyInt>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (padding, hash) = self.scheme();
        let key = &private_key.get().0;
        let signature = with_digest!(hash, D => {
            let salt = salt::<D>(&padding, salt_length)?;
            check_salt(key, salt)?;
            py.detach(|| sign_hashed::<D>(key, &padding, salt, &D::digest(message)))
        })
        .map_err(value_error)?;
        Ok(PyBytes::new(py, &signature))
    }

    /// Sign a digest computed with this variant's hash.
    #[pyo3(signature = (private_key, digest, /, *, salt_length = None))]
    fn sign_prehash<'py>(
        &self,
        py: Python<'py>,
        private_key: &Bound<'py, RsaPrivateKey>,
        digest: &[u8],
        salt_length: Option<&Bound<'_, PyInt>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (padding, hash) = self.scheme();
        let key = &private_key.get().0;
        let signature = with_digest!(hash, D => {
            support::check_digest::<D>(digest)?;
            let salt = salt::<D>(&padding, salt_length)?;
            check_salt(key, salt)?;
            py.detach(|| sign_hashed::<D>(key, &padding, salt, digest))
        })
        .map_err(value_error)?;
        Ok(PyBytes::new(py, &signature))
    }

    /// Hash `message` and verify `signature` over it.
    #[pyo3(signature = (public_key, signature, message, /, *, salt_length = None))]
    fn verify(
        &self,
        py: Python<'_>,
        public_key: &Bound<'_, RsaPublicKey>,
        signature: &[u8],
        message: &[u8],
        salt_length: Option<&Bound<'_, PyInt>>,
    ) -> PyResult<bool> {
        let (padding, hash) = self.scheme();
        let key = &public_key.get().0;
        with_digest!(hash, D => {
            let salt = salt::<D>(&padding, salt_length)?;
            Ok(py.detach(|| verify_hashed::<D>(key, &padding, salt, &D::digest(message), signature)))
        })
    }

    /// Verify `signature` over a digest computed with this variant's hash.
    #[pyo3(signature = (public_key, signature, digest, /, *, salt_length = None))]
    fn verify_prehash(
        &self,
        py: Python<'_>,
        public_key: &Bound<'_, RsaPublicKey>,
        signature: &[u8],
        digest: &[u8],
        salt_length: Option<&Bound<'_, PyInt>>,
    ) -> PyResult<bool> {
        let (padding, hash) = self.scheme();
        let key = &public_key.get().0;
        with_digest!(hash, D => {
            support::check_digest::<D>(digest)?;
            let salt = salt::<D>(&padding, salt_length)?;
            Ok(py.detach(|| verify_hashed::<D>(key, &padding, salt, digest, signature)))
        })
    }
});

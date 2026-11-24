use digest::{Digest, FixedOutputReset};
use getrandom::SysRng;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rsa::{Oaep, Pkcs1v15Encrypt};

use crate::signature::rsa::{RsaPrivateKey, RsaPublicKey, rsa_selector};
use crate::signature::support::{Hash, value_error, with_digest};

macro_rules! encryption_variants {
    ($($variant:ident = $python_name:literal => $hash:expr;)+) => {
        /// RSA encryption schemes (RFC 8017): RSAES-OAEP with MGF1 and legacy RSAES-PKCS1-v1_5.
        #[pyclass(name = "RSA", module = "oxcrypto.encryption.rsa", frozen, eq)]
        #[derive(PartialEq)]
        pub(super) enum Rsa {
            $(#[pyo3(name = $python_name)] $variant),+
        }

        impl Rsa {
            /// The OAEP hash, or `None` for PKCS#1 v1.5.
            fn hash(&self) -> Option<Hash> {
                match self {
                    $(Self::$variant => $hash),+
                }
            }
        }
    };
}

encryption_variants! {
    OaepSha1 = "OAEP_SHA1" => Some(Hash::Sha1);
    OaepSha224 = "OAEP_SHA224" => Some(Hash::Sha224);
    OaepSha256 = "OAEP_SHA256" => Some(Hash::Sha256);
    OaepSha384 = "OAEP_SHA384" => Some(Hash::Sha384);
    OaepSha512 = "OAEP_SHA512" => Some(Hash::Sha512);
    OaepSha512_224 = "OAEP_SHA512_224" => Some(Hash::Sha512_224);
    OaepSha512_256 = "OAEP_SHA512_256" => Some(Hash::Sha512_256);
    OaepSha3_224 = "OAEP_SHA3_224" => Some(Hash::Sha3_224);
    OaepSha3_256 = "OAEP_SHA3_256" => Some(Hash::Sha3_256);
    OaepSha3_384 = "OAEP_SHA3_384" => Some(Hash::Sha3_384);
    OaepSha3_512 = "OAEP_SHA3_512" => Some(Hash::Sha3_512);
    Pkcs1v15 = "PKCS1V15" => None;
}

struct OaepParameters {
    hash: Hash,
    mgf1: Hash,
    label: Box<[u8]>,
}

/// The OAEP padding parameters, or `None` for PKCS#1 v1.5.
fn oaep(
    rsa: &Rsa,
    label: Option<&[u8]>,
    mgf1_hash: Option<&Bound<'_, Rsa>>,
) -> PyResult<Option<OaepParameters>> {
    let mgf1 = mgf1_hash
        .map(|selector| {
            selector
                .get()
                .hash()
                .ok_or_else(|| PyValueError::new_err("mgf1_hash must be an OAEP variant"))
        })
        .transpose()?;
    match rsa.hash() {
        Some(hash) => Ok(Some(OaepParameters {
            hash,
            mgf1: mgf1.unwrap_or(hash),
            label: label.unwrap_or_default().into(),
        })),
        None if label.is_none() && mgf1.is_none() => Ok(None),
        None => Err(PyValueError::new_err(
            "label and mgf1_hash are only valid for OAEP",
        )),
    }
}

fn padding<D, M>(label: Box<[u8]>) -> Oaep<D, M>
where
    D: Digest + FixedOutputReset,
    M: Digest + FixedOutputReset,
{
    Oaep::<D, M>::new_with_mgf_hash_and_label(label)
}

fn decryption_failed(_: rsa::Error) -> PyErr {
    PyValueError::new_err("decryption failed")
}

rsa_selector!(Rsa {
    /// Encrypt `plaintext` with the operating system CSPRNG.
    #[pyo3(signature = (public_key, plaintext, /, *, label = None, mgf1_hash = None))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        public_key: &Bound<'py, RsaPublicKey>,
        plaintext: &[u8],
        label: Option<&[u8]>,
        mgf1_hash: Option<&Bound<'_, Rsa>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = &public_key.get().0;
        let ciphertext = match oaep(self, label, mgf1_hash)? {
            Some(OaepParameters { hash, mgf1, label }) => with_digest!(hash, D => with_digest!(mgf1, M => {
                py.detach(|| key.encrypt(&mut SysRng, padding::<D, M>(label), plaintext))
            })),
            None => py.detach(|| key.encrypt(&mut SysRng, Pkcs1v15Encrypt, plaintext)),
        }
        .map_err(value_error)?;
        Ok(PyBytes::new(py, &ciphertext))
    }

    /// Decrypt `ciphertext`. PKCS#1 v1.5 uses implicit rejection: invalid padding returns
    /// a deterministic pseudorandom message instead of raising.
    #[pyo3(signature = (private_key, ciphertext, /, *, label = None, mgf1_hash = None))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        private_key: &Bound<'py, RsaPrivateKey>,
        ciphertext: &[u8],
        label: Option<&[u8]>,
        mgf1_hash: Option<&Bound<'_, Rsa>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = &private_key.get().0;
        let plaintext = zeroize::Zeroizing::new(
            match oaep(self, label, mgf1_hash)? {
                Some(OaepParameters { hash, mgf1, label }) => with_digest!(hash, D => with_digest!(mgf1, M => {
                    py.detach(|| key.decrypt(padding::<D, M>(label), ciphertext))
                })),
                None => py.detach(|| key.decrypt(Pkcs1v15Encrypt, ciphertext)),
            }
            .map_err(decryption_failed)?,
        );
        Ok(PyBytes::new(py, &plaintext))
    }
});

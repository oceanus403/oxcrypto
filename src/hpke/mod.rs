use hpke::HpkeError;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::errors::InvalidTag;

mod keys;
mod suite;

/// HPKE key encapsulation mechanisms (RFC 9180 §7.1 and draft-ietf-hpke-pq).
#[pyclass(
    name = "KEM",
    module = "oxcrypto.hpke",
    frozen,
    eq,
    hash,
    from_py_object
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kem {
    #[pyo3(name = "DHKEM_X25519_HKDF_SHA256")]
    X25519,
    #[pyo3(name = "DHKEM_P256_HKDF_SHA256")]
    P256,
    #[pyo3(name = "DHKEM_P384_HKDF_SHA384")]
    P384,
    #[pyo3(name = "DHKEM_P521_HKDF_SHA512")]
    P521,
    #[pyo3(name = "ML_KEM_768")]
    MlKem768,
    #[pyo3(name = "ML_KEM_1024")]
    MlKem1024,
    #[pyo3(name = "MLKEM768_P256")]
    MlKem768P256,
    #[pyo3(name = "MLKEM1024_P384")]
    MlKem1024P384,
    #[pyo3(name = "X_WING")]
    XWing,
}

/// HPKE key derivation functions (RFC 9180 §7.2 and draft-ietf-hpke-pq).
#[pyclass(
    name = "KDF",
    module = "oxcrypto.hpke",
    frozen,
    eq,
    hash,
    from_py_object
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kdf {
    #[pyo3(name = "HKDF_SHA256")]
    HkdfSha256,
    #[pyo3(name = "HKDF_SHA384")]
    HkdfSha384,
    #[pyo3(name = "HKDF_SHA512")]
    HkdfSha512,
    #[pyo3(name = "SHAKE128")]
    Shake128,
    #[pyo3(name = "SHAKE256")]
    Shake256,
    #[pyo3(name = "TURBOSHAKE128")]
    TurboShake128,
    #[pyo3(name = "TURBOSHAKE256")]
    TurboShake256,
}

/// HPKE AEADs (RFC 9180 §7.3), including the export-only mode.
#[pyclass(
    name = "AEAD",
    module = "oxcrypto.hpke",
    frozen,
    eq,
    hash,
    from_py_object
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Aead {
    #[pyo3(name = "AES_128_GCM")]
    Aes128Gcm,
    #[pyo3(name = "AES_256_GCM")]
    Aes256Gcm,
    #[pyo3(name = "CHACHA20_POLY1305")]
    ChaCha20Poly1305,
    #[pyo3(name = "EXPORT_ONLY")]
    ExportOnly,
}

impl Kem {
    /// Only the DH-based KEMs define AuthEncap and AuthDecap.
    fn supports_auth(self) -> bool {
        matches!(self, Self::X25519 | Self::P256 | Self::P384 | Self::P521)
    }
}

impl Kdf {
    /// SHAKE and TurboSHAKE use the one-stage key schedule of draft-ietf-hpke-pq.
    fn is_one_stage(self) -> bool {
        !matches!(self, Self::HkdfSha256 | Self::HkdfSha384 | Self::HkdfSha512)
    }
}

/// Runs `$body` with `$K` bound to the upstream KEM type.
macro_rules! with_kem {
    ($kem:expr, $K:ident => $body:expr) => {{
        use $crate::hpke::Kem as Id;
        match $kem {
            Id::X25519 => {
                type $K = ::hpke::kem::X25519HkdfSha256;
                $body
            }
            Id::P256 => {
                type $K = ::hpke::kem::DhP256HkdfSha256;
                $body
            }
            Id::P384 => {
                type $K = ::hpke::kem::DhP384HkdfSha384;
                $body
            }
            Id::P521 => {
                type $K = ::hpke::kem::DhP521HkdfSha512;
                $body
            }
            Id::MlKem768 => {
                type $K = ::hpke::kem::MlKem768;
                $body
            }
            Id::MlKem1024 => {
                type $K = ::hpke::kem::MlKem1024;
                $body
            }
            Id::MlKem768P256 => {
                type $K = ::hpke::kem::MlKem768P256;
                $body
            }
            Id::MlKem1024P384 => {
                type $K = ::hpke::kem::MlKem1024P384;
                $body
            }
            Id::XWing => {
                type $K = ::hpke::kem::XWing;
                $body
            }
        }
    }};
}

/// Runs `$body` with `$F` bound to the upstream KDF type.
macro_rules! with_kdf {
    ($kdf:expr, $F:ident => $body:expr) => {{
        use $crate::hpke::Kdf as Id;
        match $kdf {
            Id::HkdfSha256 => {
                type $F = ::hpke::kdf::HkdfSha256;
                $body
            }
            Id::HkdfSha384 => {
                type $F = ::hpke::kdf::HkdfSha384;
                $body
            }
            Id::HkdfSha512 => {
                type $F = ::hpke::kdf::HkdfSha512;
                $body
            }
            Id::Shake128 => {
                type $F = ::hpke::kdf::KdfShake128;
                $body
            }
            Id::Shake256 => {
                type $F = ::hpke::kdf::KdfShake256;
                $body
            }
            Id::TurboShake128 => {
                type $F = ::hpke::kdf::KdfTurboShake128;
                $body
            }
            Id::TurboShake256 => {
                type $F = ::hpke::kdf::KdfTurboShake256;
                $body
            }
        }
    }};
}

/// Runs `$body` with `$A` bound to the upstream AEAD type.
macro_rules! with_aead {
    ($aead:expr, $A:ident => $body:expr) => {{
        use $crate::hpke::Aead as Id;
        match $aead {
            Id::Aes128Gcm => {
                type $A = ::hpke::aead::AesGcm128;
                $body
            }
            Id::Aes256Gcm => {
                type $A = ::hpke::aead::AesGcm256;
                $body
            }
            Id::ChaCha20Poly1305 => {
                type $A = ::hpke::aead::ChaCha20Poly1305;
                $body
            }
            Id::ExportOnly => {
                type $A = ::hpke::aead::ExportOnlyAead;
                $body
            }
        }
    }};
}

pub(crate) use {with_aead, with_kdf, with_kem};

fn hpke_error(error: HpkeError) -> PyErr {
    match error {
        HpkeError::OpenError => InvalidTag::new_err("decryption failed"),
        error => PyValueError::new_err(error.to_string()),
    }
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let hpke = PyModule::new(module.py(), "hpke")?;
    hpke.add_class::<Kem>()?;
    hpke.add_class::<Kdf>()?;
    hpke.add_class::<Aead>()?;
    hpke.add_class::<keys::PrivateKey>()?;
    hpke.add_class::<keys::PublicKey>()?;
    hpke.add_class::<suite::CipherSuite>()?;
    hpke.add_class::<suite::SenderContext>()?;
    hpke.add_class::<suite::ReceiverContext>()?;
    module.add_submodule(&hpke)
}

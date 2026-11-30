use coins_bip32::Bip32Error;
use coins_bip32::ecdsa::{SigningKey, VerifyingKey};
use coins_bip32::path::DerivationPath;
use coins_bip32::primitives::{Hint, XKeyInfo};
use coins_bip32::xkeys::{Parent, XPriv, XPub};
use k256::schnorr;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use zeroize::{Zeroize, Zeroizing};

use super::bip39::Mnemonic;
use crate::signature::ecdsa::{EcdsaPrivateKey, EcdsaPublicKey};
use crate::signature::schnorr::{SchnorrPrivateKey, SchnorrPublicKey};

/// BIP-32 hierarchical deterministic keys.
#[pyclass(
    name = "BIP32",
    module = "oxcrypto.hd.bip32",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Bip32 {
    Secp256k1,
}

fn value_error(error: Bip32Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// Reject what BIP-32 test vector 5 lists as invalid but the version bytes do not cover.
fn check_info(info: &XKeyInfo) -> PyResult<()> {
    if info.hint != Hint::Legacy {
        return Err(PyValueError::new_err(
            "only xprv/xpub and tprv/tpub are supported",
        ));
    }
    if info.depth == 0 && (info.parent.0 != [0; 4] || info.index != 0) {
        return Err(PyValueError::new_err(
            "a depth-0 key must have a zero parent fingerprint and child number",
        ));
    }
    Ok(())
}

/// Parse `path`; paths starting with `m` are only valid on master (depth-0) keys.
fn parse_path(path: &str, depth: u8) -> PyResult<DerivationPath> {
    if path.starts_with('m') && depth != 0 {
        return Err(PyValueError::new_err(
            "paths starting with 'm' need a master key; drop the 'm/' prefix",
        ));
    }
    path.parse().map_err(value_error)
}

fn root(seed: &[u8]) -> PyResult<ExtendedPrivateKey> {
    if !(16..=64).contains(&seed.len()) {
        return Err(PyValueError::new_err("seed must be 16 to 64 bytes"));
    }
    XPriv::root_from_seed(seed, Some(Hint::Legacy))
        .map(ExtendedPrivateKey)
        .map_err(value_error)
}

#[pymethods]
impl Bip32 {
    /// Derive the master key from a 16- to 64-byte seed.
    #[pyo3(signature = (seed, /))]
    fn load_seed(&self, seed: &Bound<'_, PyAny>) -> PyResult<ExtendedPrivateKey> {
        root(crate::secret::key_material(seed)?)
    }

    /// Derive the master key from a BIP-39 mnemonic and passphrase.
    #[pyo3(signature = (mnemonic, /, *, passphrase = ""))]
    fn load_mnemonic(
        &self,
        py: Python<'_>,
        mnemonic: PyRef<'_, Mnemonic>,
        passphrase: &str,
    ) -> PyResult<ExtendedPrivateKey> {
        root(mnemonic.seed(py, passphrase).as_slice())
    }

    /// Load an `xprv` or `tprv` string.
    #[pyo3(signature = (data, /))]
    fn load_xprv(&self, data: &str) -> PyResult<ExtendedPrivateKey> {
        let key = XPriv::from_base58(data).map_err(value_error)?;
        check_info(key.as_ref())?;
        Ok(ExtendedPrivateKey(key))
    }

    /// Load an `xpub` or `tpub` string.
    #[pyo3(signature = (data, /))]
    fn load_xpub(&self, data: &str) -> PyResult<ExtendedPublicKey> {
        let key = XPub::from_base58(data).map_err(value_error)?;
        check_info(key.as_ref())?;
        Ok(key.into())
    }
}

macro_rules! extended_key {
    ($key:ident { $($methods:tt)* }) => {
        #[pymethods]
        impl $key {
        #[getter]
        fn algorithm(&self) -> Bip32 {
            Bip32::Secp256k1
        }

        #[getter]
        fn depth(&self) -> u8 {
            self.info().depth
        }

        /// The child number, including the hardened bit (`0x80000000`).
        #[getter]
        fn child_number(&self) -> u32 {
            self.info().index
        }

        #[getter]
        fn parent_fingerprint<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
            PyBytes::new(py, &self.info().parent.0)
        }

        #[getter]
        fn fingerprint<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
            PyBytes::new(py, &self.xkey().fingerprint().0)
        }

        /// Derive the child at `index`; indexes from `0x80000000` are hardened.
        #[pyo3(signature = (index, /))]
        fn derive_child(&self, py: Python<'_>, index: u32) -> PyResult<Self> {
            py.detach(|| self.xkey().derive_child(index))
                .map(Self::from)
                .map_err(value_error)
        }

        /// Derive along a path such as `m/44'/0'/0'/0/0` (`'` or `h` marks hardened steps).
        #[pyo3(signature = (path, /))]
        fn derive_path(&self, py: Python<'_>, path: &str) -> PyResult<Self> {
            let path = parse_path(path, self.info().depth)?;
            py.detach(|| self.xkey().derive_path(&path))
                .map(Self::from)
                .map_err(value_error)
        }

        $($methods)*
        }
    };
}

/// A BIP-32 extended private key. The `coins-bip32` crate zeroizes its scalar and chain code on drop.
#[pyclass(name = "ExtendedPrivateKey", module = "oxcrypto.hd.bip32", frozen)]
pub(super) struct ExtendedPrivateKey(XPriv);

impl ExtendedPrivateKey {
    fn info(&self) -> &XKeyInfo {
        self.0.as_ref()
    }

    fn xkey(&self) -> &XPriv {
        &self.0
    }
}

impl From<XPriv> for ExtendedPrivateKey {
    fn from(key: XPriv) -> Self {
        Self(key)
    }
}

extended_key!(ExtendedPrivateKey {

    fn public_key(&self) -> ExtendedPublicKey {
        self.0.verify_key().into()
    }

    /// Return the `xprv` (or `tprv`) string.
    fn to_xprv<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        PyString::new(py, &self.0.to_base58())
    }

    /// Return the key as an `oxcrypto.signature.ecdsa` SECP256K1 private key.
    fn to_ecdsa(&self) -> EcdsaPrivateKey {
        let key: &SigningKey = self.0.as_ref();
        EcdsaPrivateKey::secp256k1(key.clone())
    }

    /// Return the key as an `oxcrypto.signature.schnorr` BIP-340 private key.
    fn to_schnorr(&self) -> PyResult<SchnorrPrivateKey> {
        let key: &SigningKey = self.0.as_ref();
        schnorr::SigningKey::from_slice(&Zeroizing::new(key.to_bytes()))
            .map(SchnorrPrivateKey)
            .map_err(|_| PyValueError::new_err("invalid private key"))
    }

    /// Compare in constant time.
    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other
            .cast::<Self>()
            .is_ok_and(|other| self.0 == other.get().0)
    }

    fn __repr__(&self) -> String {
        format!(
            "ExtendedPrivateKey(algorithm=BIP32.SECP256K1, depth={})",
            self.info().depth
        )
    }
});

/// A BIP-32 extended public key. `XPub` is `Copy` and never wiped, so its parts are kept here
/// and the chain code is zeroized on drop.
#[pyclass(name = "ExtendedPublicKey", module = "oxcrypto.hd.bip32", frozen)]
pub(super) struct ExtendedPublicKey {
    key: VerifyingKey,
    info: XKeyInfo,
}

impl ExtendedPublicKey {
    fn info(&self) -> &XKeyInfo {
        &self.info
    }

    fn xkey(&self) -> XPub {
        XPub::new(self.key, self.info)
    }
}

impl From<XPub> for ExtendedPublicKey {
    fn from(key: XPub) -> Self {
        Self {
            key: *AsRef::<VerifyingKey>::as_ref(&key),
            info: *AsRef::<XKeyInfo>::as_ref(&key),
        }
    }
}

impl Drop for ExtendedPublicKey {
    fn drop(&mut self) {
        self.info.chain_code.zeroize();
    }
}

extended_key!(ExtendedPublicKey {

    /// Return the `xpub` (or `tpub`) string.
    fn to_xpub(&self) -> String {
        self.xkey().to_base58()
    }

    /// Return the key as an `oxcrypto.signature.ecdsa` SECP256K1 public key.
    fn to_ecdsa(&self) -> EcdsaPublicKey {
        EcdsaPublicKey::secp256k1(self.key)
    }

    /// Return the x-only key as an `oxcrypto.signature.schnorr` BIP-340 public key.
    fn to_schnorr(&self) -> PyResult<SchnorrPublicKey> {
        schnorr::VerifyingKey::from_slice(&self.xkey().to_sec1_bytes()[1..])
            .map(SchnorrPublicKey)
            .map_err(|_| PyValueError::new_err("invalid public key"))
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other
            .cast::<Self>()
            .is_ok_and(|other| self.xkey() == other.get().xkey())
    }

    fn __hash__(&self) -> u64 {
        crate::signature::template::key_hash(&self.to_xpub())
    }

    fn __repr__(&self) -> String {
        format!(
            "ExtendedPublicKey(algorithm=BIP32.SECP256K1, depth={})",
            self.info().depth
        )
    }
});

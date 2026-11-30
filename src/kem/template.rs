use std::marker::PhantomData;

use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use kem::{
    Ciphertext, Decapsulator, Encapsulate, EncapsulationKey, Generate, KeyExport, KeyInit,
    TryDecapsulate, TryKeyInit,
};
use zeroize::Zeroizing;

/// Private key state owned by a Python private key object.
pub(super) trait Secret: Send + Sync {
    fn public_key(&self) -> Box<dyn Public>;
    /// `None` when the ciphertext has the wrong length or the upstream crate rejects it.
    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
    fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
}

/// Public key state owned by a Python public key object.
pub(super) trait Public: Send + Sync {
    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<Vec<u8>>);
    fn to_bytes(&self) -> Vec<u8>;
}

/// One parameter set: key generation and raw-key loading.
pub(super) trait Backend: Sync {
    fn generate(&self) -> Result<Box<dyn Secret>, getrandom::Error>;
    fn load_private(&self, data: &[u8]) -> Option<Box<dyn Secret>>;
    fn load_public(&self, data: &[u8]) -> Option<Box<dyn Public>>;
}

pub(super) fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

struct Private<DK>(DK);
struct PublicKey<EK>(EK);

impl<DK> Secret for Private<DK>
where
    DK: TryDecapsulate + KeyExport + Send + Sync + 'static,
    EncapsulationKey<DK::Kem>: Send + Sync,
{
    fn public_key(&self) -> Box<dyn Public> {
        Box::new(PublicKey(self.0.encapsulation_key().clone()))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let ciphertext = Ciphertext::<DK::Kem>::try_from(ciphertext).ok()?;
        let shared = Zeroizing::new(self.0.try_decapsulate(&ciphertext).ok()?);
        Some(Zeroizing::new(shared.to_vec()))
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(Zeroizing::new(self.0.to_bytes()).to_vec())
    }
}

impl<EK: Encapsulate + Send + Sync> Public for PublicKey<EK> {
    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (ciphertext, shared) = self.0.encapsulate_with_rng(&mut os_rng());
        let shared = Zeroizing::new(shared);
        (ciphertext.to_vec(), Zeroizing::new(shared.to_vec()))
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

/// A `kem` crate decapsulation key serialized as its `KeyInit` seed.
pub(super) struct Seeded<DK>(PhantomData<fn() -> DK>);
/// A `kem` crate decapsulation key serialized as its full `TryKeyInit` encoding.
pub(super) struct Encoded<DK>(PhantomData<fn() -> DK>);

impl<DK> Seeded<DK> {
    pub(super) const BACKEND: Self = Self(PhantomData);
}

impl<DK> Encoded<DK> {
    pub(super) const BACKEND: Self = Self(PhantomData);
}

fn generate<DK>() -> Result<Box<dyn Secret>, getrandom::Error>
where
    DK: Generate + TryDecapsulate + KeyExport + Send + Sync + 'static,
    EncapsulationKey<DK::Kem>: Send + Sync,
{
    Ok(Box::new(Private(DK::try_generate()?)))
}

fn load_public<DK: Decapsulator>(data: &[u8]) -> Option<Box<dyn Public>>
where
    EncapsulationKey<DK::Kem>: Send + Sync,
{
    let key = EncapsulationKey::<DK::Kem>::new_from_slice(data).ok()?;
    Some(Box::new(PublicKey(key)))
}

impl<DK> Backend for Seeded<DK>
where
    DK: KeyInit + Generate + TryDecapsulate + KeyExport + Send + Sync + 'static,
    EncapsulationKey<DK::Kem>: Send + Sync,
{
    fn generate(&self) -> Result<Box<dyn Secret>, getrandom::Error> {
        generate::<DK>()
    }

    fn load_private(&self, data: &[u8]) -> Option<Box<dyn Secret>> {
        Some(Box::new(Private(DK::new_from_slice(data).ok()?)))
    }

    fn load_public(&self, data: &[u8]) -> Option<Box<dyn Public>> {
        load_public::<DK>(data)
    }
}

impl<DK> Backend for Encoded<DK>
where
    DK: TryKeyInit + Generate + TryDecapsulate + KeyExport + Send + Sync + 'static,
    EncapsulationKey<DK::Kem>: Send + Sync,
{
    fn generate(&self) -> Result<Box<dyn Secret>, getrandom::Error> {
        generate::<DK>()
    }

    fn load_private(&self, data: &[u8]) -> Option<Box<dyn Secret>> {
        Some(Box::new(Private(DK::new_from_slice(data).ok()?)))
    }

    fn load_public(&self, data: &[u8]) -> Option<Box<dyn Public>> {
        load_public::<DK>(data)
    }
}

macro_rules! kem {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $private:ident, $private_name:literal,
        $public:ident, $public_name:literal, $python_module:literal {
        $($variant:ident = $variant_name:literal => $backend:expr),+ $(,)?
    }) => {
        $crate::kem::template::kem! {
            $(#[$meta])*
            $name, $python_name, $private, $private_name, $public, $public_name, $python_module {
                $($variant = $variant_name => $backend),+
            } {} {} {}
        }
    };
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $private:ident, $private_name:literal,
        $public:ident, $public_name:literal, $python_module:literal {
        $($variant:ident = $variant_name:literal => $backend:expr),+ $(,)?
    } { $($selector_methods:tt)* } { $($private_methods:tt)* } { $($public_methods:tt)* }) => {
        $(#[$meta])*
        #[::pyo3::pyclass(name = $python_name, module = $python_module, frozen, eq, hash)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub(super) enum $name {
            $(#[pyo3(name = $variant_name)] $variant),+
        }

        impl $name {
            fn backend(&self) -> &'static dyn $crate::kem::template::Backend {
                match self {
                    $(Self::$variant => $backend),+
                }
            }

            fn label(&self) -> &'static str {
                match self {
                    $(Self::$variant => $variant_name),+
                }
            }
        }

        /// Private (decapsulation) key. Its Rust state is zeroized on drop.
        #[::pyo3::pyclass(name = $private_name, module = $python_module, frozen)]
        pub(super) struct $private {
            algorithm: $name,
            key: Box<dyn $crate::kem::template::Secret>,
        }

        /// Public (encapsulation) key.
        #[::pyo3::pyclass(name = $public_name, module = $python_module, frozen)]
        pub(super) struct $public {
            algorithm: $name,
            key: Box<dyn $crate::kem::template::Public>,
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Generate a private key from the operating system CSPRNG.
            fn generate(&self, py: ::pyo3::Python<'_>) -> ::pyo3::PyResult<$private> {
                let backend = self.backend();
                let key = py
                    .detach(|| backend.generate())
                    .map_err(|error| ::pyo3::exceptions::PyOSError::new_err(error.to_string()))?;
                Ok($private { algorithm: *self, key })
            }

            /// Load a private key from its raw encoding.
            #[pyo3(signature = (data, /))]
            fn load_private_bytes(
                &self,
                py: ::pyo3::Python<'_>,
                data: &[u8],
            ) -> ::pyo3::PyResult<$private> {
                let backend = self.backend();
                let key = py.detach(|| backend.load_private(data)).ok_or_else(|| {
                    ::pyo3::exceptions::PyValueError::new_err(format!(
                        "invalid {} private key",
                        self.label()
                    ))
                })?;
                Ok($private { algorithm: *self, key })
            }

            /// Load a public key from its raw encoding.
            #[pyo3(signature = (data, /))]
            fn load_public_bytes(
                &self,
                py: ::pyo3::Python<'_>,
                data: &[u8],
            ) -> ::pyo3::PyResult<$public> {
                let backend = self.backend();
                let key = py.detach(|| backend.load_public(data)).ok_or_else(|| {
                    ::pyo3::exceptions::PyValueError::new_err(format!(
                        "invalid {} public key",
                        self.label()
                    ))
                })?;
                Ok($public { algorithm: *self, key })
            }

            $($selector_methods)*
        }

        #[::pyo3::pymethods]
        impl $private {
            #[getter]
            fn algorithm(&self) -> $name {
                self.algorithm
            }

            fn public_key(&self) -> $public {
                $public { algorithm: self.algorithm, key: self.key.public_key() }
            }

            /// Recover the shared secret from a ciphertext.
            #[pyo3(signature = (ciphertext, /))]
            fn decapsulate<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                ciphertext: &[u8],
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let shared = self.decapsulate_secret(py, ciphertext)?;
                Ok(::pyo3::types::PyBytes::new(py, &shared.0))
            }

            /// Recover the shared secret into a Rust-owned buffer.
            #[pyo3(signature = (ciphertext, /))]
            fn decapsulate_secret(
                &self,
                py: ::pyo3::Python<'_>,
                ciphertext: &[u8],
            ) -> ::pyo3::PyResult<$crate::secret::SecretBytes> {
                py.detach(|| self.key.decapsulate(ciphertext)).map($crate::secret::SecretBytes).ok_or_else(|| {
                    $crate::errors::InvalidTag::new_err(format!(
                        "invalid {} ciphertext",
                        self.algorithm.label()
                    ))
                })
            }

            fn to_bytes<'py>(
                &self,
                py: ::pyo3::Python<'py>,
            ) -> ::pyo3::Bound<'py, ::pyo3::types::PyBytes> {
                ::pyo3::types::PyBytes::new(py, &self.key.to_bytes())
            }

            $($private_methods)*

            fn __eq__(&self, other: &Self) -> bool {
                use ::subtle::ConstantTimeEq;
                self.algorithm == other.algorithm
                    && bool::from(self.key.to_bytes().ct_eq(&other.key.to_bytes()))
            }

            fn __repr__(&self) -> String {
                format!("<{} {}>", $private_name, self.algorithm.label())
            }
        }

        #[::pyo3::pymethods]
        impl $public {
            #[getter]
            fn algorithm(&self) -> $name {
                self.algorithm
            }

            /// Return `(ciphertext, shared_secret)` for a fresh shared secret.
            fn encapsulate<'py>(
                &self,
                py: ::pyo3::Python<'py>,
            ) -> (
                ::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
                ::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
            ) {
                let (ciphertext, shared) = self.encapsulate_secret(py);
                (ciphertext, ::pyo3::types::PyBytes::new(py, &shared.0))
            }

            /// Return the ciphertext and a Rust-owned shared secret.
            fn encapsulate_secret<'py>(
                &self,
                py: ::pyo3::Python<'py>,
            ) -> (::pyo3::Bound<'py, ::pyo3::types::PyBytes>, $crate::secret::SecretBytes) {
                let (ciphertext, shared) = py.detach(|| self.key.encapsulate());
                (::pyo3::types::PyBytes::new(py, &ciphertext), $crate::secret::SecretBytes(shared))
            }

            fn to_bytes<'py>(
                &self,
                py: ::pyo3::Python<'py>,
            ) -> ::pyo3::Bound<'py, ::pyo3::types::PyBytes> {
                ::pyo3::types::PyBytes::new(py, &self.key.to_bytes())
            }

            $($public_methods)*

            fn __eq__(&self, other: &Self) -> bool {
                self.algorithm == other.algorithm && self.key.to_bytes() == other.key.to_bytes()
            }

            fn __hash__(&self) -> u64 {
                use ::std::hash::{Hash, Hasher};
                let mut hasher = ::std::collections::hash_map::DefaultHasher::new();
                self.key.to_bytes().hash(&mut hasher);
                hasher.finish()
            }

            fn __repr__(&self) -> String {
                format!("<{} {}>", $public_name, self.algorithm.label())
            }
        }
    };
}

pub(super) use kem;

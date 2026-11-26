use std::mem::MaybeUninit;
use std::sync::Mutex;

use digest::Mac;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::errors::InvalidTag;

/// Object-safe view of a keyed `digest::Mac` state.
pub(crate) trait DynMac: Send + Sync {
    fn update(&mut self, data: &[u8]);
    fn finalize(self: Box<Self>) -> Vec<u8>;
    fn verify(self: Box<Self>, tag: &[u8]) -> bool;
    fn boxed_clone(&self) -> Box<dyn DynMac>;
}

impl<M: Mac + Clone + Send + Sync + 'static> DynMac for M {
    fn update(&mut self, data: &[u8]) {
        Mac::update(self, data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        Mac::finalize(unbox(self)).into_bytes().to_vec()
    }

    fn verify(self: Box<Self>, tag: &[u8]) -> bool {
        Mac::verify_slice(unbox(self), tag).is_ok()
    }

    fn boxed_clone(&self) -> Box<dyn DynMac> {
        Box::new(self.clone())
    }
}

/// Moves a state out of its box, wiping the heap copy that the move leaves behind.
fn unbox<M>(boxed: Box<M>) -> M {
    let raw = Box::into_raw(boxed);
    // SAFETY: `raw` is a live allocation from `Box::into_raw`. It is read exactly
    // once, then wiped and freed as `MaybeUninit<M>`, which has the same layout.
    unsafe {
        let state = raw.read();
        let raw = raw.cast::<MaybeUninit<M>>();
        zeroize::zeroize_flat_type(raw);
        drop(Box::from_raw(raw));
        state
    }
}

pub(crate) fn init<M: Mac + digest::KeyInit + Clone + Send + Sync + 'static>(
    key: &[u8],
) -> PyResult<Box<dyn DynMac>> {
    M::new_from_slice(key)
        .map(|mac| Box::new(mac) as Box<dyn DynMac>)
        .map_err(|_| PyValueError::new_err("invalid key length"))
}

pub(crate) fn random_key(length: usize) -> PyResult<zeroize::Zeroizing<Vec<u8>>> {
    let mut key = zeroize::Zeroizing::new(vec![0; length]);
    getrandom::fill(&mut key).map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(key)
}

pub(crate) fn mac<'py>(
    mut state: Box<dyn DynMac>,
    data: &Bound<'py, PyBytes>,
) -> Bound<'py, PyBytes> {
    let py = data.py();
    let bytes = data.as_bytes();
    let tag = py.detach(|| {
        state.update(bytes);
        state.finalize()
    });
    PyBytes::new(py, &tag)
}

pub(crate) fn check(mut state: Box<dyn DynMac>, data: &Bound<'_, PyBytes>, tag: &[u8]) -> bool {
    let bytes = data.as_bytes();
    data.py().detach(|| {
        state.update(bytes);
        state.verify(tag)
    })
}

pub(crate) fn require_valid(valid: bool) -> PyResult<()> {
    valid
        .then_some(())
        .ok_or_else(|| InvalidTag::new_err("MAC check failed"))
}

/// An initialized MAC key.
#[pyclass(name = "MacKey", module = "oxcrypto.mac", frozen)]
pub(crate) struct MacKey(pub(crate) Box<dyn DynMac>);

#[pymethods]
impl MacKey {
    /// Return the tag for the data.
    #[pyo3(signature = (data, /))]
    fn mac<'py>(&self, data: &Bound<'py, PyBytes>) -> Bound<'py, PyBytes> {
        mac(self.0.boxed_clone(), data)
    }

    /// Return whether the tag matches.
    #[pyo3(signature = (data, tag, /))]
    fn verify(&self, data: &Bound<'_, PyBytes>, tag: &[u8]) -> bool {
        check(self.0.boxed_clone(), data, tag)
    }

    /// Raise InvalidTag on a mismatch.
    #[pyo3(signature = (data, tag, /))]
    fn verify_or_raise(&self, data: &Bound<'_, PyBytes>, tag: &[u8]) -> PyResult<()> {
        require_valid(self.verify(data, tag))
    }

    /// Start an incremental MAC computation.
    #[allow(clippy::new_ret_no_self, clippy::wrong_self_convention)]
    fn new(&self) -> MacState {
        MacState::new(self.0.boxed_clone())
    }
}

/// Incremental MAC state created by a MAC key.
#[pyclass(name = "MacState", module = "oxcrypto.mac", frozen)]
pub(crate) struct MacState {
    initial: Box<dyn DynMac>,
    state: Mutex<Option<Box<dyn DynMac>>>,
}

impl MacState {
    pub(crate) fn new(initial: Box<dyn DynMac>) -> Self {
        let state = Mutex::new(Some(initial.boxed_clone()));
        Self { initial, state }
    }

    fn take(&self) -> PyResult<Box<dyn DynMac>> {
        self.state
            .lock()
            .expect("MAC state lock poisoned")
            .take()
            .ok_or_else(finalized)
    }
}

fn finalized() -> PyErr {
    PyValueError::new_err("MAC state is already finalized; call reset()")
}

#[pymethods]
impl MacState {
    /// Absorb more message bytes.
    #[pyo3(signature = (data, /))]
    fn update(&self, data: &Bound<'_, PyBytes>) -> PyResult<()> {
        let bytes = data.as_bytes();
        data.py().detach(
            || match self.state.lock().expect("MAC state lock poisoned").as_mut() {
                Some(state) => {
                    state.update(bytes);
                    Ok(())
                }
                None => Err(finalized()),
            },
        )
    }

    /// Return an independent copy of the current state.
    fn copy(&self) -> PyResult<Self> {
        let guard = self.state.lock().expect("MAC state lock poisoned");
        let state = guard.as_ref().ok_or_else(finalized)?.boxed_clone();
        Ok(Self {
            initial: self.initial.boxed_clone(),
            state: Mutex::new(Some(state)),
        })
    }

    /// Return the tag and finish the state.
    fn finalize<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.take()?.finalize()))
    }

    /// Finish the state and raise `InvalidTag` unless `tag` matches.
    #[pyo3(signature = (tag, /))]
    fn verify_or_raise(&self, tag: &[u8]) -> PyResult<()> {
        require_valid(self.verify(tag)?)
    }

    /// Finish the state and return whether `tag` matches.
    #[pyo3(signature = (tag, /))]
    fn verify(&self, tag: &[u8]) -> PyResult<bool> {
        Ok(self.take()?.verify(tag))
    }

    /// Restart from the keyed initial state.
    fn reset(&self) {
        *self.state.lock().expect("MAC state lock poisoned") = Some(self.initial.boxed_clone());
    }
}

macro_rules! mac_family {
    (@key_size $backend:ty) => {
        <$backend as ::digest::common::KeySizeUser>::key_size()
    };
    // retail-mac 0.1.0 declares `KeySize` as two cipher blocks; its key is two cipher keys.
    (@key_size $backend:ty, $cipher:ty) => {
        2 * <$cipher as ::digest::common::KeySizeUser>::key_size()
    };
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal {
        $($variant:ident => $backend:ty $(| $cipher:ty)?),+ $(,)?
    }) => {
        $(#[$meta])*
        #[::pyo3::pyclass(
            name = $python_name,
            module = $python_module,
            frozen,
            eq,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(PartialEq)]
        pub(super) enum $name {
            $($variant),+
        }

        impl $name {
            fn init(
                &self,
                py: ::pyo3::Python<'_>,
                key: &[u8],
            ) -> ::pyo3::PyResult<Box<dyn $crate::mac::template::DynMac>> {
                // HMAC hashes keys longer than one block, so keying can be slow.
                py.detach(|| match self {
                    $(Self::$variant => $crate::mac::template::init::<$backend>(key)),+
                })
            }
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Initialize a MAC key from bytes.
            #[pyo3(name = "from_bytes", signature = (key, /))]
            fn key_from_bytes(
                &self,
                py: ::pyo3::Python<'_>,
                key: &[u8],
            ) -> ::pyo3::PyResult<$crate::mac::template::MacKey> {
                self.init(py, key).map($crate::mac::template::MacKey)
            }

            /// Initialize a MAC key from Rust-held secret material.
            #[pyo3(name = "from_secret", signature = (key, /))]
            fn key_from_secret(
                &self,
                py: ::pyo3::Python<'_>,
                key: &$crate::secret::SecretBytes,
            ) -> ::pyo3::PyResult<$crate::mac::template::MacKey> {
                self.key_from_bytes(py, &key.0)
            }

            /// Generate a MAC key of the algorithm's nominal size.
            fn generate(
                &self,
                py: ::pyo3::Python<'_>,
            ) -> ::pyo3::PyResult<$crate::mac::template::MacKey> {
                let length = match self {
                    $(Self::$variant => $crate::mac::template::mac_family!(@key_size $backend $(, $cipher)?)),+
                };
                self.key_from_bytes(py, &$crate::mac::template::random_key(length)?)
            }
        }
    };
}

pub(crate) use mac_family;

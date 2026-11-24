use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroize;

use super::template::{HashSpec, HashState, fixed_digest, variable_size};

fixed_digest! {
    /// BLAKE3 digest algorithms.
    Blake3, "BLAKE3", "oxcrypto.hash.blake3"
        options(digest_size: Option<isize> = None, key: Option<&[u8]> = None, derive_key_context: Option<&str> = None) {
        Blake3 => blake3_spec(digest_size, key, derive_key_context)?,
    }
}

/// BLAKE3 state whose keyed chaining values are wiped on drop.
#[derive(Clone)]
struct Blake3State {
    hasher: blake3::Hasher,
    size: usize,
}

impl Drop for Blake3State {
    fn drop(&mut self) {
        self.hasher.zeroize();
    }
}

impl HashState for Blake3State {
    fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn finish(&self) -> Vec<u8> {
        let mut out = vec![0; self.size];
        self.hasher.finalize_xof().fill(&mut out);
        out
    }

    fn fork(&self) -> Box<dyn HashState> {
        Box::new(self.clone())
    }
}

fn blake3_spec(
    digest_size: Option<isize>,
    key: Option<&[u8]>,
    context: Option<&str>,
) -> PyResult<HashSpec> {
    // shortcut: output is buffered in memory, so very large digest_size values cost RAM; stream via an XOF reader if needed.
    let size = variable_size(digest_size, blake3::OUT_LEN, isize::MAX as usize)?;
    let hasher = match (key, context) {
        (None, None) => blake3::Hasher::new(),
        (Some(key), None) => {
            let key: &[u8; blake3::KEY_LEN] = key
                .try_into()
                .map_err(|_| PyValueError::new_err("key must be 32 bytes"))?;
            blake3::Hasher::new_keyed(key)
        }
        (None, Some(context)) => blake3::Hasher::new_derive_key(context),
        (Some(_), Some(_)) => {
            return Err(PyValueError::new_err(
                "key and derive_key_context are mutually exclusive",
            ));
        }
    };
    Ok(HashSpec::from_state(
        Blake3State { hasher, size },
        size,
        blake3::BLOCK_LEN,
    ))
}

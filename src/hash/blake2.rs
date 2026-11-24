use digest::block_api::{BlockSizeUser, Buffer, VariableOutputCore};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroizing;

use super::template::{HashSpec, HashState, RtVariable, fixed_digest, variable_size};

fixed_digest! {
    /// BLAKE2 digest algorithms.
    Blake2, "BLAKE2", "oxcrypto.hash.blake2"
        options(#[pyo3(from_py_with = crate::int::digest_size)] digest_size: Option<isize> = None, key: &[u8] = b"".as_slice(), salt: &[u8] = b"".as_slice(), person: &[u8] = b"".as_slice()) {
        Blake2b128 => blake2b(Some(16), key, salt, person, digest_size)?,
        Blake2b256 => blake2b(Some(32), key, salt, person, digest_size)?,
        Blake2b512 => blake2b(Some(64), key, salt, person, digest_size)?,
        Blake2s128 => blake2s(Some(16), key, salt, person, digest_size)?,
        Blake2s256 => blake2s(Some(32), key, salt, person, digest_size)?,
        Blake2b => blake2b(None, key, salt, person, digest_size)?,
        Blake2s => blake2s(None, key, salt, person, digest_size)?,
        Blake2bp => blake2bp(key, salt, person, digest_size)?,
        Blake2sp => blake2sp(key, salt, person, digest_size)?,
    }
}

/// Output size of a fixed variant, or the caller's choice for `BLAKE2B`/`BLAKE2S`.
fn output_size(fixed: Option<usize>, digest_size: Option<isize>, max: usize) -> PyResult<usize> {
    match fixed {
        Some(size) => super::template::fixed_size(digest_size, size),
        None => variable_size(digest_size, max, max),
    }
}

fn check_len(field: &str, value: &[u8], max: usize) -> PyResult<()> {
    if value.len() > max {
        return Err(PyValueError::new_err(format!(
            "{field} must be at most {max} bytes"
        )));
    }
    Ok(())
}

/// Sequential BLAKE2 with RFC 7693 key, salt and personalization parameters.
fn blake2_spec<C>(
    new: impl FnOnce(&[u8], &[u8], usize, usize) -> C,
    max: usize,
    fixed: Option<usize>,
    key: &[u8],
    salt: &[u8],
    person: &[u8],
    digest_size: Option<isize>,
) -> PyResult<HashSpec>
where
    C: VariableOutputCore + Clone + Send + Sync + 'static,
    Buffer<C>: Clone + Send + Sync,
{
    let size = output_size(fixed, digest_size, max)?;
    check_len("key", key, max)?;
    check_len("salt", salt, max / 4)?;
    check_len("person", person, max / 4)?;
    let mut spec = RtVariable::spec(new(salt, person, key.len(), size), size);
    if !key.is_empty() {
        // Keyed BLAKE2 hashes the zero-padded key as the first block.
        let mut block = Zeroizing::new(vec![0; C::block_size()]);
        block[..key.len()].copy_from_slice(key);
        spec.state.update(&block);
    }
    Ok(spec)
}

fn blake2b(
    fixed: Option<usize>,
    key: &[u8],
    salt: &[u8],
    person: &[u8],
    digest_size: Option<isize>,
) -> PyResult<HashSpec> {
    blake2_spec(
        blake2::Blake2bVarCore::new_with_params,
        64,
        fixed,
        key,
        salt,
        person,
        digest_size,
    )
}

fn blake2s(
    fixed: Option<usize>,
    key: &[u8],
    salt: &[u8],
    person: &[u8],
    digest_size: Option<isize>,
) -> PyResult<HashSpec> {
    blake2_spec(
        blake2::Blake2sVarCore::new_with_params,
        32,
        fixed,
        key,
        salt,
        person,
        digest_size,
    )
}

/// The parallel variants are unkeyed: `blake2*_simd` keeps the key in states it never zeroizes.
fn unkeyed_parallel(key: &[u8], salt: &[u8], person: &[u8]) -> PyResult<()> {
    if !key.is_empty() || !salt.is_empty() || !person.is_empty() {
        return Err(PyValueError::new_err(
            "BLAKE2BP and BLAKE2SP do not support key, salt or person",
        ));
    }
    Ok(())
}

macro_rules! parallel_state {
    ($name:ident, $state:ty) => {
        #[derive(Clone)]
        struct $name($state);

        impl HashState for $name {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            fn finish(&self, out: &mut [u8]) {
                out.copy_from_slice(self.0.finalize().as_bytes());
            }

            fn fork(&self) -> Box<dyn HashState> {
                Box::new(self.clone())
            }
        }
    };
}

parallel_state!(Blake2bp, blake2b_simd::blake2bp::State);
parallel_state!(Blake2sp, blake2s_simd::blake2sp::State);

fn blake2bp(
    key: &[u8],
    salt: &[u8],
    person: &[u8],
    digest_size: Option<isize>,
) -> PyResult<HashSpec> {
    unkeyed_parallel(key, salt, person)?;
    let size = variable_size(digest_size, 64, 64)?;
    let state = Blake2bp(
        blake2b_simd::blake2bp::Params::new()
            .hash_length(size)
            .to_state(),
    );
    Ok(HashSpec::from_state(
        state,
        size,
        blake2::Blake2bVarCore::block_size(),
    ))
}

fn blake2sp(
    key: &[u8],
    salt: &[u8],
    person: &[u8],
    digest_size: Option<isize>,
) -> PyResult<HashSpec> {
    unkeyed_parallel(key, salt, person)?;
    let size = variable_size(digest_size, 32, 32)?;
    let state = Blake2sp(
        blake2s_simd::blake2sp::Params::new()
            .hash_length(size)
            .to_state(),
    );
    Ok(HashSpec::from_state(
        state,
        size,
        blake2::Blake2sVarCore::block_size(),
    ))
}

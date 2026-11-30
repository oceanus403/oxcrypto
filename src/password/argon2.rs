use std::fmt::Display;

use argon2::password_hash::{
    self,
    phc::{Output, ParamsString, PasswordHash, Salt},
};
use argon2::{Algorithm, Argon2, AssociatedData, Block, Params, ParamsBuilder, Version};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use super::support;
use crate::secret::SecretBytes;

const MEMORY_COST: u32 = 65_536;
const TIME_COST: u32 = 3;
const PARALLELISM: u32 = 4;

fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// Run Argon2 in memory owned here, because `argon2` frees its own blocks unwiped.
fn hash_into(
    hasher: &Argon2<'_>,
    password: &[u8],
    salt: &[u8],
    output: &mut [u8],
) -> argon2::Result<()> {
    let blocks = hasher.params().block_count();
    let mut memory = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| argon2::Error::OutOfMemory)?;
    memory.resize(blocks, Block::default());
    hasher.hash_password_into_with_memory(password, salt, output, memory.as_mut_slice())
}

/// Argon2 cost parameters. Memory cost is measured in KiB.
#[pyclass(module = "oxcrypto.password.argon2", frozen, get_all, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) struct Parameters {
    memory_cost: u32,
    time_cost: u32,
    parallelism: u32,
}

#[pymethods]
impl Parameters {
    #[new]
    #[pyo3(signature = (memory_cost=MEMORY_COST, time_cost=TIME_COST, parallelism=PARALLELISM))]
    fn new(
        #[pyo3(from_py_with = crate::int::memory_cost)] memory_cost: u32,
        #[pyo3(from_py_with = crate::int::time_cost)] time_cost: u32,
        #[pyo3(from_py_with = crate::int::parallelism)] parallelism: u32,
    ) -> Self {
        Self {
            memory_cost,
            time_cost,
            parallelism,
        }
    }
}

/// Argon2 password-hashing algorithms.
#[pyclass(
    name = "ARGON2",
    module = "oxcrypto.password.argon2",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Argon2Variant {
    Argon2d,
    Argon2i,
    Argon2id,
}

impl Argon2Variant {
    fn hasher<'key>(
        &self,
        secret: Option<&'key Bound<'_, PyBytes>>,
        version: Version,
        params: Params,
    ) -> PyResult<Argon2<'key>> {
        match secret {
            Some(secret) => {
                Argon2::new_with_secret(secret.as_bytes(), self.algorithm(), version, params)
                    .map_err(value_error)
            }
            None => Ok(Argon2::new(self.algorithm(), version, params)),
        }
    }

    fn deriver(&self, params: &Parameters, length: usize) -> PyResult<Argon2<'static>> {
        let costs = Params::new(
            params.memory_cost,
            params.time_cost,
            params.parallelism,
            Some(length),
        )
        .map_err(value_error)?;
        Ok(Argon2::new(self.algorithm(), Version::V0x13, costs))
    }

    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Argon2d => Algorithm::Argon2d,
            Self::Argon2i => Algorithm::Argon2i,
            Self::Argon2id => Algorithm::Argon2id,
        }
    }
}

#[pymethods]
impl Argon2Variant {
    /// Hash a password with a random salt and return a PHC string.
    #[pyo3(signature = (password, /, *, params=None, version=19, secret=None, associated_data=None))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        params: Option<&Parameters>,
        #[pyo3(from_py_with = crate::int::version)] version: u32,
        secret: Option<&Bound<'_, PyBytes>>,
        associated_data: Option<&Bound<'_, PyBytes>>,
    ) -> PyResult<String> {
        let mut builder = ParamsBuilder::new();
        if let Some(params) = params {
            builder
                .m_cost(params.memory_cost)
                .t_cost(params.time_cost)
                .p_cost(params.parallelism);
        } else {
            builder
                .m_cost(MEMORY_COST)
                .t_cost(TIME_COST)
                .p_cost(PARALLELISM);
        }
        if let Some(data) = associated_data {
            builder.data(AssociatedData::new(data.as_bytes()).map_err(value_error)?);
        }
        let costs = builder.build().map_err(value_error)?;
        let version = Version::try_from(version).map_err(value_error)?;
        let hasher = self.hasher(secret, version, costs)?;
        let salt = password_hash::generate_salt();
        let mut output = [0; Params::DEFAULT_OUTPUT_LEN];
        let bytes = password.as_bytes();
        password
            .py()
            .detach(|| hash_into(&hasher, bytes, &salt, &mut output))
            .map_err(value_error)?;
        let encoded = PasswordHash {
            algorithm: self.algorithm().ident(),
            version: Some(version.into()),
            params: ParamsString::try_from(hasher.params()).map_err(value_error)?,
            salt: Some(Salt::new(&salt).map_err(value_error)?),
            hash: Some(Output::new(&output).map_err(value_error)?),
        };
        Ok(encoded.to_string())
    }

    /// Verify a password using the version, salt, and parameters in its PHC string.
    #[pyo3(signature = (password, encoded, /, *, secret=None))]
    fn verify(
        &self,
        password: &Bound<'_, PyBytes>,
        encoded: &str,
        secret: Option<&Bound<'_, PyBytes>>,
    ) -> PyResult<bool> {
        let Ok(hash) = PasswordHash::new(encoded) else {
            return Ok(false);
        };
        if hash.algorithm != self.algorithm().ident() {
            return Ok(false);
        }
        let (Some(salt), Some(expected)) = (&hash.salt, &hash.hash) else {
            return Ok(false);
        };
        let Ok(version) = hash.version.map(Version::try_from).transpose() else {
            return Ok(false);
        };
        // Records without v= predate version 0x13 in the reference format.
        let version = version.unwrap_or(Version::V0x10);
        let Ok(params) = Params::try_from(&hash) else {
            return Ok(false);
        };
        let hasher = self.hasher(secret, version, params)?;
        let mut output = vec![0; expected.len()];
        let bytes = password.as_bytes();
        password
            .py()
            .detach(|| hash_into(&hasher, bytes, salt.as_ref(), &mut output))
            .map_err(value_error)?;
        // `Output` equality is constant-time.
        Ok(Output::new(&output).map_err(value_error)? == *expected)
    }

    /// Derive raw bytes using an explicit salt, cost parameters, and output length.
    #[pyo3(signature = (password, /, *, salt, params, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        params: &Parameters,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let hasher = self.deriver(params, length)?;
        support::derive(password, salt, length, |password, salt, output| {
            hash_into(&hasher, password, salt, output)
        })
    }

    /// Derive a `SecretBytes` value using an explicit salt, cost parameters, and output length.
    #[pyo3(signature = (password, /, *, salt, params, length))]
    fn derive_secret(
        &self,
        password: &Bound<'_, PyBytes>,
        salt: &Bound<'_, PyBytes>,
        params: &Parameters,
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<SecretBytes> {
        let hasher = self.deriver(params, length)?;
        support::derive_secret(password, salt, length, |password, salt, output| {
            hash_into(&hasher, password, salt, output)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9106_vectors() {
        let mut vectors = include_str!("../../tests/data/password/argon2_rfc9106.txt")
            .lines()
            .skip(1);
        let costs: Vec<u32> = vectors
            .next()
            .unwrap()
            .split_whitespace()
            .map(|field| field.parse().unwrap())
            .collect();
        let [version, memory, time, parallelism, length] = costs.try_into().unwrap();
        let password = from_hex(vectors.next().unwrap());
        let salt = from_hex(vectors.next().unwrap());
        let secret = from_hex(vectors.next().unwrap());
        let data = from_hex(vectors.next().unwrap());
        let params = ParamsBuilder::new()
            .m_cost(memory)
            .t_cost(time)
            .p_cost(parallelism)
            .output_len(length as usize)
            .data(AssociatedData::new(&data).unwrap())
            .build()
            .unwrap();

        for (variant, vector) in [
            Argon2Variant::Argon2d,
            Argon2Variant::Argon2i,
            Argon2Variant::Argon2id,
        ]
        .into_iter()
        .zip(vectors)
        {
            let algorithm = variant.algorithm();
            let (name, tag) = vector.split_once(' ').unwrap();
            assert_eq!(algorithm.ident().as_str(), name);
            let hasher = Argon2::new_with_secret(
                &secret,
                algorithm,
                version.try_into().unwrap(),
                params.clone(),
            )
            .unwrap();
            let mut output = vec![0; length as usize];
            hash_into(&hasher, &password, &salt, &mut output).unwrap();
            assert_eq!(output, from_hex(tag), "{name}");
        }
    }
}

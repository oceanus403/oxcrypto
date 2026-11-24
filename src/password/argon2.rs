use std::fmt::Display;

use argon2::password_hash::{self, PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, AssociatedData, Params, ParamsBuilder, Version};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

const MEMORY_COST: u32 = 65_536;
const TIME_COST: u32 = 3;
const PARALLELISM: u32 = 4;

fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// Argon2 cost parameters. Memory cost is measured in KiB.
#[pyclass(module = "oxcrypto.password.argon2", frozen, get_all, eq)]
#[derive(PartialEq)]
pub(super) struct Parameters {
    memory_cost: u32,
    time_cost: u32,
    parallelism: u32,
}

#[pymethods]
impl Parameters {
    #[new]
    #[pyo3(signature = (memory_cost=MEMORY_COST, time_cost=TIME_COST, parallelism=PARALLELISM))]
    fn new(memory_cost: u32, time_cost: u32, parallelism: u32) -> Self {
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
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq)]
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
    #[pyo3(signature = (password, *, params=None, version=19, secret=None, associated_data=None))]
    fn hash(
        &self,
        password: &Bound<'_, PyBytes>,
        params: Option<&Parameters>,
        version: u32,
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
        let bytes = password.as_bytes();
        password
            .py()
            .detach(|| hasher.hash_password(bytes))
            .map(|encoded| encoded.to_string())
            .map_err(value_error)
    }

    /// Verify a password using the version, salt, and parameters in its PHC string.
    #[pyo3(signature = (password, encoded, *, secret=None))]
    fn verify(
        &self,
        password: &Bound<'_, PyBytes>,
        encoded: &str,
        secret: Option<&Bound<'_, PyBytes>>,
    ) -> PyResult<bool> {
        let hash = PasswordHash::new(encoded).map_err(value_error)?;
        if hash.algorithm != self.algorithm().ident() {
            return Ok(false);
        }
        let hasher = self.hasher(secret, Version::default(), Params::default())?;
        let bytes = password.as_bytes();
        match password
            .py()
            .detach(|| hasher.verify_password(bytes, &hash))
        {
            Ok(()) => Ok(true),
            Err(password_hash::Error::PasswordInvalid) => Ok(false),
            Err(error) => Err(value_error(error)),
        }
    }

    /// Derive raw bytes using an explicit salt, cost parameters, and output length.
    #[pyo3(signature = (password, *, salt, params, length))]
    fn derive<'py>(
        &self,
        password: &Bound<'py, PyBytes>,
        salt: &Bound<'py, PyBytes>,
        params: &Parameters,
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let costs = Params::new(
            params.memory_cost,
            params.time_cost,
            params.parallelism,
            Some(length),
        )
        .map_err(value_error)?;
        let hasher = Argon2::new(self.algorithm(), Version::V0x13, costs);
        let bytes = password.as_bytes();
        let salt = salt.as_bytes();
        let py = password.py();
        PyBytes::new_with(py, length, |output| {
            py.detach(|| hasher.hash_password_into(bytes, salt, output))
                .map_err(value_error)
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
            hasher
                .hash_password_into(&password, &salt, &mut output)
                .unwrap();
            assert_eq!(output, from_hex(tag), "{name}");
        }
    }
}

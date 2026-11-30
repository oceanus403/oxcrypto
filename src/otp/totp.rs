use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

use crate::secret::key_material;

/// RFC 4226 HOTP with HMAC-SHA-1, HMAC-SHA-256 or HMAC-SHA-512.
#[pyclass(
    name = "HOTP",
    module = "oxcrypto.otp.hotp",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Hotp {
    Sha1,
    Sha256,
    Sha512,
}

/// RFC 6238 TOTP with HMAC-SHA-1, HMAC-SHA-256 or HMAC-SHA-512.
#[pyclass(
    name = "TOTP",
    module = "oxcrypto.otp.totp",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum TotpFunction {
    Sha1,
    Sha256,
    Sha512,
}

fn build(algorithm: Algorithm, secret: &[u8], digits: u64, step: u64, skew: u16) -> PyResult<Totp> {
    Builder::new()
        .with_algorithm(algorithm)
        .with_secret(secret)
        // Out-of-range values saturate so `totp-rs` rejects them with its digit check.
        .with_digits(u8::try_from(digits).unwrap_or(u8::MAX))
        .with_step_duration(step)
        .with_skew(skew)
        .build()
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

fn token<'py>(py: Python<'py>, value: totp_rs::Token) -> Bound<'py, PyString> {
    PyString::new(py, &Zeroizing::new(value.to_string()))
}

fn overflow(name: &str) -> PyErr {
    PyValueError::new_err(format!("{name} exceeds 2**64 - 1"))
}

#[pymethods]
impl Hotp {
    /// Return the value for `counter` as a string of `digits` decimal digits.
    #[pyo3(signature = (secret, /, *, counter, digits = 6))]
    fn generate<'py>(
        &self,
        py: Python<'py>,
        secret: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::counter)] counter: u64,
        #[pyo3(from_py_with = crate::int::digits)] digits: u64,
    ) -> PyResult<Bound<'py, PyString>> {
        // RFC 6238 defines TOTP as HOTP over a time counter, so a 1-second step at time
        // `counter` is RFC 4226 HOTP.
        let otp = build(self.algorithm(), key_material(secret)?, digits, 1, 0)?;
        Ok(token(py, otp.generate(counter)))
    }

    /// Return whether `token` is the value of a counter in `counter..=counter + window`.
    ///
    /// Does not track accepted counters; use `match` to reject reuse.
    #[pyo3(signature = (token, secret, /, *, counter, digits = 6, window = 0))]
    fn verify(
        &self,
        token: &str,
        secret: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::counter)] counter: u64,
        #[pyo3(from_py_with = crate::int::digits)] digits: u64,
        #[pyo3(from_py_with = crate::int::window)] window: u16,
    ) -> PyResult<bool> {
        Ok(self
            .matched(token, secret, counter, digits, window)?
            .is_some())
    }

    /// Return the first counter in `counter..=counter + window` whose value equals `token`.
    ///
    /// Store the result and pass a larger `counter` next time to reject reuse.
    #[pyo3(name = "match", signature = (token, secret, /, *, counter, digits = 6, window = 0))]
    fn matched(
        &self,
        token: &str,
        secret: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::counter)] counter: u64,
        #[pyo3(from_py_with = crate::int::digits)] digits: u64,
        #[pyo3(from_py_with = crate::int::window)] window: u16,
    ) -> PyResult<Option<u64>> {
        let last = counter
            .checked_add(window.into())
            .ok_or_else(|| overflow("counter + window"))?;
        let otp = build(self.algorithm(), key_material(secret)?, digits, 1, 0)?;
        Ok((counter..=last).find(|&value| otp.check(token, value).is_some()))
    }
}

impl Hotp {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::SHA1,
            Self::Sha256 => Algorithm::SHA256,
            Self::Sha512 => Algorithm::SHA512,
        }
    }
}

#[pymethods]
impl TotpFunction {
    /// Return the value at Unix `time` (default: now) as a string of `digits` decimal digits.
    #[pyo3(signature = (secret, /, *, time = None, digits = 6, period = 30))]
    fn generate<'py>(
        &self,
        py: Python<'py>,
        secret: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::time)] time: Option<u64>,
        #[pyo3(from_py_with = crate::int::digits)] digits: u64,
        #[pyo3(from_py_with = crate::int::period)] period: u64,
    ) -> PyResult<Bound<'py, PyString>> {
        let otp = build(self.algorithm(), key_material(secret)?, digits, period, 0)?;
        let value = match time {
            Some(time) => otp.generate(time),
            None => otp.generate_current(),
        };
        Ok(token(py, value))
    }

    /// Return whether `token` is the value within `skew` steps of `time` (default: now).
    ///
    /// Does not track accepted time steps; use `match` to reject reuse.
    #[pyo3(signature = (token, secret, /, *, time = None, digits = 6, period = 30, skew = 1))]
    fn verify(
        &self,
        token: &str,
        secret: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::time)] time: Option<u64>,
        #[pyo3(from_py_with = crate::int::digits)] digits: u64,
        #[pyo3(from_py_with = crate::int::period)] period: u64,
        #[pyo3(from_py_with = crate::int::skew)] skew: u16,
    ) -> PyResult<bool> {
        Ok(self
            .matched(token, secret, time, digits, period, skew)?
            .is_some())
    }

    /// Return the time step within `skew` steps of `time` (default: now) whose value equals `token`.
    ///
    /// Store the result and accept only larger time steps next time to reject reuse.
    #[pyo3(name = "match", signature = (token, secret, /, *, time = None, digits = 6, period = 30, skew = 1))]
    fn matched(
        &self,
        token: &str,
        secret: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = crate::int::time)] time: Option<u64>,
        #[pyo3(from_py_with = crate::int::digits)] digits: u64,
        #[pyo3(from_py_with = crate::int::period)] period: u64,
        #[pyo3(from_py_with = crate::int::skew)] skew: u16,
    ) -> PyResult<Option<u64>> {
        let otp = build(
            self.algorithm(),
            key_material(secret)?,
            digits,
            period,
            skew,
        )?;
        Ok(match time {
            Some(time) => {
                (time / period)
                    .checked_add(skew.into())
                    .and_then(|step| step.checked_mul(period))
                    .ok_or_else(|| overflow("(time // period + skew) * period"))?;
                otp.check(token, time)
            }
            None => otp.check_current(token),
        })
    }
}

impl TotpFunction {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::SHA1,
            Self::Sha256 => Algorithm::SHA256,
            Self::Sha512 => Algorithm::SHA512,
        }
    }
}

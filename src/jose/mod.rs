use base64ct::{Base64UrlUnpadded, Encoding};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyModule};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::errors::InvalidTag;

pub(crate) mod jwe;
pub(crate) mod jwk;
mod jws;
mod jwt;
pub(crate) mod sig;

fn invalid_token(py: Python<'_>, error: PyErr) -> PyErr {
    InvalidTag::new_err(error.value(py).to_string())
}

pub(crate) fn b64(data: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(data)
}

pub(crate) fn unb64(text: &str) -> PyResult<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(text)
        .map_err(|_| PyValueError::new_err("invalid base64url encoding"))
}

pub(crate) fn unb64_secret(text: &str) -> PyResult<Zeroizing<Vec<u8>>> {
    unb64(text).map(Zeroizing::new)
}

/// Convert caller-supplied header parameters, refusing ones the library sets or does not process.
pub(crate) fn header_map(
    py: Python<'_>,
    header: Option<&Bound<'_, PyDict>>,
    reserved: &[&str],
) -> PyResult<Map<String, Value>> {
    let Some(header) = header else {
        return Ok(Map::new());
    };
    let text: String = py
        .import("json")?
        .call_method1("dumps", (header,))?
        .extract()?;
    let map: Map<String, Value> =
        serde_json::from_str(&text).map_err(|error| PyValueError::new_err(error.to_string()))?;
    for name in reserved.iter().chain(&["alg", "crit"]) {
        if map.contains_key(*name) {
            return Err(PyValueError::new_err(format!(
                "header must not set {name:?}"
            )));
        }
    }
    Ok(map)
}

pub(crate) fn parse_header(segment: &str) -> PyResult<Map<String, Value>> {
    serde_json::from_slice(&unb64(segment)?)
        .map_err(|_| PyValueError::new_err("protected header is not a JSON object"))
}

/// Require `alg` to be exactly `expected`, rejecting `none` and anything else.
pub(crate) fn check_alg(header: &Map<String, Value>, name: &str, expected: &str) -> PyResult<()> {
    let alg = match header.get(name) {
        Some(Value::String(alg)) => alg,
        Some(_) => return Err(PyValueError::new_err(format!("{name} must be a string"))),
        None => {
            return Err(PyValueError::new_err(format!(
                "protected header has no {name}"
            )));
        }
    };
    if alg.eq_ignore_ascii_case("none") {
        return Err(InvalidTag::new_err(
            "unsecured tokens (alg none) are rejected",
        ));
    }
    if alg != expected {
        return Err(InvalidTag::new_err(format!(
            "token {name} {alg:?} is not the expected {expected:?}"
        )));
    }
    if header.contains_key("crit") {
        return Err(PyValueError::new_err(
            "no critical header parameters are supported",
        ));
    }
    Ok(())
}

pub(crate) fn to_python<'py>(
    py: Python<'py>,
    value: &Map<String, Value>,
) -> PyResult<Bound<'py, PyAny>> {
    let text =
        serde_json::to_string(value).map_err(|error| PyValueError::new_err(error.to_string()))?;
    py.import("json")?.call_method1("loads", (text,))
}

/// Decode the protected header of a compact JWS or JWE without verifying it.
#[pyfunction]
#[pyo3(signature = (token, /))]
fn unverified_header<'py>(py: Python<'py>, token: &str) -> PyResult<Bound<'py, PyAny>> {
    to_python(
        py,
        &parse_header(token.split('.').next().unwrap_or_default())?,
    )
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let family = PyModule::new(module.py(), "jose")?;
    family.add_class::<jws::Jws>()?;
    family.add_class::<jwk::Jwk>()?;
    family.add_class::<jwe::Jwe>()?;
    family.add_class::<jwe::Enc>()?;
    family.add_function(wrap_pyfunction!(unverified_header, &family)?)?;
    family.add_function(wrap_pyfunction!(jwt::jwt_encode, &family)?)?;
    family.add_function(wrap_pyfunction!(jwt::jwt_decode, &family)?)?;
    module.add_submodule(&family)
}

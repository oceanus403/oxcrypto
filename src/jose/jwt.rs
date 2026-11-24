use std::time::{SystemTime, UNIX_EPOCH};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use serde_json::{Map, Value};

use super::jws::Jws;
use super::to_python;

fn claim_error(message: &str) -> PyErr {
    PyValueError::new_err(message.to_owned())
}

fn number(claims: &Map<String, Value>, name: &str) -> PyResult<Option<f64>> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|value| value.is_finite())
            .map(Some)
            .ok_or_else(|| PyValueError::new_err(format!("{name} must be a NumericDate"))),
    }
}

fn matches(claims: &Map<String, Value>, name: &str, expected: Option<&str>) -> PyResult<()> {
    match (expected, claims.get(name)) {
        (None, _) => Ok(()),
        (Some(expected), Some(Value::String(actual))) if actual == expected => Ok(()),
        (Some(_), _) => Err(PyValueError::new_err(format!(
            "token {name} does not match"
        ))),
    }
}

/// Sign `claims` (a JSON-serializable dict) as a JWT using a JWS algorithm.
#[pyfunction]
#[pyo3(signature = (claims, key, /, *, algorithm, header = None))]
pub(crate) fn jwt_encode(
    py: Python<'_>,
    claims: &Bound<'_, PyDict>,
    key: &Bound<'_, PyAny>,
    algorithm: &Bound<'_, Jws>,
    header: Option<&Bound<'_, PyDict>>,
) -> PyResult<String> {
    let options = PyDict::new(py);
    options.set_item("allow_nan", false)?;
    let payload: String = py
        .import("json")?
        .call_method("dumps", (claims,), Some(&options))?
        .extract()?;
    algorithm
        .get()
        .sign_compact(py, payload.as_bytes(), key, header, &[("typ", "JWT")])
}

/// Verify a JWT and validate its registered claims (RFC 7519 §4.1); returns the claims.
#[pyfunction]
#[pyo3(signature = (token, key, /, *, algorithm, audience = None, issuer = None, subject = None, leeway = 0.0, now = None, required = Vec::new()))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn jwt_decode<'py>(
    py: Python<'py>,
    token: &str,
    key: &Bound<'_, PyAny>,
    algorithm: &Bound<'_, Jws>,
    audience: Option<&str>,
    issuer: Option<&str>,
    subject: Option<&str>,
    leeway: f64,
    now: Option<f64>,
    required: Vec<String>,
) -> PyResult<Bound<'py, PyAny>> {
    if !leeway.is_finite() || leeway < 0.0 {
        return Err(claim_error("leeway must be a non-negative number"));
    }
    let payload = algorithm.get().open(py, token, key)?;
    let claims: Map<String, Value> = serde_json::from_slice(&payload)
        .map_err(|_| claim_error("JWT claims are not a JSON object"))?;
    let now = match now {
        Some(now) if now.is_finite() => now,
        Some(_) => return Err(claim_error("now must be a finite number")),
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| claim_error("clock before 1970"))?
            .as_secs_f64(),
    };
    for name in &required {
        if !claims.contains_key(name) {
            return Err(PyValueError::new_err(format!("token has no {name} claim")));
        }
    }
    if number(&claims, "exp")?.is_some_and(|exp| now >= exp + leeway) {
        return Err(claim_error("token has expired"));
    }
    if number(&claims, "nbf")?.is_some_and(|nbf| now + leeway < nbf) {
        return Err(claim_error("token is not yet valid"));
    }
    number(&claims, "iat")?;
    matches(&claims, "iss", issuer)?;
    matches(&claims, "sub", subject)?;
    let audiences: Vec<&str> = match claims.get("aud") {
        None => Vec::new(),
        Some(Value::String(aud)) => vec![aud],
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| claim_error("aud must be a string or list of strings"))
            })
            .collect::<PyResult<_>>()?,
        Some(_) => return Err(claim_error("aud must be a string or list of strings")),
    };
    match audience {
        Some(audience) if !audiences.contains(&audience) => {
            return Err(claim_error("token aud does not match"));
        }
        None if claims.contains_key("aud") => {
            return Err(claim_error("token has an aud claim; pass audience"));
        }
        _ => {}
    }
    to_python(py, &claims)
}

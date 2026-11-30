use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde_json::Value;

use super::sig::{Hash, Sig};
use super::{b64, check_alg, header_map, invalid_token, parse_header, unb64};
use crate::errors::InvalidTag;
use crate::signature::ml_dsa;

macro_rules! jws_algorithms {
    ($($variant:ident = $name:literal, $alg:literal => $sig:expr;)+) => {
        /// JWS algorithms (RFC 7518 §3 and RFC 8037 §3.1), compact serialization.
        #[pyclass(name = "JWS", module = "oxcrypto.jose.jws", frozen, eq, hash)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub(crate) enum Jws {
            $(#[pyo3(name = $name)] $variant),+
        }

        impl Jws {
            pub(crate) fn alg(self) -> &'static str {
                match self {
                    $(Self::$variant => $alg),+
                }
            }

            fn sig(self) -> Sig {
                match self {
                    $(Self::$variant => $sig),+
                }
            }
        }
    };
}

jws_algorithms! {
    Hs256 = "HS256", "HS256" => Sig::Hmac(Hash::Sha256);
    Hs384 = "HS384", "HS384" => Sig::Hmac(Hash::Sha384);
    Hs512 = "HS512", "HS512" => Sig::Hmac(Hash::Sha512);
    Rs256 = "RS256", "RS256" => Sig::Pkcs1v15(Hash::Sha256);
    Rs384 = "RS384", "RS384" => Sig::Pkcs1v15(Hash::Sha384);
    Rs512 = "RS512", "RS512" => Sig::Pkcs1v15(Hash::Sha512);
    Ps256 = "PS256", "PS256" => Sig::Pss(Hash::Sha256);
    Ps384 = "PS384", "PS384" => Sig::Pss(Hash::Sha384);
    Ps512 = "PS512", "PS512" => Sig::Pss(Hash::Sha512);
    Es256 = "ES256", "ES256" => Sig::Ecdsa(Hash::Sha256);
    Es384 = "ES384", "ES384" => Sig::Ecdsa(Hash::Sha384);
    Es512 = "ES512", "ES512" => Sig::Ecdsa(Hash::Sha512);
    EdDsa = "EDDSA", "EdDSA" => Sig::EdDsa;
    MlDsa44 = "ML_DSA_44", "ML-DSA-44" => Sig::MlDsa(ml_dsa::Variant::MlDsa44);
    MlDsa65 = "ML_DSA_65", "ML-DSA-65" => Sig::MlDsa(ml_dsa::Variant::MlDsa65);
    MlDsa87 = "ML_DSA_87", "ML-DSA-87" => Sig::MlDsa(ml_dsa::Variant::MlDsa87);
}

impl Jws {
    pub(crate) fn sign_compact(
        self,
        py: Python<'_>,
        payload: &[u8],
        key: &Bound<'_, PyAny>,
        header: Option<&Bound<'_, PyDict>>,
        defaults: &[(&str, &str)],
    ) -> PyResult<String> {
        let mut map = header_map(py, header, &[])?;
        if map
            .get("b64")
            .is_some_and(|value| value != &Value::Bool(true))
        {
            return Err(PyValueError::new_err(
                "compact JWS requires base64url payload encoding",
            ));
        }
        for (name, value) in defaults {
            map.entry(*name).or_insert_with(|| Value::from(*value));
        }
        map.insert("alg".into(), self.alg().into());
        let header =
            serde_json::to_vec(&map).map_err(|error| PyValueError::new_err(error.to_string()))?;
        let input = format!("{}.{}", b64(&header), b64(payload));
        let signature = self.sig().sign(py, self.alg(), key, input.as_bytes())?;
        Ok(format!("{input}.{}", b64(&signature)))
    }

    /// Return the payload of a valid token; key errors raise before any token check.
    pub(crate) fn open(
        self,
        py: Python<'_>,
        token: &str,
        key: &Bound<'_, PyAny>,
    ) -> PyResult<Vec<u8>> {
        self.sig().check_key(py, self.alg(), key)?;
        let parsed = (|| {
            let [header, payload, signature] = token.split('.').collect::<Vec<_>>()[..] else {
                return Err(PyValueError::new_err("a compact JWS has three segments"));
            };
            check_alg(&parse_header(header)?, "alg", self.alg())?;
            Ok((
                header.len() + 1 + payload.len(),
                unb64(payload)?,
                unb64(signature)?,
            ))
        })();
        let (input, payload, signature) = parsed.map_err(|error| invalid_token(py, error))?;
        if self
            .sig()
            .verify(py, self.alg(), key, &token.as_bytes()[..input], &signature)?
        {
            Ok(payload)
        } else {
            Err(InvalidTag::new_err("JWS signature did not verify"))
        }
    }
}

#[pymethods]
impl Jws {
    /// The registered `alg` value.
    #[getter]
    fn name(&self) -> &'static str {
        self.alg()
    }

    /// Sign `payload` and return a compact JWS; `header` adds protected header parameters.
    #[pyo3(signature = (payload, key, /, *, header = None))]
    fn sign(
        &self,
        py: Python<'_>,
        payload: &[u8],
        key: &Bound<'_, PyAny>,
        header: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<String> {
        self.sign_compact(py, payload, key, header, &[])
    }

    /// Return whether `token` carries this algorithm and a valid signature by `key`.
    #[pyo3(signature = (token, key, /))]
    fn verify(&self, py: Python<'_>, token: &str, key: &Bound<'_, PyAny>) -> PyResult<bool> {
        match self.open(py, token, key) {
            Ok(_) => Ok(true),
            Err(error) if error.is_instance_of::<InvalidTag>(py) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Verify `token` and return its payload; raises `InvalidTag` if it does not verify.
    #[pyo3(signature = (token, key, /))]
    fn decode<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        key: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.open(py, token, key)?))
    }
}

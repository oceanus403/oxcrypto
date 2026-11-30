use pkcs1::der::asn1::UintRef;
use pkcs1::der::{Decode, Encode};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyGenericAlias, PyType};
use rsa::pkcs1::{
    DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{b64, unb64, unb64_secret};
use crate::exchange::ecdh::{Ecdh, EcdhPrivateKey, EcdhPublicKey};
use crate::exchange::{x448, x25519};
use crate::secret::{SecretBytes, key_material};
use crate::signature::ecdsa::{Ecdsa, EcdsaPrivateKey, EcdsaPublicKey};
use crate::signature::rsa::{RsaPrivateKey, RsaPublicKey, loaded};
use crate::signature::{ed448, ed25519, ml_dsa};

/// JWK key types (RFC 7517, RFC 7518 §6, RFC 8037 §2), one selector per oxcrypto key class.
#[pyclass(name = "JWK", module = "oxcrypto.jose.jwk", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Jwk {
    #[pyo3(name = "OCT")]
    Oct,
    #[pyo3(name = "RSA")]
    Rsa,
    #[pyo3(name = "ECDSA")]
    Ecdsa,
    #[pyo3(name = "ECDH")]
    Ecdh,
    #[pyo3(name = "ED25519")]
    Ed25519,
    #[pyo3(name = "ED448")]
    Ed448,
    #[pyo3(name = "X25519")]
    X25519,
    #[pyo3(name = "X448")]
    X448,
    #[pyo3(name = "ML_DSA")]
    MlDsa,
}

/// The members oxcrypto reads or writes; private members are wiped on drop.
#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Fields {
    pub(crate) kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) alg: Option<String>,
    #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
    pub(crate) public: Option<String>,
    #[serde(rename = "priv", skip_serializing_if = "Option::is_none")]
    pub(crate) private: Option<Zeroizing<String>>,
    #[serde(rename = "use", skip_serializing)]
    use_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) e: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) k: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) d: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dp: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dq: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qi: Option<Zeroizing<String>>,
    #[serde(skip_serializing)]
    oth: Option<serde::de::IgnoredAny>,
}

fn invalid(message: &str) -> PyErr {
    PyValueError::new_err(message.to_owned())
}

fn member<'a, T: AsRef<str>>(value: &'a Option<T>, name: &str) -> PyResult<&'a str> {
    value
        .as_ref()
        .map(AsRef::as_ref)
        .ok_or_else(|| PyValueError::new_err(format!("JWK has no {name:?} member")))
}

fn fixed(value: &Option<String>, name: &str, size: usize) -> PyResult<Vec<u8>> {
    let bytes = unb64(member(value, name)?)?;
    if bytes.len() != size {
        return Err(PyValueError::new_err(format!(
            "JWK {name:?} must be {size} bytes"
        )));
    }
    Ok(bytes)
}

fn secret(
    value: &Option<Zeroizing<String>>,
    name: &str,
    size: usize,
) -> PyResult<Zeroizing<Vec<u8>>> {
    let bytes = unb64_secret(member(value, name)?)?;
    if bytes.len() != size {
        return Err(PyValueError::new_err(format!(
            "JWK {name:?} must be {size} bytes"
        )));
    }
    Ok(bytes)
}

fn encode_secret(data: &[u8]) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(b64(data)))
}

fn curve(name: &str) -> PyResult<(usize, &'static str)> {
    match name {
        "P-256" => Ok((32, "P-256")),
        "P-384" => Ok((48, "P-384")),
        "P-521" => Ok((66, "P-521")),
        _ => Err(PyValueError::new_err(format!(
            "unsupported EC curve {name:?}"
        ))),
    }
}

fn uint(value: &[u8]) -> PyResult<UintRef<'_>> {
    UintRef::new(value).map_err(|_| invalid("invalid RSA JWK integer"))
}

macro_rules! ec_keys {
    ($load:ident, $dump:ident, $selector:ident, $private:ident, $public:ident) => {
        fn $load(
            py: Python<'_>,
            fields: &Fields,
            private: bool,
            compact: bool,
        ) -> PyResult<Py<PyAny>> {
            let crv = member(&fields.crv, "crv")?;
            let (size, _) = curve(crv)?;
            let selector = match crv {
                "P-256" => $selector::P256,
                "P-384" => $selector::P384,
                _ => $selector::P521,
            };
            if !private {
                let mut point = vec![4u8];
                point.extend(fixed(&fields.x, "x", size)?);
                point.extend(fixed(&fields.y, "y", size)?);
                return Ok(Py::new(py, selector.load_public_bytes(&point)?)?.into_any());
            }
            let key = selector.load_private_bytes(&secret(&fields.d, "d", size)?)?;
            let public = key.0.public().to_bytes(false);
            for (coordinate, name, expected) in [
                (&fields.x, "x", &public[1..1 + size]),
                (&fields.y, "y", &public[1 + size..]),
            ] {
                if (!compact || coordinate.is_some()) && fixed(coordinate, name, size)? != expected
                {
                    return Err(invalid("public coordinates do not match the private key"));
                }
            }
            Ok(Py::new(py, key)?.into_any())
        }

        fn $dump(key: &Bound<'_, PyAny>) -> PyResult<Fields> {
            let (point, curve, d) = if let Ok(key) = key.cast::<$private>() {
                let public = key.get().0.public();
                (
                    public.to_bytes(false),
                    public.curve(),
                    Some(key.get().0.secret_bytes()),
                )
            } else if let Ok(key) = key.cast::<$public>() {
                (key.get().0.to_bytes(false), key.get().0.curve(), None)
            } else {
                return Err(PyTypeError::new_err(concat!(
                    "key must be a ",
                    stringify!($private),
                    " or ",
                    stringify!($public)
                )));
            };
            let crv = match curve {
                $selector::P256 => "P-256",
                $selector::P384 => "P-384",
                $selector::P521 => "P-521",
                _ => return Err(invalid("JWK supports P-256, P-384 and P-521 keys")),
            };
            let size = (point.len() - 1) / 2;
            Ok(Fields {
                kty: "EC".into(),
                crv: Some(crv.into()),
                x: Some(b64(&point[1..1 + size])),
                y: Some(b64(&point[1 + size..])),
                d: d.as_deref().map(|d| d.as_slice()).and_then(encode_secret),
                ..Fields::default()
            })
        }
    };
}

ec_keys!(
    load_ecdsa,
    dump_ecdsa,
    Ecdsa,
    EcdsaPrivateKey,
    EcdsaPublicKey
);
ec_keys!(load_ecdh, dump_ecdh, Ecdh, EcdhPrivateKey, EcdhPublicKey);

fn load_rsa(py: Python<'_>, fields: &Fields, private: bool) -> PyResult<Py<PyAny>> {
    let n = unb64(member(&fields.n, "n")?)?;
    let e = unb64(member(&fields.e, "e")?)?;
    if !private {
        let der = pkcs1::RsaPublicKey {
            modulus: uint(&n)?,
            public_exponent: uint(&e)?,
        }
        .to_der()
        .map_err(|_| invalid("invalid RSA JWK"))?;
        let key = rsa::PublicKey::from_pkcs1_der(&der).map_err(|_| invalid("invalid RSA JWK"))?;
        let bits = rsa::traits::PublicKeyParts::n(&key).bit_width() as usize;
        if !(rsa::PublicKey::MIN_SIZE..=rsa::PublicKey::MAX_SIZE).contains(&bits) {
            return Err(invalid("key size must be between 1024 and 8192 bits"));
        }
        return Ok(Py::new(py, RsaPublicKey(key))?.into_any());
    }
    if fields.oth.is_some() {
        return Err(invalid("multi-prime RSA JWKs are not supported"));
    }
    let part = |value: &Option<Zeroizing<String>>, name: &str| -> PyResult<Zeroizing<Vec<u8>>> {
        unb64_secret(
            member(value, name)
                .map_err(|_| invalid("RSA private JWKs need d, p, q, dp, dq and qi"))?,
        )
    };
    let (d, p, q) = (
        part(&fields.d, "d")?,
        part(&fields.p, "p")?,
        part(&fields.q, "q")?,
    );
    let (dp, dq, qi) = (
        part(&fields.dp, "dp")?,
        part(&fields.dq, "dq")?,
        part(&fields.qi, "qi")?,
    );
    let der = Zeroizing::new(
        pkcs1::RsaPrivateKey {
            modulus: uint(&n)?,
            public_exponent: uint(&e)?,
            private_exponent: uint(&d)?,
            prime1: uint(&p)?,
            prime2: uint(&q)?,
            exponent1: uint(&dp)?,
            exponent2: uint(&dq)?,
            coefficient: uint(&qi)?,
            other_prime_infos: None,
        }
        .to_der()
        .map_err(|_| invalid("invalid RSA JWK"))?,
    );
    let key = py
        .detach(|| rsa::PrivateKey::from_pkcs1_der(&der))
        .map_err(|_| invalid("invalid RSA JWK"))?;
    Ok(Py::new(py, loaded(key)?)?.into_any())
}

fn dump_rsa(key: &Bound<'_, PyAny>) -> PyResult<Fields> {
    if let Ok(key) = key.cast::<RsaPrivateKey>() {
        let der = key
            .get()
            .0
            .to_pkcs1_der()
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        let parts = pkcs1::RsaPrivateKey::<UintRef<'_>>::from_der(der.as_bytes())
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        let encode = |value: UintRef<'_>| encode_secret(value.as_bytes());
        return Ok(Fields {
            kty: "RSA".into(),
            n: Some(b64(parts.modulus.as_bytes())),
            e: Some(b64(parts.public_exponent.as_bytes())),
            d: encode(parts.private_exponent),
            p: encode(parts.prime1),
            q: encode(parts.prime2),
            dp: encode(parts.exponent1),
            dq: encode(parts.exponent2),
            qi: encode(parts.coefficient),
            ..Fields::default()
        });
    }
    let key = key
        .cast::<RsaPublicKey>()
        .map_err(|_| PyTypeError::new_err("key must be an RSAPrivateKey or RSAPublicKey"))?;
    let der = key
        .get()
        .0
        .to_pkcs1_der()
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    let parts = pkcs1::RsaPublicKey::<UintRef<'_>>::from_der(der.as_bytes())
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(Fields {
        kty: "RSA".into(),
        n: Some(b64(parts.modulus.as_bytes())),
        e: Some(b64(parts.public_exponent.as_bytes())),
        ..Fields::default()
    })
}

fn load_ml_dsa(py: Python<'_>, fields: &Fields, private: bool) -> PyResult<Py<PyAny>> {
    let alg = member(&fields.alg, "alg")?;
    let variant = [
        ml_dsa::Variant::MlDsa44,
        ml_dsa::Variant::MlDsa65,
        ml_dsa::Variant::MlDsa87,
    ]
    .into_iter()
    .find(|variant| variant.alg() == alg)
    .ok_or_else(|| PyValueError::new_err(format!("unsupported AKP alg {alg:?}")))?;
    let public = unb64(member(&fields.public, "pub")?)?;
    if !private {
        return Ok(Py::new(py, variant.public(&public)?)?.into_any());
    }
    let key = variant.private(&secret(&fields.private, "priv", 32)?)?;
    if key.state().public().to_bytes() != public {
        return Err(invalid("public key does not match the private key"));
    }
    Ok(Py::new(py, key)?.into_any())
}

fn dump_ml_dsa(key: &Bound<'_, PyAny>) -> PyResult<Fields> {
    let (variant, public, private) = if let Ok(key) = key.cast::<ml_dsa::PrivateKey>() {
        let key = key.get();
        let private = encode_secret(&key.state().to_bytes());
        (key.variant(), key.state().public().to_bytes(), private)
    } else {
        let key = key
            .cast::<ml_dsa::PublicKey>()
            .map_err(|_| PyTypeError::new_err("key must be an ML-DSA key"))?
            .get();
        (key.variant(), key.state().to_bytes(), None)
    };
    Ok(Fields {
        kty: "AKP".into(),
        alg: Some(variant.alg().into()),
        public: Some(b64(&public)),
        private,
        ..Fields::default()
    })
}

fn okp(crv: &str, x: &[u8], d: Option<&[u8]>) -> Fields {
    Fields {
        kty: "OKP".into(),
        crv: Some(crv.into()),
        x: Some(b64(x)),
        d: d.and_then(encode_secret),
        ..Fields::default()
    }
}

impl Jwk {
    fn kty(self) -> &'static str {
        match self {
            Self::Oct => "oct",
            Self::Rsa => "RSA",
            Self::Ecdsa | Self::Ecdh => "EC",
            Self::MlDsa => "AKP",
            _ => "OKP",
        }
    }

    fn crv(self) -> Option<&'static str> {
        match self {
            Self::Ed25519 => Some("Ed25519"),
            Self::Ed448 => Some("Ed448"),
            Self::X25519 => Some("X25519"),
            Self::X448 => Some("X448"),
            _ => None,
        }
    }

    fn parse(self, data: &str) -> PyResult<Fields> {
        let fields: Fields = serde_json::from_str(data)
            .map_err(|error| PyValueError::new_err(format!("invalid JWK: {error}")))?;
        if fields.kty != self.kty() {
            return Err(PyValueError::new_err(format!(
                "JWK kty {:?} is not {:?}",
                fields.kty,
                self.kty()
            )));
        }
        if let Some(crv) = self.crv()
            && fields.crv.as_deref() != Some(crv)
        {
            return Err(PyValueError::new_err(format!("JWK crv must be {crv:?}")));
        }
        let required = match self {
            Self::Ecdsa | Self::Ed25519 | Self::Ed448 | Self::MlDsa => Some("sig"),
            Self::Ecdh | Self::X25519 | Self::X448 => Some("enc"),
            _ => None,
        };
        if let (Some(required), Some(actual)) = (required, fields.use_.as_deref())
            && required != actual
        {
            return Err(PyValueError::new_err(format!(
                "JWK use {actual:?} does not match {required:?}"
            )));
        }
        Ok(fields)
    }

    pub(crate) fn secret(self, data: &str) -> PyResult<SecretBytes> {
        if self != Self::Oct {
            return Err(invalid("only symmetric keys load as SecretBytes"));
        }
        unb64_secret(member(&self.parse(data)?.k, "k")?).map(SecretBytes)
    }

    pub(crate) fn load(self, py: Python<'_>, data: &str, private: bool) -> PyResult<Py<PyAny>> {
        self.load_with_coordinates(py, data, private, false)
    }

    pub(crate) fn load_with_coordinates(
        self,
        py: Python<'_>,
        data: &str,
        private: bool,
        compact: bool,
    ) -> PyResult<Py<PyAny>> {
        let fields = self.parse(data)?;
        match self {
            Self::Oct if private => {
                let key = unb64_secret(member(&fields.k, "k")?)?;
                Ok(PyBytes::new(py, &key).into_any().unbind())
            }
            Self::Oct => Err(invalid("oct keys have no public form")),
            Self::Rsa => load_rsa(py, &fields, private),
            Self::Ecdsa => load_ecdsa(py, &fields, private, compact),
            Self::Ecdh => load_ecdh(py, &fields, private, compact),
            Self::Ed25519 => {
                let x = (!(private && compact) || fields.x.is_some())
                    .then(|| fixed(&fields.x, "x", 32))
                    .transpose()?;
                Ok(if private {
                    Py::new(
                        py,
                        ed25519::Variant::Pure.private_key(&secret(&fields.d, "d", 32)?, x)?,
                    )?
                    .into_any()
                } else {
                    Py::new(
                        py,
                        ed25519::Variant::Pure
                            .public_key(&x.expect("public coordinate required"))?,
                    )?
                    .into_any()
                })
            }
            Self::Ed448 => {
                let x = (!(private && compact) || fields.x.is_some())
                    .then(|| fixed(&fields.x, "x", 57))
                    .transpose()?;
                Ok(if private {
                    Py::new(
                        py,
                        ed448::Variant::Pure.private_key(&secret(&fields.d, "d", 57)?, x)?,
                    )?
                    .into_any()
                } else {
                    Py::new(
                        py,
                        ed448::Variant::Pure.public_key(&x.expect("public coordinate required"))?,
                    )?
                    .into_any()
                })
            }
            Self::X25519 => {
                let x = (!(private && compact) || fields.x.is_some())
                    .then(|| fixed(&fields.x, "x", 32))
                    .transpose()?;
                Ok(if private {
                    Py::new(py, x25519::private_key(&secret(&fields.d, "d", 32)?, x)?)?.into_any()
                } else {
                    Py::new(
                        py,
                        x25519::public_key(&x.expect("public coordinate required"))?,
                    )?
                    .into_any()
                })
            }
            Self::MlDsa => load_ml_dsa(py, &fields, private),
            Self::X448 => {
                let x = (!(private && compact) || fields.x.is_some())
                    .then(|| fixed(&fields.x, "x", 56))
                    .transpose()?;
                Ok(if private {
                    Py::new(py, x448::private_key(&secret(&fields.d, "d", 56)?, x)?)?.into_any()
                } else {
                    Py::new(
                        py,
                        x448::public_key(&x.expect("public coordinate required"))?,
                    )?
                    .into_any()
                })
            }
        }
    }

    pub(crate) fn fields(self, key: &Bound<'_, PyAny>) -> PyResult<Fields> {
        let wrong = |expected: &str| PyTypeError::new_err(format!("key must be {expected}"));
        match self {
            Self::Oct => {
                let key = key_material(key)?;
                Ok(Fields {
                    kty: "oct".into(),
                    k: encode_secret(key),
                    ..Fields::default()
                })
            }
            Self::Rsa => dump_rsa(key),
            Self::Ecdsa => dump_ecdsa(key),
            Self::Ecdh => dump_ecdh(key),
            Self::Ed25519 => {
                if let Ok(key) = key.cast::<ed25519::PrivateKey>() {
                    let key = key.get();
                    pure_ed25519(key.variant)?;
                    let key = &key.key;
                    Ok(okp(
                        "Ed25519",
                        key.verifying_key().as_bytes(),
                        Some(&Zeroizing::new(key.to_bytes())[..]),
                    ))
                } else {
                    let key = key
                        .cast::<ed25519::PublicKey>()
                        .map_err(|_| wrong("an Ed25519 key"))?;
                    pure_ed25519(key.get().variant)?;
                    Ok(okp("Ed25519", key.get().key.as_bytes(), None))
                }
            }
            Self::Ed448 => {
                if let Ok(key) = key.cast::<ed448::PrivateKey>() {
                    let key = key.get();
                    pure_ed448(key.variant)?;
                    Ok(okp(
                        "Ed448",
                        key.public_key().key.as_bytes().as_slice(),
                        Some(key.key.as_bytes().as_slice()),
                    ))
                } else {
                    let key = key
                        .cast::<ed448::PublicKey>()
                        .map_err(|_| wrong("an Ed448 key"))?;
                    pure_ed448(key.get().variant)?;
                    Ok(okp("Ed448", key.get().key.as_bytes().as_slice(), None))
                }
            }
            Self::X25519 => {
                if let Ok(key) = key.cast::<x25519::PrivateKey>() {
                    let key = key.get();
                    Ok(okp(
                        "X25519",
                        key.public_key().key.as_bytes(),
                        Some(key.key.as_bytes()),
                    ))
                } else {
                    let key = key
                        .cast::<x25519::PublicKey>()
                        .map_err(|_| wrong("an X25519 key"))?;
                    Ok(okp("X25519", key.get().key.as_bytes(), None))
                }
            }
            Self::MlDsa => dump_ml_dsa(key),
            Self::X448 => {
                if let Ok(key) = key.cast::<x448::PrivateKey>() {
                    let key = key.get();
                    Ok(okp(
                        "X448",
                        key.public_key().key.as_bytes(),
                        Some(key.key.as_slice()),
                    ))
                } else {
                    let key = key
                        .cast::<x448::PublicKey>()
                        .map_err(|_| wrong("an X448 key"))?;
                    Ok(okp("X448", key.get().key.as_bytes(), None))
                }
            }
        }
    }
}

#[pymethods]
impl Jwk {
    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyGenericAlias>> {
        PyGenericAlias::new(cls.py(), cls.as_any(), key)
    }

    /// Load a private key (or, for `OCT`, the key bytes) from a JWK.
    #[pyo3(signature = (data, /))]
    fn load_private(&self, py: Python<'_>, data: &str) -> PyResult<Py<PyAny>> {
        self.load(py, data, true)
    }

    /// Load an `OCT` key into a Rust-owned buffer.
    #[pyo3(signature = (data, /))]
    fn load_secret(&self, data: &str) -> PyResult<SecretBytes> {
        self.secret(data)
    }

    /// Load a public key from a JWK, ignoring any private members.
    #[pyo3(signature = (data, /))]
    fn load_public(&self, py: Python<'_>, data: &str) -> PyResult<Py<PyAny>> {
        self.load(py, data, false)
    }

    /// Serialize `key` as a JWK; private keys include their private members.
    #[pyo3(signature = (key, /))]
    fn dump<'py>(&self, key: &Bound<'py, PyAny>) -> PyResult<Bound<'py, pyo3::types::PyString>> {
        let fields = self.fields(key)?;
        let mut out = Zeroizing::new(Vec::with_capacity(16384));
        serde_json::to_writer(&mut *out, &fields)
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        let text = std::str::from_utf8(&out).expect("serde_json writes UTF-8");
        Ok(pyo3::types::PyString::new(key.py(), text))
    }

    /// RFC 7638 SHA-256 thumbprint, base64url encoded.
    #[pyo3(signature = (key, /))]
    fn thumbprint(&self, key: &Bound<'_, PyAny>) -> PyResult<String> {
        let fields = self.fields(key)?;
        let canonical = Zeroizing::new(match self {
            Self::Oct => format!(r#"{{"k":"{}","kty":"oct"}}"#, member(&fields.k, "k")?),
            Self::Rsa => format!(
                r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
                member(&fields.e, "e")?,
                member(&fields.n, "n")?
            ),
            Self::Ecdsa | Self::Ecdh => format!(
                r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
                member(&fields.crv, "crv")?,
                member(&fields.x, "x")?,
                member(&fields.y, "y")?
            ),
            Self::MlDsa => format!(
                r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
                member(&fields.alg, "alg")?,
                member(&fields.public, "pub")?
            ),
            _ => format!(
                r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#,
                member(&fields.crv, "crv")?,
                member(&fields.x, "x")?
            ),
        });
        Ok(b64(&Sha256::digest(canonical.as_bytes())))
    }
}

fn pure_ed25519(variant: ed25519::Variant) -> PyResult<()> {
    if variant != ed25519::Variant::Pure {
        return Err(invalid("key export requires pure Ed25519"));
    }
    Ok(())
}

fn pure_ed448(variant: ed448::Variant) -> PyResult<()> {
    if variant != ed448::Variant::Pure {
        return Err(invalid("key export requires pure Ed448"));
    }
    Ok(())
}

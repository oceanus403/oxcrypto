use std::fmt::Write as _;

use coset::cbor::Value;
use coset::{
    CborSerializable, CoseEncrypt0, CoseEncrypt0Builder, CoseKey, CoseMac0, CoseMac0Builder,
    CoseSign, CoseSign1, CoseSign1Builder, CoseSignBuilder, CoseSignatureBuilder, Header,
    HeaderBuilder, KeyType, Label, ProtectedHeader, RegisteredLabelWithPrivate,
    TaggedCborSerializable, iana,
};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyGenericAlias, PyType};
use serde::ser::{Serialize, SerializeMap, Serializer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;
use crate::jose::jwe::{gcm_open, gcm_seal};
use crate::jose::jwk::Jwk;
use crate::jose::sig::{Hash, Sig, hmac_key};
use crate::jose::{b64, unb64_secret};
use crate::secret::SecretBytes;
use crate::signature::ml_dsa;

fn malformed(error: impl std::fmt::Debug) -> PyErr {
    PyValueError::new_err(format!("malformed COSE structure: {error:?}"))
}

/// Accept both the tagged and the untagged form; another structure's tag is rejected.
fn parse<T: CborSerializable + TaggedCborSerializable>(data: &[u8]) -> PyResult<T> {
    match T::from_tagged_slice(data) {
        Ok(message) => Ok(message),
        Err(_) if data.first().is_some_and(|byte| byte >> 5 == 6) => {
            Err(InvalidTag::new_err(format!("CBOR tag is not {}", T::TAG)))
        }
        Err(_) => T::from_slice(data)
            .map_err(|error| InvalidTag::new_err(format!("malformed COSE structure: {error:?}"))),
    }
}

fn protected(alg: iana::Algorithm) -> Header {
    HeaderBuilder::new().algorithm(alg).build()
}

fn unprotected(kid: Option<&[u8]>) -> Header {
    let mut header = HeaderBuilder::new();
    if let Some(kid) = kid {
        header = header.key_id(kid.to_vec());
    }
    header.build()
}

/// The algorithm must be protected and match the caller's choice exactly.
fn check_alg(
    protected: &ProtectedHeader,
    unprotected: &Header,
    expected: iana::Algorithm,
) -> PyResult<()> {
    if unprotected.alg.is_some() {
        return Err(InvalidTag::new_err("alg must be in the protected header"));
    }
    if !protected.header.crit.is_empty() {
        return Err(InvalidTag::new_err(
            "no critical header parameters are supported",
        ));
    }
    match &protected.header.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) if *alg == expected => Ok(()),
        Some(alg) => Err(InvalidTag::new_err(format!(
            "message alg {alg:?} is not the expected {expected:?}"
        ))),
        None => Err(InvalidTag::new_err("protected header has no alg")),
    }
}

fn payload(payload: Option<Vec<u8>>) -> PyResult<Vec<u8>> {
    payload.ok_or_else(|| InvalidTag::new_err("detached payloads are not supported"))
}

fn as_bool(py: Python<'_>, result: PyResult<Vec<u8>>) -> PyResult<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(error) if error.is_instance_of::<InvalidTag>(py) => Ok(false),
        Err(error) => Err(error),
    }
}

macro_rules! selector {
    ($name:ident, $py:literal, $module:literal, $doc:literal, $($variant:ident = $label:literal, $alg:ident;)+) => {
        #[doc = $doc]
        #[pyclass(name = $py, module = $module, frozen, eq, hash)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub(crate) enum $name {
            $(#[pyo3(name = $label)] $variant),+
        }

        impl $name {
            fn alg(self) -> iana::Algorithm {
                match self {
                    $(Self::$variant => iana::Algorithm::$alg),+
                }
            }

            fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label),+
                }
            }
        }
    };
}

selector!(CoseSignAlg, "COSE_SIGN", "oxcrypto.cose.sign", "COSE signature algorithms (RFC 9053 §2).",
    Es256 = "ES256", ES256;
    Es384 = "ES384", ES384;
    Es512 = "ES512", ES512;
    EdDsa = "EDDSA", EdDSA;
    Ps256 = "PS256", PS256;
    Ps384 = "PS384", PS384;
    Ps512 = "PS512", PS512;
    MlDsa44 = "ML_DSA_44", ML_DSA_44;
    MlDsa65 = "ML_DSA_65", ML_DSA_65;
    MlDsa87 = "ML_DSA_87", ML_DSA_87;
);

impl CoseSignAlg {
    fn sig(self) -> Sig {
        match self {
            Self::Es256 => Sig::Ecdsa(Hash::Sha256),
            Self::Es384 => Sig::Ecdsa(Hash::Sha384),
            Self::Es512 => Sig::Ecdsa(Hash::Sha512),
            Self::EdDsa => Sig::EdDsa,
            Self::Ps256 => Sig::Pss(Hash::Sha256),
            Self::Ps384 => Sig::Pss(Hash::Sha384),
            Self::Ps512 => Sig::Pss(Hash::Sha512),
            Self::MlDsa44 => Sig::MlDsa(ml_dsa::Variant::MlDsa44),
            Self::MlDsa65 => Sig::MlDsa(ml_dsa::Variant::MlDsa65),
            Self::MlDsa87 => Sig::MlDsa(ml_dsa::Variant::MlDsa87),
        }
    }

    fn open1(
        self,
        py: Python<'_>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        aad: &[u8],
    ) -> PyResult<Vec<u8>> {
        self.sig().check_key(py, self.label(), key)?;
        let message: CoseSign1 = parse(message)?;
        check_alg(&message.protected, &message.unprotected, self.alg())?;
        message.verify_signature(aad, |signature, data| {
            match self.sig().verify(py, self.label(), key, data, signature)? {
                true => Ok(()),
                false => Err(InvalidTag::new_err("COSE_Sign1 signature did not verify")),
            }
        })?;
        payload(message.payload)
    }

    /// Any signature with this algorithm that verifies under `key` is accepted; others are ignored.
    fn open(
        self,
        py: Python<'_>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        aad: &[u8],
    ) -> PyResult<Vec<u8>> {
        self.sig().check_key(py, self.label(), key)?;
        let message: CoseSign = parse(message)?;
        if !message.protected.header.crit.is_empty() {
            return Err(InvalidTag::new_err(
                "no critical header parameters are supported",
            ));
        }
        for (index, signature) in message.signatures.iter().enumerate() {
            if check_alg(&signature.protected, &signature.unprotected, self.alg()).is_err() {
                continue;
            }
            let verified = message.verify_signature(index, aad, |signature, data| {
                matches!(
                    self.sig().verify(py, self.label(), key, data, signature),
                    Ok(true)
                )
                .then_some(())
                .ok_or(())
            });
            if verified.is_ok() {
                return payload(message.payload);
            }
        }
        Err(InvalidTag::new_err("no COSE_Sign signature verified"))
    }
}

#[pymethods]
impl CoseSignAlg {
    /// The IANA COSE algorithm identifier.
    #[getter]
    fn value(&self) -> i64 {
        self.alg() as i64
    }

    /// Sign `payload` and return a tagged COSE_Sign1 message.
    #[pyo3(signature = (payload, key, /, *, associated_data = b"".as_slice(), kid = None))]
    fn sign1<'py>(
        &self,
        py: Python<'py>,
        payload: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
        kid: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let message = CoseSign1Builder::new()
            .protected(protected(self.alg()))
            .unprotected(unprotected(kid))
            .payload(payload.to_vec())
            .try_create_signature(associated_data, |data| {
                self.sig().sign(py, self.label(), key, data)
            })?
            .build();
        Ok(PyBytes::new(
            py,
            &message.to_tagged_vec().map_err(malformed)?,
        ))
    }

    /// Return whether `message` is a COSE_Sign1 with this algorithm and a valid signature by `key`.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn verify1(
        &self,
        py: Python<'_>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<bool> {
        as_bool(py, self.open1(py, message, key, associated_data))
    }

    /// Verify a COSE_Sign1 message and return its payload; raises `InvalidTag` if it does not verify.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn decode1<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.open1(py, message, key, associated_data)?,
        ))
    }

    /// Return whether a COSE_Sign message has a signature with this algorithm that verifies under `key`.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn verify(
        &self,
        py: Python<'_>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<bool> {
        as_bool(py, self.open(py, message, key, associated_data))
    }

    /// Verify a COSE_Sign message and return its payload; raises `InvalidTag` if no signature verifies.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn decode<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.open(py, message, key, associated_data)?,
        ))
    }
}

type Signer<'py> = (Bound<'py, CoseSignAlg>, Bound<'py, PyAny>, Option<Vec<u8>>);

/// Sign `payload` with each `(algorithm, key, kid)` signer and return a tagged COSE_Sign message.
#[pyfunction]
#[pyo3(signature = (payload, signers, /, *, associated_data = b"".as_slice()))]
fn sign<'py>(
    py: Python<'py>,
    payload: &[u8],
    signers: Vec<Signer<'py>>,
    associated_data: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    if signers.is_empty() {
        return Err(PyValueError::new_err("COSE_Sign needs at least one signer"));
    }
    let mut builder = CoseSignBuilder::new().payload(payload.to_vec());
    for (alg, key, kid) in &signers {
        let alg = *alg.get();
        let signature = CoseSignatureBuilder::new()
            .protected(protected(alg.alg()))
            .unprotected(unprotected(kid.as_deref()))
            .build();
        builder = builder.try_add_created_signature(signature, associated_data, |data| {
            alg.sig().sign(py, alg.label(), key, data)
        })?;
    }
    Ok(PyBytes::new(
        py,
        &builder.build().to_tagged_vec().map_err(malformed)?,
    ))
}

selector!(CoseMacAlg, "COSE_MAC", "oxcrypto.cose.mac", "COSE HMAC algorithms (RFC 9053 §3.1).",
    Hmac256_64 = "HMAC_256_64", HMAC_256_64;
    Hmac256_256 = "HMAC_256_256", HMAC_256_256;
    Hmac384_384 = "HMAC_384_384", HMAC_384_384;
    Hmac512_512 = "HMAC_512_512", HMAC_512_512;
);

impl CoseMacAlg {
    fn hash(self) -> (Hash, usize) {
        match self {
            Self::Hmac256_64 => (Hash::Sha256, 8),
            Self::Hmac256_256 => (Hash::Sha256, 32),
            Self::Hmac384_384 => (Hash::Sha384, 48),
            Self::Hmac512_512 => (Hash::Sha512, 64),
        }
    }

    fn tag(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let (hash, size) = self.hash();
        let mut tag = hash.hmac(key, data);
        tag.truncate(size);
        tag
    }

    fn open0(self, message: &[u8], key: &Bound<'_, PyAny>, aad: &[u8]) -> PyResult<Vec<u8>> {
        let key = hmac_key(self.label(), self.hash().0, key)?;
        let message: CoseMac0 = parse(message)?;
        check_alg(&message.protected, &message.unprotected, self.alg())?;
        message.verify_payload_tag(
            aad,
            || InvalidTag::new_err("detached payloads are not supported"),
            |tag, data| match bool::from(self.tag(key, data).ct_eq(tag)) {
                true => Ok(()),
                false => Err(InvalidTag::new_err("COSE_Mac0 tag did not verify")),
            },
        )?;
        payload(message.payload)
    }
}

#[pymethods]
impl CoseMacAlg {
    /// The IANA COSE algorithm identifier.
    #[getter]
    fn value(&self) -> i64 {
        self.alg() as i64
    }

    /// Authenticate `payload` and return a tagged COSE_Mac0 message.
    #[pyo3(signature = (payload, key, /, *, associated_data = b"".as_slice(), kid = None))]
    fn mac0<'py>(
        &self,
        py: Python<'py>,
        payload: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
        kid: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = hmac_key(self.label(), self.hash().0, key)?;
        let message = CoseMac0Builder::new()
            .protected(protected(self.alg()))
            .unprotected(unprotected(kid))
            .payload(payload.to_vec())
            .create_tag(associated_data, |data| self.tag(key, data))
            .build();
        Ok(PyBytes::new(
            py,
            &message.to_tagged_vec().map_err(malformed)?,
        ))
    }

    /// Return whether `message` is a COSE_Mac0 with this algorithm and a valid tag under `key`.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn verify0(
        &self,
        py: Python<'_>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<bool> {
        as_bool(py, self.open0(message, key, associated_data))
    }

    /// Verify a COSE_Mac0 message and return its payload; raises `InvalidTag` if it does not verify.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn decode0<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.open0(message, key, associated_data)?,
        ))
    }
}

selector!(CoseEncAlg, "COSE_ENC", "oxcrypto.cose.encrypt", "COSE content encryption algorithms (RFC 9053 §4).",
    A128Gcm = "A128GCM", A128GCM;
    A192Gcm = "A192GCM", A192GCM;
    A256Gcm = "A256GCM", A256GCM;
    ChaCha20Poly1305 = "CHACHA20_POLY1305", ChaCha20Poly1305;
);

type Aes192Gcm = aes_gcm::AesGcm<aes::Aes192, aead::consts::U12>;

impl CoseEncAlg {
    fn key<'a>(self, key: &'a Bound<'_, PyAny>) -> PyResult<&'a [u8]> {
        let size = match self {
            Self::A128Gcm => 16,
            Self::A192Gcm => 24,
            _ => 32,
        };
        let key = crate::secret::key_material(key)?;
        if key.len() != size {
            return Err(PyValueError::new_err(format!(
                "{} keys are {size} bytes",
                self.label()
            )));
        }
        Ok(key)
    }

    fn seal(self, key: &[u8], iv: &[u8], aad: &[u8], data: &[u8]) -> PyResult<Vec<u8>> {
        let (mut ciphertext, tag) = match self {
            Self::A128Gcm => gcm_seal::<aes_gcm::Aes128Gcm>(key, iv, aad, data),
            Self::A192Gcm => gcm_seal::<Aes192Gcm>(key, iv, aad, data),
            Self::A256Gcm => gcm_seal::<aes_gcm::Aes256Gcm>(key, iv, aad, data),
            Self::ChaCha20Poly1305 => {
                gcm_seal::<chacha20poly1305::ChaCha20Poly1305>(key, iv, aad, data)
            }
        }?;
        ciphertext.extend(tag);
        Ok(ciphertext)
    }

    fn open(self, key: &[u8], iv: &[u8], aad: &[u8], data: &[u8]) -> PyResult<Zeroizing<Vec<u8>>> {
        let (data, tag) = data
            .split_at_checked(data.len().wrapping_sub(16))
            .ok_or_else(|| InvalidTag::new_err("ciphertext is shorter than the tag"))?;
        match self {
            Self::A128Gcm => gcm_open::<aes_gcm::Aes128Gcm>(key, iv, aad, data, tag),
            Self::A192Gcm => gcm_open::<Aes192Gcm>(key, iv, aad, data, tag),
            Self::A256Gcm => gcm_open::<aes_gcm::Aes256Gcm>(key, iv, aad, data, tag),
            Self::ChaCha20Poly1305 => {
                gcm_open::<chacha20poly1305::ChaCha20Poly1305>(key, iv, aad, data, tag)
            }
        }
    }
}

#[pymethods]
impl CoseEncAlg {
    /// The IANA COSE algorithm identifier.
    #[getter]
    fn value(&self) -> i64 {
        self.alg() as i64
    }

    /// Encrypt `plaintext` under a random 96-bit IV and return a tagged COSE_Encrypt0 message.
    #[pyo3(signature = (plaintext, key, /, *, associated_data = b"".as_slice(), kid = None))]
    fn encrypt0<'py>(
        &self,
        py: Python<'py>,
        plaintext: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
        kid: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = self.key(key)?;
        let mut iv = vec![0; 12];
        getrandom::fill(&mut iv).map_err(|error| PyOSError::new_err(error.to_string()))?;
        let mut header = unprotected(kid);
        header.iv = iv.clone();
        let message = py.detach(|| {
            CoseEncrypt0Builder::new()
                .protected(protected(self.alg()))
                .unprotected(header)
                .try_create_ciphertext(plaintext, associated_data, |data, aad| {
                    self.seal(key, &iv, aad, data)
                })
        })?;
        Ok(PyBytes::new(
            py,
            &message.build().to_tagged_vec().map_err(malformed)?,
        ))
    }

    /// Decrypt a COSE_Encrypt0 message; raises `InvalidTag` if it does not authenticate.
    #[pyo3(signature = (message, key, /, *, associated_data = b"".as_slice()))]
    fn decrypt0<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        key: &Bound<'_, PyAny>,
        associated_data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let key = self.key(key)?;
        let message: CoseEncrypt0 = parse(message)?;
        check_alg(&message.protected, &message.unprotected, self.alg())?;
        if !message.unprotected.partial_iv.is_empty()
            || !message.protected.header.partial_iv.is_empty()
        {
            return Err(InvalidTag::new_err("partial IVs are not supported"));
        }
        let iv = match (
            message.protected.header.iv.is_empty(),
            message.unprotected.iv.is_empty(),
        ) {
            (true, false) => &message.unprotected.iv,
            (false, true) => &message.protected.header.iv,
            _ => return Err(InvalidTag::new_err("COSE_Encrypt0 needs exactly one IV")),
        };
        if iv.len() != 12 {
            return Err(InvalidTag::new_err("the IV must be 12 bytes"));
        }
        let plaintext = py
            .detach(|| {
                message.decrypt_ciphertext(
                    associated_data,
                    || InvalidTag::new_err("detached ciphertexts are not supported"),
                    |data, aad| self.open(key, iv, aad, data).map(|plain| plain.to_vec()),
                )
            })
            .map(Zeroizing::new)?;
        Ok(PyBytes::new(py, &plaintext))
    }
}

/// COSE_Key (RFC 9052 §7, RFC 9053 §7) for the key types oxcrypto implements.
#[pyclass(name = "COSE_KEY", module = "oxcrypto.cose.key", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CoseKeyType {
    #[pyo3(name = "SYMMETRIC")]
    Symmetric,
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

const AKP_ALGORITHMS: [(iana::Algorithm, &str); 3] = [
    (iana::Algorithm::ML_DSA_44, "ML-DSA-44"),
    (iana::Algorithm::ML_DSA_65, "ML-DSA-65"),
    (iana::Algorithm::ML_DSA_87, "ML-DSA-87"),
];

const CURVES: [(i64, &str); 7] = [
    (1, "P-256"),
    (2, "P-384"),
    (3, "P-521"),
    (4, "X25519"),
    (5, "X448"),
    (6, "Ed25519"),
    (7, "Ed448"),
];

enum Item<'a> {
    Int(i64),
    Bytes(&'a [u8]),
}

/// A borrowed COSE_Key map, so private members are encoded without unwiped copies.
struct KeyMap<'a>(Vec<(i64, Item<'a>)>);

impl Serialize for KeyMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (label, item) in &self.0 {
            match item {
                Item::Int(value) => map.serialize_entry(label, value)?,
                Item::Bytes(value) => map.serialize_entry(label, &Bytes(value))?,
            }
        }
        map.end()
    }
}

struct Bytes<'a>(&'a [u8]);

impl Serialize for Bytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

struct SecretCoseKey(CoseKey);

impl Drop for SecretCoseKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        fn wipe(value: &mut Value) {
            match value {
                Value::Bytes(bytes) => bytes.zeroize(),
                Value::Text(text) => text.zeroize(),
                Value::Array(values) => values.iter_mut().for_each(wipe),
                Value::Map(entries) => entries.iter_mut().for_each(|(key, value)| {
                    wipe(key);
                    wipe(value);
                }),
                Value::Tag(_, value) => wipe(value),
                _ => {}
            }
        }
        self.0.params.iter_mut().for_each(|(_, value)| wipe(value));
    }
}

impl CoseKeyType {
    fn jwk(self) -> Jwk {
        match self {
            Self::Symmetric => Jwk::Oct,
            Self::Ecdsa => Jwk::Ecdsa,
            Self::Ecdh => Jwk::Ecdh,
            Self::Ed25519 => Jwk::Ed25519,
            Self::Ed448 => Jwk::Ed448,
            Self::X25519 => Jwk::X25519,
            Self::X448 => Jwk::X448,
            Self::MlDsa => Jwk::MlDsa,
        }
    }

    fn kty(self) -> iana::KeyType {
        match self {
            Self::Symmetric => iana::KeyType::Symmetric,
            Self::Ecdsa | Self::Ecdh => iana::KeyType::EC2,
            Self::MlDsa => iana::KeyType::AKP,
            _ => iana::KeyType::OKP,
        }
    }

    /// Translate COSE_Key labels to the equivalent JWK so one loader validates both.
    fn to_jwk(self, data: &[u8]) -> PyResult<Zeroizing<String>> {
        let key = SecretCoseKey(CoseKey::from_slice(data).map_err(malformed)?);
        let key = &key.0;
        if key.kty != KeyType::Assigned(self.kty()) {
            return Err(PyValueError::new_err(format!(
                "COSE_Key kty {:?} is not {:?}",
                key.kty,
                self.kty()
            )));
        }
        let mut json = Zeroizing::new(String::from("{"));
        let kty = match self.kty() {
            iana::KeyType::Symmetric => "oct",
            iana::KeyType::EC2 => "EC",
            iana::KeyType::AKP => "AKP",
            _ => "OKP",
        };
        write!(json, r#""kty":"{kty}""#).expect("writing to a String");
        if self == Self::MlDsa {
            let (_, alg) = AKP_ALGORITHMS
                .iter()
                .find(|(alg, _)| key.alg == Some(RegisteredLabelWithPrivate::Assigned(*alg)))
                .ok_or_else(|| PyValueError::new_err("unsupported COSE_Key alg"))?;
            write!(json, r#","alg":"{alg}""#).expect("writing to a String");
        }
        for (label, value) in &key.params {
            let (Label::Int(label), value) = (label, value) else {
                continue;
            };
            let name = match (self.kty(), *label) {
                (iana::KeyType::Symmetric, -1) => "k",
                (iana::KeyType::Symmetric, _) => continue,
                (iana::KeyType::AKP, -1) => "pub",
                (iana::KeyType::AKP, -2) => "priv",
                (iana::KeyType::AKP, _) => continue,
                (_, -1) => {
                    let crv = value.as_integer().and_then(|crv| i64::try_from(crv).ok());
                    let crv = CURVES.iter().find(|(id, _)| Some(*id) == crv);
                    let (_, crv) =
                        crv.ok_or_else(|| PyValueError::new_err("unsupported COSE_Key curve"))?;
                    write!(json, r#","crv":"{crv}""#).expect("writing to a String");
                    continue;
                }
                (_, -2) => "x",
                (iana::KeyType::EC2, -3) => "y",
                (_, -4) => "d",
                _ => continue,
            };
            let Value::Bytes(bytes) = value else {
                return Err(PyValueError::new_err(format!(
                    "COSE_Key parameter {label} must be a byte string"
                )));
            };
            write!(
                json,
                r#","{name}":"{}""#,
                Zeroizing::new(b64(bytes)).as_str()
            )
            .expect("writing to a String");
        }
        json.push('}');
        Ok(json)
    }

    fn load(self, py: Python<'_>, data: &[u8], private: bool) -> PyResult<Py<PyAny>> {
        self.jwk()
            .load_with_coordinates(py, &self.to_jwk(data)?, private, true)
    }
}

#[pymethods]
impl CoseKeyType {
    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyGenericAlias>> {
        PyGenericAlias::new(cls.py(), cls.as_any(), key)
    }

    /// Load a private key (or a symmetric key as `bytes`) from a CBOR COSE_Key.
    #[pyo3(signature = (data, /))]
    fn load_private(&self, py: Python<'_>, data: &[u8]) -> PyResult<Py<PyAny>> {
        self.load(py, data, true)
    }

    /// Load a `SYMMETRIC` key into a Rust-owned buffer.
    #[pyo3(signature = (data, /))]
    fn load_secret(&self, data: &[u8]) -> PyResult<SecretBytes> {
        self.jwk().secret(&self.to_jwk(data)?)
    }

    /// Load a public key from a CBOR COSE_Key; private members are ignored.
    #[pyo3(signature = (data, /))]
    fn load_public(&self, py: Python<'_>, data: &[u8]) -> PyResult<Py<PyAny>> {
        self.load(py, data, false)
    }

    /// Serialize a key (or symmetric `bytes` or `SecretBytes`) as a CBOR COSE_Key.
    #[pyo3(signature = (key, /))]
    fn dump<'py>(&self, py: Python<'py>, key: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
        let fields = self.jwk().fields(key)?;
        let decode = |value: &Option<String>| value.as_deref().map(crate::jose::unb64).transpose();
        let (x, y) = (
            decode(&fields.x)?.map(Zeroizing::new),
            decode(&fields.y)?.map(Zeroizing::new),
        );
        let secret = |value: &Option<Zeroizing<String>>| {
            value.as_ref().map(|text| unb64_secret(text)).transpose()
        };
        let (k, d) = (secret(&fields.k)?, secret(&fields.d)?);
        let mut map = vec![(1, Item::Int(self.kty() as i64))];
        if let Some(crv) = &fields.crv {
            let (id, _) = CURVES
                .iter()
                .find(|(_, name)| name == crv)
                .ok_or_else(|| PyValueError::new_err("unsupported curve"))?;
            map.push((-1, Item::Int(*id)));
        }
        if let Some(alg) = &fields.alg {
            let (alg, _) = AKP_ALGORITHMS
                .iter()
                .find(|(_, name)| name == alg)
                .ok_or_else(|| PyValueError::new_err("unsupported alg"))?;
            map.push((3, Item::Int(*alg as i64)));
        }
        let public = decode(&fields.public)?.map(Zeroizing::new);
        let private = secret(&fields.private)?;
        for (label, value) in [
            (-1, &k),
            (-1, &public),
            (-2, &private),
            (-2, &x),
            (-3, &y),
            (-4, &d),
        ] {
            if let Some(value) = value {
                map.push((label, Item::Bytes(value)));
            }
        }
        // Reserve up front so the encoder never reallocates and leaves unwiped copies behind.
        let mut output = Zeroizing::new(Vec::with_capacity(8192));
        coset::cbor::ser::into_writer(&KeyMap(map), &mut *output).map_err(malformed)?;
        Ok(PyBytes::new(py, &output))
    }
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let family = PyModule::new(module.py(), "cose")?;
    family.add_class::<CoseSignAlg>()?;
    family.add_class::<CoseMacAlg>()?;
    family.add_class::<CoseEncAlg>()?;
    family.add_class::<CoseKeyType>()?;
    family.add_function(wrap_pyfunction!(sign, &family)?)?;
    module.add_submodule(&family)
}

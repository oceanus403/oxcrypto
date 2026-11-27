use aead::{AeadInOut, KeyInit, Nonce, Tag};
use aes_kw::{KwAes128, KwAes192, KwAes256};
use cipher::block_padding::Pkcs7;
use cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use getrandom::SysRng;
use pyo3::exceptions::{PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use rsa::{Oaep, Pkcs1v15Encrypt};
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::jwk::Jwk;
use super::sig::Hash;
use super::{b64, check_alg, header_map, invalid_token, parse_header, unb64};
use crate::errors::InvalidTag;
use crate::exchange::ecdh::{EcdhPrivateKey, EcdhPublicKey};
use crate::exchange::{x448, x25519};
use crate::signature::rsa::{RsaPrivateKey, RsaPublicKey};

const PBES2_DEFAULT_ITERATIONS: u64 = 600_000;
const PBES2_MAX_ITERATIONS: u64 = 1_000_000;
const PBES2_MIN_ITERATIONS: u64 = 1_000;

fn random(size: usize) -> PyResult<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(vec![0; size]);
    getrandom::fill(&mut data).map_err(|error| PyOSError::new_err(error.to_string()))?;
    Ok(data)
}

fn failed() -> PyErr {
    InvalidTag::new_err("ciphertext did not authenticate")
}

fn key_bytes<'a>(alg: &str, key: &'a Bound<'_, PyAny>, size: Option<usize>) -> PyResult<&'a [u8]> {
    let key = key
        .cast::<PyBytes>()
        .map_err(|_| PyTypeError::new_err(format!("{alg} requires a bytes key")))?
        .as_bytes();
    match size {
        Some(size) if key.len() != size => Err(PyValueError::new_err(format!(
            "{alg} keys are {size} bytes"
        ))),
        _ => Ok(key),
    }
}

pub(crate) fn gcm_seal<A: AeadInOut + KeyInit>(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &[u8],
) -> PyResult<(Vec<u8>, Vec<u8>)> {
    let cipher =
        A::new_from_slice(key).map_err(|_| PyValueError::new_err("invalid AES-GCM key length"))?;
    let nonce =
        Nonce::<A>::try_from(iv).map_err(|_| PyValueError::new_err("invalid AES-GCM IV length"))?;
    let mut buffer = data.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, buffer.as_mut_slice().into())
        .map_err(|_| PyValueError::new_err("plaintext too long"))?;
    Ok((buffer, tag.to_vec()))
}

pub(crate) fn gcm_open<A: AeadInOut + KeyInit>(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &[u8],
    tag: &[u8],
) -> PyResult<Zeroizing<Vec<u8>>> {
    let cipher =
        A::new_from_slice(key).map_err(|_| PyValueError::new_err("invalid AES-GCM key length"))?;
    let nonce = Nonce::<A>::try_from(iv).map_err(|_| failed())?;
    let tag = Tag::<A>::try_from(tag).map_err(|_| failed())?;
    let mut buffer = Zeroizing::new(data.to_vec());
    cipher
        .decrypt_inout_detached(&nonce, aad, buffer.as_mut_slice().into(), &tag)
        .map_err(|_| failed())?;
    Ok(buffer)
}

type Aes192Gcm = aes_gcm::AesGcm<aes::Aes192, aead::consts::U12>;

fn gcm_seal_sized(key: &[u8], iv: &[u8], aad: &[u8], data: &[u8]) -> PyResult<(Vec<u8>, Vec<u8>)> {
    match key.len() {
        16 => gcm_seal::<aes_gcm::Aes128Gcm>(key, iv, aad, data),
        24 => gcm_seal::<Aes192Gcm>(key, iv, aad, data),
        _ => gcm_seal::<aes_gcm::Aes256Gcm>(key, iv, aad, data),
    }
}

fn gcm_open_sized(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &[u8],
    tag: &[u8],
) -> PyResult<Zeroizing<Vec<u8>>> {
    match key.len() {
        16 => gcm_open::<aes_gcm::Aes128Gcm>(key, iv, aad, data, tag),
        24 => gcm_open::<Aes192Gcm>(key, iv, aad, data, tag),
        _ => gcm_open::<aes_gcm::Aes256Gcm>(key, iv, aad, data, tag),
    }
}

fn cbc_encrypt<C: cipher::BlockCipherEncrypt + KeyInit>(
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut buffer = vec![0; (data.len() / 16 + 1) * 16];
    buffer[..data.len()].copy_from_slice(data);
    let encryptor =
        cbc::Encryptor::<C>::new_from_slices(key, iv).expect("key and IV sizes are fixed");
    encryptor
        .encrypt_padded::<Pkcs7>(&mut buffer, data.len())
        .expect("buffer has room for padding");
    buffer
}

fn cbc_decrypt<C: cipher::BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> PyResult<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(data.to_vec());
    let decryptor = cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| failed())?;
    let size = decryptor
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map_err(|_| failed())?
        .len();
    buffer.truncate(size);
    Ok(buffer)
}

fn kw_wrap(kek: &[u8], key: &[u8]) -> Vec<u8> {
    let mut output = vec![0; key.len() + 8];
    match kek.len() {
        16 => KwAes128::new_from_slice(kek)
            .expect("sized")
            .wrap_key(key, &mut output)
            .map(drop),
        24 => KwAes192::new_from_slice(kek)
            .expect("sized")
            .wrap_key(key, &mut output)
            .map(drop),
        _ => KwAes256::new_from_slice(kek)
            .expect("sized")
            .wrap_key(key, &mut output)
            .map(drop),
    }
    .expect("content keys are a multiple of 8 bytes");
    output
}

fn kw_unwrap(kek: &[u8], wrapped: &[u8]) -> PyResult<Zeroizing<Vec<u8>>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(failed());
    }
    let mut output = Zeroizing::new(vec![0; wrapped.len() - 8]);
    match kek.len() {
        16 => KwAes128::new_from_slice(kek)
            .expect("sized")
            .unwrap_key(wrapped, &mut output)
            .map(drop),
        24 => KwAes192::new_from_slice(kek)
            .expect("sized")
            .unwrap_key(wrapped, &mut output)
            .map(drop),
        _ => KwAes256::new_from_slice(kek)
            .expect("sized")
            .unwrap_key(wrapped, &mut output)
            .map(drop),
    }
    .map_err(|_| failed())?;
    Ok(output)
}

/// JWE content encryption algorithms (RFC 7518 §5).
#[pyclass(name = "JWE_ENC", module = "oxcrypto.jose.jwe", frozen, eq)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Enc {
    #[pyo3(name = "A128CBC_HS256")]
    A128CbcHs256,
    #[pyo3(name = "A192CBC_HS384")]
    A192CbcHs384,
    #[pyo3(name = "A256CBC_HS512")]
    A256CbcHs512,
    #[pyo3(name = "A128GCM")]
    A128Gcm,
    #[pyo3(name = "A192GCM")]
    A192Gcm,
    #[pyo3(name = "A256GCM")]
    A256Gcm,
}

impl Enc {
    fn name(self) -> &'static str {
        match self {
            Self::A128CbcHs256 => "A128CBC-HS256",
            Self::A192CbcHs384 => "A192CBC-HS384",
            Self::A256CbcHs512 => "A256CBC-HS512",
            Self::A128Gcm => "A128GCM",
            Self::A192Gcm => "A192GCM",
            Self::A256Gcm => "A256GCM",
        }
    }

    fn key_size(self) -> usize {
        match self {
            Self::A128CbcHs256 => 32,
            Self::A192CbcHs384 => 48,
            Self::A256CbcHs512 => 64,
            Self::A128Gcm => 16,
            Self::A192Gcm => 24,
            Self::A256Gcm => 32,
        }
    }

    fn hmac(self) -> Option<Hash> {
        match self {
            Self::A128CbcHs256 => Some(Hash::Sha256),
            Self::A192CbcHs384 => Some(Hash::Sha384),
            Self::A256CbcHs512 => Some(Hash::Sha512),
            _ => None,
        }
    }

    /// RFC 7518 §5.2.2.1: the MAC covers AAD || IV || ciphertext || AAD bit length.
    fn cbc_tag(hash: Hash, mac_key: &[u8], aad: &[u8], iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let mut input = [aad, iv, ciphertext].concat();
        input.extend(((aad.len() as u64) * 8).to_be_bytes());
        hash.hmac(mac_key, &input)[..mac_key.len()].to_vec()
    }

    fn seal(
        self,
        cek: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        match self.hmac() {
            Some(hash) => {
                let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
                let iv = random(16)?;
                let ciphertext = match enc_key.len() {
                    16 => cbc_encrypt::<aes::Aes128>(enc_key, &iv, plaintext),
                    24 => cbc_encrypt::<aes::Aes192>(enc_key, &iv, plaintext),
                    _ => cbc_encrypt::<aes::Aes256>(enc_key, &iv, plaintext),
                };
                let tag = Self::cbc_tag(hash, mac_key, aad, &iv, &ciphertext);
                Ok((iv.to_vec(), ciphertext, tag))
            }
            None => {
                let iv = random(12)?;
                let (ciphertext, tag) = gcm_seal_sized(cek, &iv, aad, plaintext)?;
                Ok((iv.to_vec(), ciphertext, tag))
            }
        }
    }

    fn open(
        self,
        cek: &[u8],
        aad: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> PyResult<Zeroizing<Vec<u8>>> {
        if cek.len() != self.key_size() {
            return Err(failed());
        }
        match self.hmac() {
            Some(hash) => {
                let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
                let expected = Self::cbc_tag(hash, mac_key, aad, iv, ciphertext);
                if iv.len() != 16 || !bool::from(expected.ct_eq(tag)) {
                    return Err(failed());
                }
                match enc_key.len() {
                    16 => cbc_decrypt::<aes::Aes128>(enc_key, iv, ciphertext),
                    24 => cbc_decrypt::<aes::Aes192>(enc_key, iv, ciphertext),
                    _ => cbc_decrypt::<aes::Aes256>(enc_key, iv, ciphertext),
                }
            }
            None => gcm_open_sized(cek, iv, aad, ciphertext, tag),
        }
    }
}

macro_rules! jwe_algorithms {
    ($($variant:ident = $name:literal, $alg:literal;)+) => {
        /// JWE key management algorithms (RFC 7518 §4 and RFC 8037 §3.2), compact serialization.
        #[pyclass(name = "JWE", module = "oxcrypto.jose.jwe", frozen, eq)]
        #[derive(Clone, Copy, PartialEq)]
        pub(crate) enum Jwe {
            $(#[pyo3(name = $name)] $variant),+
        }

        impl Jwe {
            fn alg(self) -> &'static str {
                match self {
                    $(Self::$variant => $alg),+
                }
            }
        }
    };
}

jwe_algorithms! {
    Rsa1_5 = "RSA1_5", "RSA1_5";
    RsaOaep = "RSA_OAEP", "RSA-OAEP";
    RsaOaep256 = "RSA_OAEP_256", "RSA-OAEP-256";
    A128Kw = "A128KW", "A128KW";
    A192Kw = "A192KW", "A192KW";
    A256Kw = "A256KW", "A256KW";
    Dir = "DIR", "dir";
    EcdhEs = "ECDH_ES", "ECDH-ES";
    EcdhEsA128Kw = "ECDH_ES_A128KW", "ECDH-ES+A128KW";
    EcdhEsA192Kw = "ECDH_ES_A192KW", "ECDH-ES+A192KW";
    EcdhEsA256Kw = "ECDH_ES_A256KW", "ECDH-ES+A256KW";
    A128GcmKw = "A128GCMKW", "A128GCMKW";
    A192GcmKw = "A192GCMKW", "A192GCMKW";
    A256GcmKw = "A256GCMKW", "A256GCMKW";
    Pbes2Hs256A128Kw = "PBES2_HS256_A128KW", "PBES2-HS256+A128KW";
    Pbes2Hs384A192Kw = "PBES2_HS384_A192KW", "PBES2-HS384+A192KW";
    Pbes2Hs512A256Kw = "PBES2_HS512_A256KW", "PBES2-HS512+A256KW";
}

/// RFC 7518 §4.6.2 Concat KDF (NIST SP 800-56A one-step KDF with SHA-256).
fn concat_kdf(
    shared: &[u8],
    algorithm: &str,
    size: usize,
    header: &Map<String, Value>,
) -> PyResult<Zeroizing<Vec<u8>>> {
    let party = |name: &str| -> PyResult<Vec<u8>> {
        match header.get(name) {
            None => Ok(Vec::new()),
            Some(Value::String(value)) => unb64(value),
            Some(_) => Err(PyValueError::new_err(format!(
                "{name} must be a base64url string"
            ))),
        }
    };
    let mut info = Vec::new();
    for field in [algorithm.as_bytes().to_vec(), party("apu")?, party("apv")?] {
        info.extend((field.len() as u32).to_be_bytes());
        info.extend(field);
    }
    info.extend(((size * 8) as u32).to_be_bytes());
    let mut output = Zeroizing::new(vec![0; size]);
    one_step_kdf::derive_key_into::<Sha256>(shared, &info, &mut output)
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(output)
}

enum Agreement {
    Ecdh(EcdhPrivateKey),
    X25519(x25519::PrivateKey),
    X448(x448::PrivateKey),
}

/// Generate an ephemeral key on the recipient's curve; return the shared secret and `epk`.
fn ecdh_encrypt(py: Python<'_>, key: &Bound<'_, PyAny>) -> PyResult<(Zeroizing<Vec<u8>>, Value)> {
    let wrong = || {
        PyTypeError::new_err("ECDH-ES requires an ECDHPublicKey, X25519PublicKey or X448PublicKey")
    };
    let (shared, ephemeral) = if let Ok(peer) = key.cast::<EcdhPublicKey>() {
        let ephemeral = peer.get().0.curve().generate();
        (
            ephemeral.0.exchange(&peer.get().0)?,
            Agreement::Ecdh(ephemeral),
        )
    } else if let Ok(peer) = key.cast::<x25519::PublicKey>() {
        let ephemeral = x25519::Variant::X25519.generate()?;
        (
            Zeroizing::new(ephemeral.shared(peer.get())?.as_bytes().to_vec()),
            Agreement::X25519(ephemeral),
        )
    } else if let Ok(peer) = key.cast::<x448::PublicKey>() {
        let ephemeral = x448::Variant::X448.generate()?;
        (
            Zeroizing::new(ephemeral.shared(peer.get())?.to_vec()),
            Agreement::X448(ephemeral),
        )
    } else {
        return Err(wrong());
    };
    let (jwk, public) = match ephemeral {
        Agreement::Ecdh(key) => (Jwk::Ecdh, Py::new(py, key)?.into_any()),
        Agreement::X25519(key) => (Jwk::X25519, Py::new(py, key.public_key())?.into_any()),
        Agreement::X448(key) => (Jwk::X448, Py::new(py, key.public_key())?.into_any()),
    };
    let mut fields = jwk.fields(public.bind(py))?;
    if jwk == Jwk::Ecdh {
        fields = Jwk::Ecdh.fields(public.bind(py).call_method0("public_key")?.as_any())?;
    }
    let epk =
        serde_json::to_value(&fields).map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok((shared, epk))
}

fn ecdh_decrypt(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    header: &Map<String, Value>,
) -> PyResult<Zeroizing<Vec<u8>>> {
    let epk = header
        .get("epk")
        .ok_or_else(|| InvalidTag::new_err("JWE header has no epk"))?;
    let epk = epk.to_string();
    let peer_error = |error| invalid_token(py, error);
    if let Ok(private) = key.cast::<EcdhPrivateKey>() {
        let peer = Jwk::Ecdh.load(py, &epk, false).map_err(peer_error)?;
        let peer = peer.bind(py).cast::<EcdhPublicKey>()?.get();
        private.get().0.exchange(&peer.0).map_err(peer_error)
    } else if let Ok(private) = key.cast::<x25519::PrivateKey>() {
        let peer = Jwk::X25519.load(py, &epk, false).map_err(peer_error)?;
        Ok(Zeroizing::new(
            private
                .get()
                .shared(peer.bind(py).cast::<x25519::PublicKey>()?.get())
                .map_err(peer_error)?
                .as_bytes()
                .to_vec(),
        ))
    } else if let Ok(private) = key.cast::<x448::PrivateKey>() {
        let peer = Jwk::X448.load(py, &epk, false).map_err(peer_error)?;
        Ok(Zeroizing::new(
            private
                .get()
                .shared(peer.bind(py).cast::<x448::PublicKey>()?.get())
                .map_err(peer_error)?
                .to_vec(),
        ))
    } else {
        Err(PyTypeError::new_err(
            "ECDH-ES requires an ECDHPrivateKey, X25519PrivateKey or X448PrivateKey",
        ))
    }
}

impl Jwe {
    fn kw_size(self) -> usize {
        match self {
            Self::A128Kw | Self::EcdhEsA128Kw | Self::A128GcmKw | Self::Pbes2Hs256A128Kw => 16,
            Self::A192Kw | Self::EcdhEsA192Kw | Self::A192GcmKw | Self::Pbes2Hs384A192Kw => 24,
            _ => 32,
        }
    }

    fn pbes2_key(
        self,
        py: Python<'_>,
        password: &[u8],
        salt: &[u8],
        iterations: u64,
    ) -> PyResult<Zeroizing<Vec<u8>>> {
        if !(PBES2_MIN_ITERATIONS..=PBES2_MAX_ITERATIONS).contains(&iterations) {
            return Err(PyValueError::new_err(format!(
                "p2c must be between {PBES2_MIN_ITERATIONS} and {PBES2_MAX_ITERATIONS}"
            )));
        }
        if salt.len() < 8 {
            return Err(PyValueError::new_err("p2s must be at least 8 bytes"));
        }
        let salt = [self.alg().as_bytes(), &[0], salt].concat();
        let mut output = Zeroizing::new(vec![0; self.kw_size()]);
        let rounds = iterations as u32;
        py.detach(|| match self {
            Self::Pbes2Hs256A128Kw => {
                pbkdf2::pbkdf2_hmac::<Sha256>(password, &salt, rounds, &mut output)
            }
            Self::Pbes2Hs384A192Kw => {
                pbkdf2::pbkdf2_hmac::<Sha384>(password, &salt, rounds, &mut output)
            }
            _ => pbkdf2::pbkdf2_hmac::<Sha512>(password, &salt, rounds, &mut output),
        });
        Ok(output)
    }

    /// Produce the content key, the encrypted key and the header parameters the algorithm adds.
    fn wrap(
        self,
        py: Python<'_>,
        key: &Bound<'_, PyAny>,
        enc: Enc,
        header: &mut Map<String, Value>,
    ) -> PyResult<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        let alg = self.alg();
        match self {
            Self::Dir => Ok((
                Zeroizing::new(key_bytes(alg, key, Some(enc.key_size()))?.to_vec()),
                Vec::new(),
            )),
            Self::EcdhEs => {
                let (shared, epk) = ecdh_encrypt(py, key)?;
                header.insert("epk".into(), epk);
                Ok((
                    concat_kdf(&shared, enc.name(), enc.key_size(), header)?,
                    Vec::new(),
                ))
            }
            _ => {
                let cek = random(enc.key_size())?;
                let wrapped = match self {
                    Self::Rsa1_5 | Self::RsaOaep | Self::RsaOaep256 => {
                        let key = key
                            .cast::<RsaPublicKey>()
                            .map_err(|_| {
                                PyTypeError::new_err(format!("{alg} requires an RSAPublicKey"))
                            })?
                            .get();
                        if rsa::traits::PublicKeyParts::n(&key.0).bit_width() < 2048 {
                            return Err(PyValueError::new_err(format!(
                                "{alg} requires an RSA key of at least 2048 bits"
                            )));
                        }
                        py.detach(|| match self {
                            Self::Rsa1_5 => key.0.encrypt(&mut SysRng, Pkcs1v15Encrypt, &cek),
                            Self::RsaOaep => key.0.encrypt(&mut SysRng, Oaep::<Sha1>::new(), &cek),
                            _ => key.0.encrypt(&mut SysRng, Oaep::<Sha256>::new(), &cek),
                        })
                        .map_err(|error| PyValueError::new_err(error.to_string()))?
                    }
                    Self::A128Kw | Self::A192Kw | Self::A256Kw => {
                        kw_wrap(key_bytes(alg, key, Some(self.kw_size()))?, &cek)
                    }
                    Self::A128GcmKw | Self::A192GcmKw | Self::A256GcmKw => {
                        let iv = random(12)?;
                        let (wrapped, tag) = gcm_seal_sized(
                            key_bytes(alg, key, Some(self.kw_size()))?,
                            &iv,
                            b"",
                            &cek,
                        )?;
                        header.insert("iv".into(), b64(&iv).into());
                        header.insert("tag".into(), b64(&tag).into());
                        wrapped
                    }
                    Self::Pbes2Hs256A128Kw | Self::Pbes2Hs384A192Kw | Self::Pbes2Hs512A256Kw => {
                        let iterations = match header.get("p2c") {
                            None => PBES2_DEFAULT_ITERATIONS,
                            Some(value) => value.as_u64().ok_or_else(|| {
                                PyValueError::new_err("p2c must be a positive integer")
                            })?,
                        };
                        let salt = random(16)?;
                        let kek =
                            self.pbes2_key(py, key_bytes(alg, key, None)?, &salt, iterations)?;
                        header.insert("p2s".into(), b64(&salt).into());
                        header.insert("p2c".into(), iterations.into());
                        kw_wrap(&kek, &cek)
                    }
                    _ => {
                        let (shared, epk) = ecdh_encrypt(py, key)?;
                        header.insert("epk".into(), epk);
                        kw_wrap(&concat_kdf(&shared, alg, self.kw_size(), header)?, &cek)
                    }
                };
                Ok((cek, wrapped))
            }
        }
    }

    fn unwrap(
        self,
        py: Python<'_>,
        key: &Bound<'_, PyAny>,
        enc: Enc,
        header: &Map<String, Value>,
        wrapped: &[u8],
    ) -> PyResult<Zeroizing<Vec<u8>>> {
        let alg = self.alg();
        let empty = || -> PyResult<()> {
            if wrapped.is_empty() {
                Ok(())
            } else {
                Err(InvalidTag::new_err(format!(
                    "{alg} uses an empty encrypted key"
                )))
            }
        };
        let text = |name: &str| -> PyResult<Vec<u8>> {
            match header.get(name) {
                Some(Value::String(value)) => {
                    unb64(value).map_err(|error| invalid_token(py, error))
                }
                _ => Err(InvalidTag::new_err(format!("JWE header needs {name}"))),
            }
        };
        match self {
            Self::Dir => {
                empty()?;
                Ok(Zeroizing::new(
                    key_bytes(alg, key, Some(enc.key_size()))?.to_vec(),
                ))
            }
            Self::EcdhEs => {
                empty()?;
                concat_kdf(
                    &ecdh_decrypt(py, key, header)?,
                    enc.name(),
                    enc.key_size(),
                    header,
                )
                .map_err(|error| invalid_token(py, error))
            }
            Self::Rsa1_5 | Self::RsaOaep | Self::RsaOaep256 => {
                let key = key
                    .cast::<RsaPrivateKey>()
                    .map_err(|_| PyTypeError::new_err(format!("{alg} requires an RSAPrivateKey")))?
                    .get();
                if rsa::traits::PublicKeyParts::n(&key.0).bit_width() < 2048 {
                    return Err(PyValueError::new_err(format!(
                        "{alg} requires an RSA key of at least 2048 bits"
                    )));
                }
                let fallback = matches!(self, Self::Rsa1_5)
                    .then(|| random(enc.key_size()))
                    .transpose()?;
                let result = py.detach(|| match self {
                    Self::Rsa1_5 => key.0.decrypt(Pkcs1v15Encrypt, wrapped),
                    Self::RsaOaep => key.0.decrypt(Oaep::<Sha1>::new(), wrapped),
                    _ => key.0.decrypt(Oaep::<Sha256>::new(), wrapped),
                });
                match (self, result.map(Zeroizing::new)) {
                    (_, Ok(cek)) if cek.len() == enc.key_size() => Ok(cek),
                    // RFC 7516 §11.5: continue with a random key so padding failures look like tag failures.
                    _ => fallback.ok_or_else(failed),
                }
            }
            Self::A128Kw | Self::A192Kw | Self::A256Kw => {
                kw_unwrap(key_bytes(alg, key, Some(self.kw_size()))?, wrapped)
            }
            Self::A128GcmKw | Self::A192GcmKw | Self::A256GcmKw => {
                let kek = key_bytes(alg, key, Some(self.kw_size()))?;
                gcm_open_sized(kek, &text("iv")?, b"", wrapped, &text("tag")?)
            }
            Self::Pbes2Hs256A128Kw | Self::Pbes2Hs384A192Kw | Self::Pbes2Hs512A256Kw => {
                let password = key_bytes(alg, key, None)?;
                let iterations = header
                    .get("p2c")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| InvalidTag::new_err("JWE header needs an integer p2c"))?;
                kw_unwrap(
                    &self
                        .pbes2_key(py, password, &text("p2s")?, iterations)
                        .map_err(|error| invalid_token(py, error))?,
                    wrapped,
                )
            }
            _ => kw_unwrap(
                &concat_kdf(&ecdh_decrypt(py, key, header)?, alg, self.kw_size(), header)
                    .map_err(|error| invalid_token(py, error))?,
                wrapped,
            ),
        }
    }
}

#[pymethods]
impl Jwe {
    /// The registered `alg` value.
    #[getter]
    fn name(&self) -> &'static str {
        self.alg()
    }

    /// Encrypt `plaintext` to a compact JWE; `header` adds protected header parameters.
    #[pyo3(signature = (plaintext, key, /, *, enc, header = None))]
    fn encrypt(
        &self,
        py: Python<'_>,
        plaintext: &[u8],
        key: &Bound<'_, PyAny>,
        enc: &Bound<'_, Enc>,
        header: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<String> {
        let enc = *enc.get();
        let mut map = header_map(py, header, &["enc", "epk", "iv", "tag", "p2s", "zip"])?;
        if map.contains_key("p2c") && !self.alg().starts_with("PBES2") {
            return Err(PyValueError::new_err("p2c is only valid for PBES2"));
        }
        map.insert("alg".into(), self.alg().into());
        map.insert("enc".into(), enc.name().into());
        let (cek, wrapped) = self.wrap(py, key, enc, &mut map)?;
        let protected =
            b64(&serde_json::to_vec(&map)
                .map_err(|error| PyValueError::new_err(error.to_string()))?);
        let (iv, ciphertext, tag) =
            py.detach(|| enc.seal(&cek, protected.as_bytes(), plaintext))?;
        Ok([
            protected,
            b64(&wrapped),
            b64(&iv),
            b64(&ciphertext),
            b64(&tag),
        ]
        .join("."))
    }

    /// Decrypt a compact JWE; raises `oxcrypto.InvalidTag` if it does not authenticate.
    #[pyo3(signature = (token, key, /, *, enc))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        key: &Bound<'_, PyAny>,
        enc: &Bound<'_, Enc>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let enc = *enc.get();
        let [protected, wrapped, iv, ciphertext, tag] = token.split('.').collect::<Vec<_>>()[..]
        else {
            return Err(InvalidTag::new_err("a compact JWE has five segments"));
        };
        let parse_error = |error| invalid_token(py, error);
        let header = parse_header(protected).map_err(parse_error)?;
        check_alg(&header, "alg", self.alg()).map_err(parse_error)?;
        check_alg(&header, "enc", enc.name()).map_err(parse_error)?;
        if header.contains_key("zip") {
            return Err(InvalidTag::new_err("compressed JWE (zip) is not supported"));
        }
        let decode = |segment| unb64(segment).map_err(parse_error);
        let (wrapped, iv, ciphertext, tag) = (
            decode(wrapped)?,
            decode(iv)?,
            decode(ciphertext)?,
            decode(tag)?,
        );
        let cek = self.unwrap(py, key, enc, &header, &wrapped)?;
        let plaintext =
            py.detach(|| enc.open(&cek, protected.as_bytes(), &iv, &ciphertext, &tag))?;
        Ok(PyBytes::new(py, &plaintext))
    }
}

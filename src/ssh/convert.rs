use ed25519_dalek::SignatureError;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use rsa::traits::PrivateKeyParts;
use rsa::{BoxedUint, Pkcs1v15Sign};
use sha2::{Digest, Sha512};
use ssh_key::private::{
    DsaKeypair, EcdsaKeypair, EcdsaPrivateKey as SshEcdsaPrivate, Ed25519Keypair, KeypairData,
    RsaKeypair, RsaPrivateKey as SshRsaPrivate,
};
use ssh_key::public::{
    DsaPublicKey as SshDsaPublic, EcdsaPublicKey as SshEcdsaPublic, Ed25519PublicKey, KeyData,
    RsaPublicKey as SshRsaPublic,
};
use ssh_key::{Algorithm, HashAlg, Mpint, Signature};
use zeroize::Zeroizing;

use crate::signature::dsa::{self, DsaPrivateKey, DsaPublicKey};
use crate::signature::ecdsa::{EcdsaPrivateKey, EcdsaPublicKey, Public, Secret};
use crate::signature::ed25519::{self, Variant};
use crate::signature::rsa::{self as oxrsa, RsaPrivateKey, RsaPublicKey};

pub(super) fn error(error: ssh_key::Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

fn unsupported(algorithm: &Algorithm) -> PyErr {
    PyValueError::new_err(format!("unsupported SSH key algorithm {algorithm}"))
}

fn ecdsa_curve() -> PyErr {
    PyValueError::new_err("SSH supports ECDSA keys on P-256, P-384 and P-521 only")
}

fn ed25519ph() -> PyErr {
    PyValueError::new_err("SSH uses ED25519 keys, not ED25519PH")
}

fn mismatch() -> PyErr {
    PyValueError::new_err("public key does not match the private key")
}

fn uint(value: &Mpint) -> PyResult<BoxedUint> {
    BoxedUint::try_from(value).map_err(|error| PyValueError::new_err(error.to_string()))
}

/// A borrowed oxcrypto private key that SSH can encode or sign with.
pub(super) enum Private<'a> {
    Ed25519(&'a ed25519_dalek::SigningKey),
    Ecdsa(&'a Secret),
    Rsa(&'a rsa::PrivateKey),
    Dsa(&'a ::dsa::SigningKey),
}

impl<'a> Private<'a> {
    pub(super) fn extract(key: &'a Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(key) = key.cast::<ed25519::PrivateKey>() {
            let key = key.get();
            if key.variant != Variant::Pure {
                return Err(ed25519ph());
            }
            return Ok(Self::Ed25519(&key.key));
        }
        if let Ok(key) = key.cast::<EcdsaPrivateKey>() {
            return Ok(Self::Ecdsa(&key.get().0));
        }
        if let Ok(key) = key.cast::<RsaPrivateKey>() {
            return Ok(Self::Rsa(&key.get().0));
        }
        if let Ok(key) = key.cast::<DsaPrivateKey>() {
            return Ok(Self::Dsa(&key.get().0));
        }
        Err(PyTypeError::new_err(
            "private_key must be an Ed25519, ECDSA, RSA or DSA private key",
        ))
    }

    pub(super) fn keypair(&self) -> PyResult<KeypairData> {
        Ok(match self {
            Self::Ed25519(key) => KeypairData::Ed25519(Ed25519Keypair::from(*key)),
            Self::Ecdsa(secret) => KeypairData::Ecdsa(match secret {
                Secret::P256(key) => EcdsaKeypair::NistP256 {
                    public: key.verifying_key().to_sec1_point(false),
                    private: SshEcdsaPrivate::from(p256::SecretKey::from(key)),
                },
                Secret::P384(key) => EcdsaKeypair::NistP384 {
                    public: key.verifying_key().to_sec1_point(false),
                    private: SshEcdsaPrivate::from(p384::SecretKey::from(key)),
                },
                Secret::P521(key) => EcdsaKeypair::NistP521 {
                    public: key.verifying_key().to_sec1_point(false),
                    private: SshEcdsaPrivate::from(p521::SecretKey::from(key)),
                },
                _ => return Err(ecdsa_curve()),
            }),
            Self::Rsa(key) => KeypairData::Rsa(rsa_keypair(key)?),
            Self::Dsa(key) => KeypairData::Dsa(DsaKeypair::from(*key)),
        })
    }

    pub(super) fn signer(self) -> PyResult<Signer<'a>> {
        let public = match &self {
            Self::Dsa(_) => {
                return Err(PyValueError::new_err(
                    "OpenSSH no longer signs with DSA (ssh-dss) keys",
                ));
            }
            Self::Ed25519(key) => {
                KeyData::Ed25519(Ed25519PublicKey(key.verifying_key().to_bytes()))
            }
            Self::Ecdsa(secret) => KeyData::Ecdsa(match secret {
                Secret::P256(key) => SshEcdsaPublic::from(key.verifying_key()),
                Secret::P384(key) => SshEcdsaPublic::from(key.verifying_key()),
                Secret::P521(key) => SshEcdsaPublic::from(key.verifying_key()),
                _ => return Err(ecdsa_curve()),
            }),
            Self::Rsa(key) => {
                KeyData::Rsa(SshRsaPublic::try_from(key.to_public_key()).map_err(error)?)
            }
        };
        Ok(Signer { key: self, public })
    }
}

/// Encode the RSA private key without `ssh-key`'s conversion, which leaves the CRT
/// coefficient in an unwiped `BoxedUint`.
fn rsa_keypair(key: &rsa::PrivateKey) -> PyResult<RsaKeypair> {
    let [p, q] = key.primes() else {
        return Err(PyValueError::new_err(
            "SSH does not support multi-prime RSA keys",
        ));
    };
    let iqmp = Zeroizing::new(
        Option::<BoxedUint>::from(q.invert_odd_mod(p))
            .ok_or_else(|| PyValueError::new_err("RSA primes are not coprime"))?,
    );
    let private = SshRsaPrivate::new(
        Mpint::from(key.d()),
        Mpint::from(&*iqmp),
        Mpint::from(&**p),
        Mpint::from(&**q),
    )
    .map_err(error)?;
    let public = SshRsaPublic::try_from(key.to_public_key()).map_err(error)?;
    RsaKeypair::new(public, private).map_err(error)
}

/// Signs SSH signatures and certificates with an oxcrypto key: Ed25519, ECDSA with the
/// curve's RFC 5656 hash, and RSA with `rsa-sha2-512`.
pub(super) struct Signer<'a> {
    key: Private<'a>,
    public: KeyData,
}

impl From<&Signer<'_>> for KeyData {
    fn from(signer: &Signer<'_>) -> KeyData {
        signer.public.clone()
    }
}

fn ecdsa_signature<S>(signature: S) -> Result<Signature, SignatureError>
where
    Signature: TryFrom<S>,
{
    Signature::try_from(signature).map_err(|_| SignatureError::new())
}

impl ed25519_dalek::Signer<Signature> for Signer<'_> {
    fn try_sign(&self, message: &[u8]) -> Result<Signature, SignatureError> {
        let (algorithm, data) = match self.key {
            Private::Ed25519(key) => (Algorithm::Ed25519, key.sign(message).to_bytes().to_vec()),
            Private::Ecdsa(Secret::P256(key)) => {
                return ecdsa_signature::<p256::ecdsa::Signature>(key.try_sign(message)?);
            }
            Private::Ecdsa(Secret::P384(key)) => {
                return ecdsa_signature::<p384::ecdsa::Signature>(key.try_sign(message)?);
            }
            Private::Ecdsa(Secret::P521(key)) => {
                return ecdsa_signature::<p521::ecdsa::Signature>(key.try_sign(message)?);
            }
            Private::Rsa(key) => (
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                key.sign(Pkcs1v15Sign::new::<Sha512>(), &Sha512::digest(message))
                    .map_err(|_| SignatureError::new())?,
            ),
            Private::Ecdsa(_) | Private::Dsa(_) => return Err(SignatureError::new()),
        };
        Signature::new(algorithm, data).map_err(|_| SignatureError::new())
    }
}

/// Convert an oxcrypto public key to SSH key data.
pub(super) fn public_data(key: &Bound<'_, PyAny>) -> PyResult<KeyData> {
    if let Ok(key) = key.cast::<ed25519::PublicKey>() {
        let key = key.get();
        if key.variant != Variant::Pure {
            return Err(ed25519ph());
        }
        return Ok(KeyData::Ed25519(Ed25519PublicKey(key.key.to_bytes())));
    }
    if let Ok(key) = key.cast::<EcdsaPublicKey>() {
        return Ok(KeyData::Ecdsa(match &key.get().0 {
            Public::P256(key) => SshEcdsaPublic::from(key),
            Public::P384(key) => SshEcdsaPublic::from(key),
            Public::P521(key) => SshEcdsaPublic::from(key),
            _ => return Err(ecdsa_curve()),
        }));
    }
    if let Ok(key) = key.cast::<RsaPublicKey>() {
        return Ok(KeyData::Rsa(
            SshRsaPublic::try_from(&key.get().0).map_err(error)?,
        ));
    }
    if let Ok(key) = key.cast::<DsaPublicKey>() {
        return Ok(KeyData::Dsa(SshDsaPublic::from(&key.get().0)));
    }
    Err(PyTypeError::new_err(
        "public_key must be an Ed25519, ECDSA, RSA or DSA public key",
    ))
}

fn dsa_public(key: &SshDsaPublic) -> PyResult<::dsa::VerifyingKey> {
    let components =
        ::dsa::Components::from_components(uint(key.p())?, uint(key.q())?, uint(key.g())?)
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
    dsa::widen(&components, &uint(key.y())?)
}

/// Convert SSH key data to an oxcrypto public key object.
pub(super) fn public_object<'py>(py: Python<'py>, key: &KeyData) -> PyResult<Bound<'py, PyAny>> {
    Ok(match key {
        KeyData::Ed25519(key) => {
            Bound::new(py, Variant::Pure.public_key(key.as_ref())?)?.into_any()
        }
        KeyData::Ecdsa(key) => {
            let invalid = |_| PyValueError::new_err("invalid ECDSA public key");
            let public = match key {
                SshEcdsaPublic::NistP256(point) => Public::P256(
                    ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes()).map_err(invalid)?,
                ),
                SshEcdsaPublic::NistP384(point) => Public::P384(
                    ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes()).map_err(invalid)?,
                ),
                SshEcdsaPublic::NistP521(point) => Public::P521(
                    ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes()).map_err(invalid)?,
                ),
            };
            Bound::new(py, EcdsaPublicKey(public))?.into_any()
        }
        KeyData::Rsa(key) => {
            let key = rsa::PublicKey::try_from(key).map_err(error)?;
            Bound::new(py, RsaPublicKey(key))?.into_any()
        }
        KeyData::Dsa(key) => Bound::new(py, DsaPublicKey(dsa_public(key)?))?.into_any(),
        other => return Err(unsupported(&other.algorithm())),
    })
}

/// Convert an SSH key pair to an oxcrypto private key object, checking that the
/// embedded public key matches the private key.
pub(super) fn private_object<'py>(
    py: Python<'py>,
    key: &KeypairData,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match key {
        KeypairData::Ed25519(key) => {
            let key = ed25519_dalek::SigningKey::try_from(key).map_err(|_| mismatch())?;
            Bound::new(
                py,
                ed25519::PrivateKey {
                    variant: Variant::Pure,
                    key,
                },
            )?
            .into_any()
        }
        KeypairData::Ecdsa(key) => {
            let invalid = |_| PyValueError::new_err("invalid ECDSA private key");
            let secret = match key {
                EcdsaKeypair::NistP256 { private, .. } => Secret::P256(
                    ecdsa::SigningKey::from_slice(private.as_slice()).map_err(invalid)?,
                ),
                EcdsaKeypair::NistP384 { private, .. } => Secret::P384(
                    ecdsa::SigningKey::from_slice(private.as_slice()).map_err(invalid)?,
                ),
                EcdsaKeypair::NistP521 { private, .. } => Secret::P521(
                    ecdsa::SigningKey::from_slice(private.as_slice()).map_err(invalid)?,
                ),
            };
            let private = EcdsaPrivateKey(secret);
            let public = match &private.0 {
                Secret::P256(key) => SshEcdsaPublic::from(key.verifying_key()),
                Secret::P384(key) => SshEcdsaPublic::from(key.verifying_key()),
                Secret::P521(key) => SshEcdsaPublic::from(key.verifying_key()),
                _ => unreachable!(),
            };
            if public != SshEcdsaPublic::from(key) {
                return Err(mismatch());
            }
            Bound::new(py, private)?.into_any()
        }
        KeypairData::Rsa(key) => {
            // `from_components` checks that d, p and q match n and e.
            let key = rsa::PrivateKey::from_components(
                uint(key.public().n())?,
                uint(key.public().e())?,
                uint(key.private().d())?,
                vec![uint(key.private().p())?, uint(key.private().q())?],
            )
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
            Bound::new(py, oxrsa::loaded(key)?)?.into_any()
        }
        KeypairData::Dsa(key) => {
            let public = dsa_public(key.public())?;
            let x = uint(key.private().as_mpint())?;
            let key = ::dsa::SigningKey::from_components(public, x)
                .map_err(|error| PyValueError::new_err(error.to_string()))?;
            Bound::new(py, dsa::consistent(key)?)?.into_any()
        }
        other => {
            return Err(match other.algorithm() {
                Ok(algorithm) => unsupported(&algorithm),
                Err(error) => self::error(error),
            });
        }
    })
}

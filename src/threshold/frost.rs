use std::any::Any;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Mutex;

use frost_core::keys::{IdentifierList, KeyPackage, PublicKeyPackage, SecretShare, dkg};
use frost_core::round1::{SigningCommitments, SigningNonces};
use frost_core::round2::SignatureShare;
use frost_core::{Ciphersuite, Error, Identifier, Signature, SigningPackage, VerifyingKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use rand_core06::OsRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

type Object = Box<dyn Any + Send + Sync>;
type Packages<'a> = [(u16, &'a [u8])];
type Secrets = Vec<(u16, Zeroizing<Vec<u8>>)>;

#[pyclass(name = "FROST", module = "oxcrypto.threshold.frost", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Suite {
    #[pyo3(name = "ED25519")]
    Ed25519,
    #[pyo3(name = "ED448")]
    Ed448,
    #[pyo3(name = "RISTRETTO255")]
    Ristretto255,
}

impl Suite {
    fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "FROST.ED25519",
            Self::Ed448 => "FROST.ED448",
            Self::Ristretto255 => "FROST.RISTRETTO255",
        }
    }

    fn ops(self) -> &'static dyn Ops {
        match self {
            Self::Ed25519 => &Frost::<frost_ed25519::Ed25519Sha512>(PhantomData),
            Self::Ed448 => &Frost::<frost_ed448::Ed448Shake256>(PhantomData),
            Self::Ristretto255 => &Frost::<frost_ristretto255::Ristretto255Sha512>(PhantomData),
        }
    }
}

/// Ciphersuite-erased FROST operations; every `Object` holds the type its suite created.
trait Ops: Send + Sync {
    fn dealer(&self, min: u16, max: u16) -> PyResult<(Secrets, Object)>;
    fn load_secret_share(&self, data: &[u8]) -> PyResult<Object>;
    fn load_key_package(&self, data: &[u8]) -> PyResult<Object>;
    fn load_public_key_package(&self, data: &[u8]) -> PyResult<Object>;
    fn key_package_info(&self, key: &Object) -> PyResult<(u16, u16, Vec<u8>)>;
    fn key_package_bytes(&self, key: &Object) -> PyResult<Zeroizing<Vec<u8>>>;
    fn public_key_package_info(&self, key: &Object) -> PyResult<(Vec<u8>, Vec<u8>)>;
    fn dkg_part1(&self, id: u16, min: u16, max: u16) -> PyResult<(Object, Vec<u8>)>;
    fn dkg_part2(&self, secret: Object, round1: &Packages) -> PyResult<(Object, Secrets)>;
    fn dkg_part3(
        &self,
        secret: &Object,
        round1: &Packages,
        round2: &Packages,
    ) -> PyResult<(Object, Object)>;
    fn commit(&self, key: &Object) -> PyResult<(Object, Vec<u8>)>;
    fn signing_package(&self, commitments: &Packages, message: &[u8]) -> PyResult<Vec<u8>>;
    fn sign(&self, nonces: &Object, key: &Object, signing_package: &[u8]) -> PyResult<Vec<u8>>;
    fn aggregate(
        &self,
        key: &Object,
        signing_package: &[u8],
        shares: &Packages,
    ) -> PyResult<Vec<u8>>;
    fn verify(&self, verifying_key: &[u8], signature: &[u8], message: &[u8]) -> PyResult<bool>;
}

struct Frost<C>(PhantomData<C>);

fn error<C: Ciphersuite>(error: Error<C>) -> PyErr {
    PyValueError::new_err(error.to_string())
}

fn get<T: 'static>(object: &Object) -> &T {
    object
        .downcast_ref()
        .expect("object matches its ciphersuite")
}

fn identifier<C: Ciphersuite>(id: u16) -> PyResult<Identifier<C>> {
    Identifier::try_from(id).map_err(|_| PyValueError::new_err("identifiers must be 1 to 65535"))
}

/// Maps a serialized little-endian scalar identifier back to its integer.
fn integer<C: Ciphersuite>(id: &Identifier<C>) -> PyResult<u16> {
    let bytes = id.serialize();
    if bytes[2..].iter().all(|&byte| byte == 0) {
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    } else {
        Err(PyValueError::new_err(
            "identifier is not an integer from 1 to 65535",
        ))
    }
}

fn parse<C: Ciphersuite, T>(
    packages: &Packages,
    deserialize: fn(&[u8]) -> Result<T, Error<C>>,
) -> PyResult<BTreeMap<Identifier<C>, T>> {
    packages
        .iter()
        .map(|&(id, data)| Ok((identifier(id)?, deserialize(data).map_err(error)?)))
        .collect()
}

#[allow(dead_code)]
fn zeroize_on_drop<C: Ciphersuite>() {
    fn check<T: ZeroizeOnDrop>() {}
    check::<KeyPackage<C>>();
    check::<SecretShare<C>>();
    check::<SigningNonces<C>>();
    check::<dkg::round1::SecretPackage<C>>();
    check::<dkg::round2::SecretPackage<C>>();
    check::<dkg::round2::Package<C>>();
}

impl<C: Ciphersuite + Send + Sync + 'static> Ops for Frost<C> {
    fn dealer(&self, min: u16, max: u16) -> PyResult<(Secrets, Object)> {
        let (shares, public) = frost_core::keys::generate_with_dealer::<C, _>(
            max,
            min,
            IdentifierList::Default,
            &mut OsRng,
        )
        .map_err(error)?;
        let shares = shares
            .iter()
            .map(|(id, share)| {
                Ok((
                    integer(id)?,
                    Zeroizing::new(share.serialize().map_err(error)?),
                ))
            })
            .collect::<PyResult<_>>()?;
        Ok((shares, Box::new(public)))
    }

    fn load_secret_share(&self, data: &[u8]) -> PyResult<Object> {
        let share = SecretShare::<C>::deserialize(data).map_err(error)?;
        Ok(Box::new(KeyPackage::try_from(share).map_err(error)?))
    }

    fn load_key_package(&self, data: &[u8]) -> PyResult<Object> {
        Ok(Box::new(KeyPackage::<C>::deserialize(data).map_err(error)?))
    }

    fn load_public_key_package(&self, data: &[u8]) -> PyResult<Object> {
        Ok(Box::new(
            PublicKeyPackage::<C>::deserialize(data).map_err(error)?,
        ))
    }

    fn key_package_info(&self, key: &Object) -> PyResult<(u16, u16, Vec<u8>)> {
        let key = get::<KeyPackage<C>>(key);
        let verifying_key = key.verifying_key().serialize().map_err(error)?;
        Ok((
            integer(key.identifier())?,
            *key.min_signers(),
            verifying_key,
        ))
    }

    fn key_package_bytes(&self, key: &Object) -> PyResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            get::<KeyPackage<C>>(key).serialize().map_err(error)?,
        ))
    }

    fn public_key_package_info(&self, key: &Object) -> PyResult<(Vec<u8>, Vec<u8>)> {
        let key = get::<PublicKeyPackage<C>>(key);
        Ok((
            key.verifying_key().serialize().map_err(error)?,
            key.serialize().map_err(error)?,
        ))
    }

    fn dkg_part1(&self, id: u16, min: u16, max: u16) -> PyResult<(Object, Vec<u8>)> {
        let (secret, package) =
            dkg::part1::<C, _>(identifier(id)?, max, min, OsRng).map_err(error)?;
        Ok((Box::new(secret), package.serialize().map_err(error)?))
    }

    fn dkg_part2(&self, secret: Object, round1: &Packages) -> PyResult<(Object, Secrets)> {
        let secret = *secret
            .downcast::<dkg::round1::SecretPackage<C>>()
            .expect("object matches its ciphersuite");
        let round1 = parse(round1, dkg::round1::Package::<C>::deserialize)?;
        let (secret, packages) = dkg::part2(secret, &round1).map_err(error)?;
        let packages = packages
            .iter()
            .map(|(id, package)| {
                Ok((
                    integer(id)?,
                    Zeroizing::new(package.serialize().map_err(error)?),
                ))
            })
            .collect::<PyResult<_>>()?;
        Ok((Box::new(secret), packages))
    }

    fn dkg_part3(
        &self,
        secret: &Object,
        round1: &Packages,
        round2: &Packages,
    ) -> PyResult<(Object, Object)> {
        let round1 = parse(round1, dkg::round1::Package::<C>::deserialize)?;
        let round2 = parse(round2, dkg::round2::Package::<C>::deserialize)?;
        let (key, public) = dkg::part3(
            get::<dkg::round2::SecretPackage<C>>(secret),
            &round1,
            &round2,
        )
        .map_err(error)?;
        Ok((Box::new(key), Box::new(public)))
    }

    fn commit(&self, key: &Object) -> PyResult<(Object, Vec<u8>)> {
        let (nonces, commitments) = frost_core::round1::commit::<C, _>(
            get::<KeyPackage<C>>(key).signing_share(),
            &mut OsRng,
        );
        Ok((Box::new(nonces), commitments.serialize().map_err(error)?))
    }

    fn signing_package(&self, commitments: &Packages, message: &[u8]) -> PyResult<Vec<u8>> {
        let commitments = parse(commitments, SigningCommitments::<C>::deserialize)?;
        SigningPackage::new(commitments, message)
            .serialize()
            .map_err(error)
    }

    fn sign(&self, nonces: &Object, key: &Object, signing_package: &[u8]) -> PyResult<Vec<u8>> {
        let signing_package = SigningPackage::<C>::deserialize(signing_package).map_err(error)?;
        let share = frost_core::round2::sign(
            &signing_package,
            get::<SigningNonces<C>>(nonces),
            get::<KeyPackage<C>>(key),
        )
        .map_err(error)?;
        Ok(share.serialize())
    }

    fn aggregate(
        &self,
        key: &Object,
        signing_package: &[u8],
        shares: &Packages,
    ) -> PyResult<Vec<u8>> {
        let signing_package = SigningPackage::<C>::deserialize(signing_package).map_err(error)?;
        let shares = parse(shares, SignatureShare::<C>::deserialize)?;
        frost_core::aggregate(&signing_package, &shares, get::<PublicKeyPackage<C>>(key))
            .map_err(error)?
            .serialize()
            .map_err(error)
    }

    fn verify(&self, verifying_key: &[u8], signature: &[u8], message: &[u8]) -> PyResult<bool> {
        let verifying_key = VerifyingKey::<C>::deserialize(verifying_key)
            .map_err(|_| PyValueError::new_err("invalid FROST verifying key"))?;
        let Ok(signature) = Signature::<C>::deserialize(signature) else {
            return Ok(false);
        };
        Ok(verifying_key.verify(message, &signature).is_ok())
    }
}

fn pairs<'a>(packages: &'a BTreeMap<u16, Bound<'_, PyBytes>>) -> Vec<(u16, &'a [u8])> {
    packages
        .iter()
        .map(|(&id, data)| (id, data.as_bytes()))
        .collect()
}

fn dict<'py>(py: Python<'py>, packages: Secrets) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (id, data) in packages {
        dict.set_item(id, PyBytes::new(py, &data))?;
    }
    Ok(dict)
}

fn take(state: &Mutex<Option<Object>>) -> PyResult<Object> {
    state
        .lock()
        .expect("FROST state lock poisoned")
        .take()
        .ok_or_else(|| PyValueError::new_err("FROST round state has already been used"))
}

#[pymethods]
impl Suite {
    #[pyo3(signature = (*, min_signers, max_signers))]
    fn generate_with_dealer<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = crate::int::min_signers)] min_signers: u16,
        #[pyo3(from_py_with = crate::int::max_signers)] max_signers: u16,
    ) -> PyResult<(Bound<'py, PyDict>, PublicKeyPackageObject)> {
        let (shares, public) = self.ops().dealer(min_signers, max_signers)?;
        Ok((
            dict(py, shares)?,
            PublicKeyPackageObject {
                suite: *self,
                inner: public,
            },
        ))
    }

    #[pyo3(signature = (data, /))]
    fn load_secret_share(&self, data: &[u8]) -> PyResult<KeyPackageObject> {
        Ok(KeyPackageObject {
            suite: *self,
            inner: self.ops().load_secret_share(data)?,
        })
    }

    #[pyo3(signature = (data, /))]
    fn load_key_package(&self, data: &[u8]) -> PyResult<KeyPackageObject> {
        Ok(KeyPackageObject {
            suite: *self,
            inner: self.ops().load_key_package(data)?,
        })
    }

    #[pyo3(signature = (data, /))]
    fn load_public_key_package(&self, data: &[u8]) -> PyResult<PublicKeyPackageObject> {
        Ok(PublicKeyPackageObject {
            suite: *self,
            inner: self.ops().load_public_key_package(data)?,
        })
    }

    #[pyo3(signature = (identifier, /, *, min_signers, max_signers))]
    fn dkg_part1<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = crate::int::identifier)] identifier: u16,
        #[pyo3(from_py_with = crate::int::min_signers)] min_signers: u16,
        #[pyo3(from_py_with = crate::int::max_signers)] max_signers: u16,
    ) -> PyResult<(DkgRound1, Bound<'py, PyBytes>)> {
        let (secret, package) = self.ops().dkg_part1(identifier, min_signers, max_signers)?;
        let state = DkgRound1 {
            suite: *self,
            inner: Mutex::new(Some(secret)),
        };
        Ok((state, PyBytes::new(py, &package)))
    }

    #[pyo3(signature = (commitments, message, /))]
    fn signing_package<'py>(
        &self,
        py: Python<'py>,
        commitments: BTreeMap<u16, Bound<'py, PyBytes>>,
        message: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.ops().signing_package(&pairs(&commitments), message)?,
        ))
    }

    #[pyo3(signature = (signature, message, /, *, verifying_key))]
    fn verify(
        &self,
        py: Python<'_>,
        signature: &[u8],
        message: &[u8],
        verifying_key: &[u8],
    ) -> PyResult<bool> {
        py.detach(|| self.ops().verify(verifying_key, signature, message))
    }
}

#[pyclass(name = "FROSTKeyPackage", module = "oxcrypto.threshold.frost", frozen)]
pub(super) struct KeyPackageObject {
    suite: Suite,
    inner: Object,
}

#[pymethods]
impl KeyPackageObject {
    #[getter]
    fn algorithm(&self) -> Suite {
        self.suite
    }

    #[getter]
    fn identifier(&self) -> PyResult<u16> {
        Ok(self.suite.ops().key_package_info(&self.inner)?.0)
    }

    #[getter]
    fn min_signers(&self) -> PyResult<u16> {
        Ok(self.suite.ops().key_package_info(&self.inner)?.1)
    }

    #[getter]
    fn verifying_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.suite.ops().key_package_info(&self.inner)?.2,
        ))
    }

    fn commit<'py>(slf: &Bound<'py, Self>) -> PyResult<(SigningNoncesObject, Bound<'py, PyBytes>)> {
        let this = slf.get();
        let (nonces, commitments) = this.suite.ops().commit(&this.inner)?;
        let nonces = SigningNoncesObject {
            suite: this.suite,
            key: slf.clone().unbind(),
            inner: Mutex::new(Some(nonces)),
        };
        Ok((nonces, PyBytes::new(slf.py(), &commitments)))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.suite.ops().key_package_bytes(&self.inner)?,
        ))
    }

    fn __repr__(&self) -> PyResult<String> {
        Ok(format!(
            "FROSTKeyPackage(algorithm={}, identifier={})",
            self.suite.name(),
            self.identifier()?
        ))
    }
}

#[pyclass(
    name = "FROSTPublicKeyPackage",
    module = "oxcrypto.threshold.frost",
    frozen
)]
pub(super) struct PublicKeyPackageObject {
    suite: Suite,
    inner: Object,
}

#[pymethods]
impl PublicKeyPackageObject {
    #[getter]
    fn algorithm(&self) -> Suite {
        self.suite
    }

    #[getter]
    fn verifying_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.suite.ops().public_key_package_info(&self.inner)?.0,
        ))
    }

    #[pyo3(signature = (signing_package, signature_shares, /))]
    fn aggregate<'py>(
        &self,
        py: Python<'py>,
        signing_package: &[u8],
        signature_shares: BTreeMap<u16, Bound<'py, PyBytes>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let shares = pairs(&signature_shares);
        let signature = self
            .suite
            .ops()
            .aggregate(&self.inner, signing_package, &shares)?;
        Ok(PyBytes::new(py, &signature))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.suite.ops().public_key_package_info(&self.inner)?.1,
        ))
    }

    fn __repr__(&self) -> String {
        format!("FROSTPublicKeyPackage(algorithm={})", self.suite.name())
    }
}

#[pyclass(
    name = "FROSTSigningNonces",
    module = "oxcrypto.threshold.frost",
    frozen
)]
pub(super) struct SigningNoncesObject {
    suite: Suite,
    key: Py<KeyPackageObject>,
    inner: Mutex<Option<Object>>,
}

#[pymethods]
impl SigningNoncesObject {
    #[getter]
    fn algorithm(&self) -> Suite {
        self.suite
    }

    #[pyo3(signature = (signing_package, /))]
    fn sign<'py>(&self, py: Python<'py>, signing_package: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let nonces = take(&self.inner)?;
        let share = self
            .suite
            .ops()
            .sign(&nonces, &self.key.get().inner, signing_package)?;
        Ok(PyBytes::new(py, &share))
    }

    fn __repr__(&self) -> String {
        format!("FROSTSigningNonces(algorithm={})", self.suite.name())
    }
}

#[pyclass(name = "FROSTDKGRound1", module = "oxcrypto.threshold.frost", frozen)]
pub(super) struct DkgRound1 {
    suite: Suite,
    inner: Mutex<Option<Object>>,
}

#[pymethods]
impl DkgRound1 {
    #[getter]
    fn algorithm(&self) -> Suite {
        self.suite
    }

    #[pyo3(signature = (round1_packages, /))]
    fn part2<'py>(
        &self,
        py: Python<'py>,
        round1_packages: BTreeMap<u16, Bound<'py, PyBytes>>,
    ) -> PyResult<(DkgRound2, Bound<'py, PyDict>)> {
        let secret = take(&self.inner)?;
        let (secret, packages) = self
            .suite
            .ops()
            .dkg_part2(secret, &pairs(&round1_packages))?;
        let state = DkgRound2 {
            suite: self.suite,
            inner: Mutex::new(Some(secret)),
        };
        Ok((state, dict(py, packages)?))
    }

    fn __repr__(&self) -> String {
        format!("FROSTDKGRound1(algorithm={})", self.suite.name())
    }
}

#[pyclass(name = "FROSTDKGRound2", module = "oxcrypto.threshold.frost", frozen)]
pub(super) struct DkgRound2 {
    suite: Suite,
    inner: Mutex<Option<Object>>,
}

#[pymethods]
impl DkgRound2 {
    #[getter]
    fn algorithm(&self) -> Suite {
        self.suite
    }

    #[pyo3(signature = (round1_packages, round2_packages, /))]
    fn part3<'py>(
        &self,
        round1_packages: BTreeMap<u16, Bound<'py, PyBytes>>,
        round2_packages: BTreeMap<u16, Bound<'py, PyBytes>>,
    ) -> PyResult<(KeyPackageObject, PublicKeyPackageObject)> {
        let mut state = self.inner.lock().expect("FROST state lock poisoned");
        let secret = state
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("FROST round state has already been used"))?;
        let (key, public) = self.suite.ops().dkg_part3(
            secret,
            &pairs(&round1_packages),
            &pairs(&round2_packages),
        )?;
        state.take();
        Ok((
            KeyPackageObject {
                suite: self.suite,
                inner: key,
            },
            PublicKeyPackageObject {
                suite: self.suite,
                inner: public,
            },
        ))
    }

    fn __repr__(&self) -> String {
        format!("FROSTDKGRound2(algorithm={})", self.suite.name())
    }
}

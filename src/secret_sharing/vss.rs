use p256::elliptic_curve::ff::PrimeField;
use p256::elliptic_curve::group::{Group, GroupEncoding};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use vsss_rs::{
    FeldmanVerifierSet, IdentifierPrimeField, PedersenResult, PedersenVerifierSet, PrimeFieldShare,
    ReadableShareSet, Share, ValueGroup, feldman, pedersen,
};
use zeroize::Zeroizing;

use super::{error, rng};

type Bytes = Vec<u8>;
type Point<G> = ValueGroup<G>;
type Shares = Vec<Zeroizing<Bytes>>;
type PyList<'py> = Vec<Bound<'py, PyBytes>>;

fn scalar<F: PrimeField>(data: &[u8], what: &str) -> PyResult<F> {
    let mut repr = F::Repr::default();
    if data.len() != repr.as_ref().len() {
        return Err(PyValueError::new_err(format!(
            "{what} must be {} bytes",
            repr.as_ref().len()
        )));
    }
    repr.as_mut().copy_from_slice(data);
    Option::from(F::from_repr(repr))
        .ok_or_else(|| PyValueError::new_err(format!("{what} is not a canonical scalar")))
}

fn share_bytes<F: PrimeField>(share: &PrimeFieldShare<F>) -> Zeroizing<Bytes> {
    let mut out = Zeroizing::new(share.identifier().0.to_repr().as_ref().to_vec());
    out.extend_from_slice(share.value().0.to_repr().as_ref());
    out
}

fn parse_share<F: PrimeField>(data: &[u8]) -> PyResult<PrimeFieldShare<F>> {
    let half = F::Repr::default().as_ref().len();
    if data.len() != 2 * half {
        return Err(PyValueError::new_err(format!(
            "shares must be {} bytes",
            2 * half
        )));
    }
    let identifier = scalar::<F>(&data[..half], "share identifier")?;
    let value = scalar::<F>(&data[half..], "share value")?;
    Ok((identifier, value).into())
}

fn points<G: Group + GroupEncoding + Default>(data: &[Bytes]) -> PyResult<Vec<Point<G>>> {
    data.iter()
        .map(|bytes| {
            let mut repr = G::Repr::default();
            if bytes.len() != repr.as_ref().len() {
                return Err(PyValueError::new_err("invalid verifier encoding"));
            }
            repr.as_mut().copy_from_slice(bytes);
            Option::<G>::from(G::from_bytes(&repr))
                .filter(|point| !bool::from(point.is_identity()))
                .map(ValueGroup)
                .ok_or_else(|| PyValueError::new_err("invalid verifier encoding"))
        })
        .collect::<PyResult<Vec<_>>>()
        .and_then(|points| {
            // An attacker-chosen generator would let any share verify.
            if points.first().is_some_and(|g| g.0 != G::generator()) {
                return Err(PyValueError::new_err(
                    "the first verifier must be the group generator",
                ));
            }
            Ok(points)
        })
}

fn point_bytes<G: Group + GroupEncoding + Default>(points: &[Point<G>]) -> Vec<Bytes> {
    points
        .iter()
        .map(|p| p.0.to_bytes().as_ref().to_vec())
        .collect()
}

fn combine<F: PrimeField>(shares: &[Bytes]) -> PyResult<Zeroizing<Bytes>> {
    let shares = shares
        .iter()
        .map(|data| parse_share::<F>(data))
        .collect::<PyResult<Vec<_>>>()?;
    let secret: IdentifierPrimeField<F> = shares.combine().map_err(error)?;
    Ok(Zeroizing::new(secret.0.to_repr().as_ref().to_vec()))
}

fn secret<F: PrimeField>(data: &[u8]) -> PyResult<IdentifierPrimeField<F>> {
    let secret = scalar::<F>(data, "secret")?;
    if bool::from(secret.is_zero()) {
        return Err(PyValueError::new_err("secret must be non-zero"));
    }
    Ok(IdentifierPrimeField(secret))
}

type Split = (Shares, Vec<Bytes>);

fn feldman_split<G: Group + GroupEncoding + Default>(
    data: &[u8],
    threshold: usize,
    limit: usize,
) -> PyResult<Split> {
    let secret = secret::<G::Scalar>(data)?;
    let (shares, verifiers) = feldman::split_secret::<PrimeFieldShare<G::Scalar>, Point<G>>(
        threshold,
        limit,
        &secret,
        None,
        rng(),
    )
    .map_err(error)?;
    Ok((
        shares.iter().map(share_bytes).collect(),
        point_bytes(&verifiers),
    ))
}

fn feldman_verify<G: Group + GroupEncoding + Default>(
    data: &[u8],
    verifiers: &[Bytes],
) -> PyResult<bool> {
    let verifiers = points::<G>(verifiers)?;
    if verifiers.len() < 2 {
        return Err(PyValueError::new_err("too few verifiers"));
    }
    let Ok(share) = parse_share::<G::Scalar>(data) else {
        return Ok(false);
    };
    Ok(verifiers.verify_share(&share).is_ok())
}

fn pedersen_split<G: Group + GroupEncoding + Default>(
    data: &[u8],
    threshold: usize,
    limit: usize,
) -> PyResult<(Shares, Shares, Vec<Bytes>)> {
    let secret = secret::<G::Scalar>(data)?;
    let result = pedersen::split_secret::<PrimeFieldShare<G::Scalar>, Point<G>>(
        threshold,
        limit,
        &secret,
        None,
        None,
        None,
        rng(),
    )
    .map_err(error)?;
    Ok((
        result.secret_shares().iter().map(share_bytes).collect(),
        result.blinder_shares().iter().map(share_bytes).collect(),
        point_bytes(result.pedersen_verifier_set()),
    ))
}

fn pedersen_verify<G: Group + GroupEncoding + Default>(
    data: &[u8],
    blinder: &[u8],
    verifiers: &[Bytes],
) -> PyResult<bool> {
    let verifiers = points::<G>(verifiers)?;
    if verifiers.len() < 3 {
        return Err(PyValueError::new_err("too few verifiers"));
    }
    let (Ok(share), Ok(blinder)) = (
        parse_share::<G::Scalar>(data),
        parse_share::<G::Scalar>(blinder),
    ) else {
        return Ok(false);
    };
    Ok(share.identifier() == blinder.identifier()
        && verifiers.verify_share_and_blinder(&share, &blinder).is_ok())
}

fn to_py<'py>(py: Python<'py>, items: &[impl AsRef<[u8]>]) -> PyList<'py> {
    items
        .iter()
        .map(|item| PyBytes::new(py, item.as_ref()))
        .collect()
}

macro_rules! curves {
    ($self:expr, $f:ident ($($arg:expr),*)) => {
        match $self {
            Curve::P256 => $f::<p256::ProjectivePoint>($($arg),*),
            Curve::Secp256k1 => $f::<k256::ProjectivePoint>($($arg),*),
        }
    };
}

#[derive(Clone, Copy, PartialEq)]
enum Curve {
    P256,
    Secp256k1,
}

fn combine_curve(curve: Curve, shares: &[Bytes]) -> PyResult<Zeroizing<Bytes>> {
    match curve {
        Curve::P256 => combine::<p256::Scalar>(shares),
        Curve::Secp256k1 => combine::<k256::Scalar>(shares),
    }
}

/// Feldman verifiable secret sharing over a prime-order group.
#[pyclass(
    name = "FELDMAN",
    module = "oxcrypto.secret_sharing.feldman",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Feldman {
    #[pyo3(name = "P256")]
    P256,
    #[pyo3(name = "SECP256K1")]
    Secp256k1,
}

impl Feldman {
    fn curve(self) -> Curve {
        match self {
            Self::P256 => Curve::P256,
            Self::Secp256k1 => Curve::Secp256k1,
        }
    }
}

#[pymethods]
impl Feldman {
    /// Split a scalar `secret` into shares and public verifiers.
    #[pyo3(signature = (secret, /, *, threshold, shares))]
    fn split<'py>(
        &self,
        py: Python<'py>,
        secret: &[u8],
        #[pyo3(from_py_with = crate::int::threshold)] threshold: usize,
        #[pyo3(from_py_with = crate::int::shares)] shares: usize,
    ) -> PyResult<(PyList<'py>, PyList<'py>)> {
        let (shares, verifiers) = curves!(self.curve(), feldman_split(secret, threshold, shares))?;
        Ok((to_py(py, &shares), to_py(py, &verifiers)))
    }

    /// Return whether `share` matches the published `verifiers`.
    #[pyo3(signature = (share, verifiers, /))]
    fn verify(&self, share: &[u8], verifiers: Vec<Bytes>) -> PyResult<bool> {
        curves!(self.curve(), feldman_verify(share, &verifiers))
    }

    /// Recover the secret scalar from at least `threshold` distinct shares.
    #[pyo3(signature = (shares, /))]
    fn combine<'py>(&self, py: Python<'py>, shares: Vec<Bytes>) -> PyResult<Bound<'py, PyBytes>> {
        let shares = Zeroizing::new(shares);
        Ok(PyBytes::new(py, &combine_curve(self.curve(), &shares)?))
    }

    fn __repr__(&self) -> &'static str {
        match self {
            Self::P256 => "FELDMAN.P256",
            Self::Secp256k1 => "FELDMAN.SECP256K1",
        }
    }
}

/// Pedersen verifiable secret sharing over a prime-order group.
#[pyclass(
    name = "PEDERSEN",
    module = "oxcrypto.secret_sharing.pedersen",
    frozen,
    eq,
    hash
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Pedersen {
    #[pyo3(name = "P256")]
    P256,
    #[pyo3(name = "SECP256K1")]
    Secp256k1,
}

impl Pedersen {
    fn curve(self) -> Curve {
        match self {
            Self::P256 => Curve::P256,
            Self::Secp256k1 => Curve::Secp256k1,
        }
    }
}

#[pymethods]
impl Pedersen {
    /// Split a scalar `secret` into shares, blinder shares and hiding verifiers.
    #[pyo3(signature = (secret, /, *, threshold, shares))]
    fn split<'py>(
        &self,
        py: Python<'py>,
        secret: &[u8],
        #[pyo3(from_py_with = crate::int::threshold)] threshold: usize,
        #[pyo3(from_py_with = crate::int::shares)] shares: usize,
    ) -> PyResult<(PyList<'py>, PyList<'py>, PyList<'py>)> {
        let (shares, blinders, verifiers) =
            curves!(self.curve(), pedersen_split(secret, threshold, shares))?;
        Ok((
            to_py(py, &shares),
            to_py(py, &blinders),
            to_py(py, &verifiers),
        ))
    }

    /// Return whether `share` and its `blinder_share` match the published `verifiers`.
    #[pyo3(signature = (share, blinder_share, verifiers, /))]
    fn verify(&self, share: &[u8], blinder_share: &[u8], verifiers: Vec<Bytes>) -> PyResult<bool> {
        curves!(
            self.curve(),
            pedersen_verify(share, blinder_share, &verifiers)
        )
    }

    /// Recover the secret scalar from at least `threshold` distinct shares.
    #[pyo3(signature = (shares, /))]
    fn combine<'py>(&self, py: Python<'py>, shares: Vec<Bytes>) -> PyResult<Bound<'py, PyBytes>> {
        let shares = Zeroizing::new(shares);
        Ok(PyBytes::new(py, &combine_curve(self.curve(), &shares)?))
    }

    fn __repr__(&self) -> &'static str {
        match self {
            Self::P256 => "PEDERSEN.P256",
            Self::Secp256k1 => "PEDERSEN.SECP256K1",
        }
    }
}

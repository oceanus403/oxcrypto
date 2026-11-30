use std::sync::LazyLock;
use std::time::Duration;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rustls_pki_types::alg_id;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, UnixTime,
};
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationOptionsBuilder,
};
use x509_cert::crl::CertificateList;
use x509_cert::der::asn1::{AnyRef, BitString};
use x509_cert::der::{Decode, Encode, Tag};
use x509_cert::ext::pkix::KeyUsage as CertificateKeyUsage;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::errors::PathValidationError;

use super::keys;
use super::x509::{Certificate, CertificateRevocationList, to_time};

fn path_validation_error(py: Python<'_>, error: webpki::Error) -> PyResult<PyErr> {
    use webpki::Error;

    let reason = match error {
        Error::UnknownIssuer => "unknown_issuer",
        Error::CertExpired { .. } => "certificate_expired",
        Error::CertNotValidYet { .. } => "certificate_not_yet_valid",
        Error::CertNotValidForName(_) => "name_mismatch",
        Error::CertRevoked => "certificate_revoked",
        Error::CrlExpired { .. } => "crl_expired",
        Error::UnknownRevocationStatus => "unknown_revocation_status",
        Error::InvalidSignatureForPublicKey | Error::InvalidCrlSignatureForPublicKey => {
            "invalid_signature"
        }
        _ => "invalid_path",
    };
    let exception =
        PathValidationError::new_err(format!("certificate path validation failed: {error}"));
    exception.value(py).setattr("reason", reason)?;
    Ok(exception)
}

/// Verifies a webpki signature through the matching `oxcrypto.signature` key class.
#[derive(Debug)]
struct Algorithm {
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
}

fn algorithm_identifier(contents: &[u8]) -> Option<AlgorithmIdentifierOwned> {
    let der = AnyRef::new(Tag::Sequence, contents).ok()?.to_der().ok()?;
    AlgorithmIdentifierOwned::from_der(&der).ok()
}

impl Algorithm {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<bool> {
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: algorithm_identifier(&self.public_key)?,
            subject_public_key: BitString::from_bytes(public_key).ok()?,
        };
        let spki = spki.to_der().ok()?;
        let algorithm = algorithm_identifier(&self.signature)?;
        Python::attach(|py| keys::verify(py, &algorithm, &spki, message, signature).ok())
    }
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        match self.verify(public_key, message, signature) {
            Some(true) => Ok(()),
            _ => Err(InvalidSignature),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

macro_rules! algorithms {
    ($($public_key:ident => [$($signature:ident),+]),+ $(,)?) => {
        &[$($(&Algorithm { public_key: alg_id::$public_key, signature: alg_id::$signature }),+),+]
    };
}

static ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = algorithms![
    ECDSA_P256 => [ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512],
    ECDSA_P384 => [ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512],
    ECDSA_P521 => [ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512],
    RSA_ENCRYPTION => [
        RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
        RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512
    ],
    ED25519 => [ED25519],
    ED448 => [ED448],
    ML_DSA_44 => [ML_DSA_44],
    ML_DSA_65 => [ML_DSA_65],
    ML_DSA_87 => [ML_DSA_87],
];

// webpki compares DER AlgorithmIdentifiers before dispatching to the verifier.
static PSS_IDENTIFIERS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(keys::pss_identifiers);
static PSS_ALGORITHMS: LazyLock<Vec<Algorithm>> = LazyLock::new(|| {
    PSS_IDENTIFIERS
        .iter()
        .map(|der| Algorithm {
            public_key: alg_id::RSA_ENCRYPTION,
            signature: AlgorithmIdentifier::from_slice(der),
        })
        .collect()
});

/// RFC 5280 certification path validation for TLS-style end-entity certificates (rustls-webpki).
#[pyclass(name = "WEBPKI", module = "oxcrypto.pki.path", frozen, eq, hash)]
#[derive(PartialEq, Clone, Copy, Eq, Hash)]
pub(super) enum WebPki {
    #[pyo3(name = "SERVER_AUTH")]
    ServerAuth,
    #[pyo3(name = "CLIENT_AUTH")]
    ClientAuth,
}

type Chain = (usize, Vec<usize>);

fn check_intermediate_key_usage(path: &webpki::VerifiedPath<'_>) -> Result<(), webpki::Error> {
    for intermediate in path.intermediate_certificates() {
        let cert = x509_cert::Certificate::from_der(intermediate.der().as_ref())
            .map_err(|_| webpki::Error::BadDer)?;
        let usage = cert
            .tbs_certificate()
            .get_extension::<CertificateKeyUsage>()
            .map_err(|_| webpki::Error::ExtensionValueInvalid)?;
        if usage.is_some_and(|(_, usage)| !usage.key_cert_sign()) {
            return Err(webpki::Error::ExtensionValueInvalid);
        }
    }
    Ok(())
}

fn validate(
    usage: WebPki,
    leaf: &[u8],
    anchors: &[Vec<u8>],
    intermediates: &[Vec<u8>],
    time: Duration,
    server_name: Option<&ServerName<'_>>,
    crls: &[Vec<u8>],
) -> Result<Chain, webpki::Error> {
    let leaf = CertificateDer::from(leaf);
    let leaf = EndEntityCert::try_from(&leaf)?;
    let anchor_ders: Vec<_> = anchors
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let anchors = anchor_ders
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<Result<Vec<_>, _>>()?;
    let intermediate_ders: Vec<_> = intermediates
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let mut crls = crls
        .iter()
        .map(|der| {
            let update = CertificateList::<x509_cert::certificate::Rfc5280>::from_der(der)
                .map_err(|_| webpki::Error::BadDer)?
                .tbs_cert_list
                .this_update
                .to_unix_duration();
            let list = CertRevocationList::from(BorrowedCertRevocationList::from_der(der)?);
            Ok((update, list))
        })
        .collect::<Result<Vec<_>, webpki::Error>>()?;
    crls.sort_by_key(|(update, _)| std::cmp::Reverse(*update));
    let crl_refs: Vec<_> = crls.iter().map(|(_, list)| list).collect();
    let revocation = RevocationOptionsBuilder::new(&crl_refs)
        .ok()
        .map(|options| {
            options
                .with_expiration_policy(ExpirationPolicy::Enforce)
                .build()
        });
    let usage = match usage {
        WebPki::ServerAuth => KeyUsage::server_auth(),
        WebPki::ClientAuth => KeyUsage::client_auth(),
    };
    let time = UnixTime::since_unix_epoch(time);
    let algorithms = ALGORITHMS
        .iter()
        .copied()
        .chain(
            PSS_ALGORITHMS
                .iter()
                .map(|algorithm| algorithm as &dyn SignatureVerificationAlgorithm),
        )
        .collect::<Vec<_>>();
    let path = leaf.verify_for_usage(
        &algorithms,
        &anchors,
        &intermediate_ders,
        time,
        usage,
        revocation,
        Some(&check_intermediate_key_usage),
    )?;
    if let Some(name) = server_name {
        leaf.verify_is_valid_for_subject_name(name)?;
    }
    let anchor = anchors
        .iter()
        .position(|anchor| std::ptr::eq(anchor, path.anchor()));
    let used = path
        .intermediate_certificates()
        .filter_map(|cert| {
            intermediates
                .iter()
                .position(|der| der.as_slice() == cert.der().as_ref())
        })
        .collect();
    Ok((anchor.ok_or(webpki::Error::UnknownIssuer)?, used))
}

#[pymethods]
impl WebPki {
    /// Validate `certificate` up to one of `trust_anchors` at `time`.
    ///
    /// Returns the path from the end-entity certificate to the trust anchor. Raises `ValueError`
    /// when no valid path exists.
    #[pyo3(signature = (certificate, /, *, trust_anchors, time, intermediates = Vec::new(), server_name = None, crls = Vec::new()))]
    #[allow(clippy::too_many_arguments)]
    fn validate(
        &self,
        py: Python<'_>,
        certificate: Py<Certificate>,
        trust_anchors: Vec<Py<Certificate>>,
        time: &Bound<'_, PyAny>,
        intermediates: Vec<Py<Certificate>>,
        server_name: Option<String>,
        crls: Vec<Py<CertificateRevocationList>>,
    ) -> PyResult<Vec<Py<Certificate>>> {
        let time = to_time(time)?.to_unix_duration();
        let server_name = server_name
            .map(|name| {
                ServerName::try_from(name).map_err(|_| PyValueError::new_err("invalid server_name"))
            })
            .transpose()?;
        let ders = |certs: &[Py<Certificate>]| {
            certs
                .iter()
                .map(|cert| cert.get().der.clone())
                .collect::<Vec<_>>()
        };
        let leaf = certificate.get().der.clone();
        let anchors = ders(&trust_anchors);
        let chain = ders(&intermediates);
        let crl_ders: Vec<_> = crls.iter().map(|crl| crl.get().der.clone()).collect();
        let usage = *self;
        let (anchor, used) = py
            .detach(|| {
                validate(
                    usage,
                    &leaf,
                    &anchors,
                    &chain,
                    time,
                    server_name.as_ref(),
                    &crl_ders,
                )
            })
            .or_else(|error| Err(path_validation_error(py, error)?))?;
        let mut path = vec![certificate];
        path.extend(
            used.into_iter()
                .map(|index| intermediates[index].clone_ref(py)),
        );
        path.push(trust_anchors[anchor].clone_ref(py));
        Ok(path)
    }

    fn __repr__(&self) -> &'static str {
        match self {
            Self::ServerAuth => "WEBPKI.SERVER_AUTH",
            Self::ClientAuth => "WEBPKI.CLIENT_AUTH",
        }
    }
}

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData,
    SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::{ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use x509_cert::der::asn1::{OctetString, SetOfVec};
use x509_cert::der::{Any, Decode, Encode, Tag};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::keys::{self, Signer, value_error};
use super::x509::{Certificate, build, check_issuer};

fn parse(data: &[u8]) -> PyResult<SignedData> {
    let info = ContentInfo::from_der(data).map_err(value_error)?;
    if info.content_type != ID_SIGNED_DATA {
        return Err(PyValueError::new_err("ContentInfo is not SignedData"));
    }
    info.content.decode_as().map_err(value_error)
}

fn encapsulated(signed: &SignedData) -> PyResult<Option<Vec<u8>>> {
    let Some(content) = &signed.encap_content_info.econtent else {
        return Ok(None);
    };
    let content: OctetString = content.decode_as().map_err(value_error)?;
    Ok(Some(content.into_bytes().into_vec()))
}

fn attribute(info: &SignerInfo, oid: ObjectIdentifier) -> Option<&Any> {
    let mut attrs = info
        .signed_attrs
        .as_ref()?
        .iter()
        .filter(|attr| attr.oid == oid);
    match (attrs.next(), attrs.next()) {
        (Some(attr), None) if attr.values.len() == 1 => attr.values.get(0),
        _ => None,
    }
}

/// The bytes covered by the signature of `info`, or `None` when its signed attributes do not
/// match `content` (RFC 5652 section 5.4).
fn signed_message(signed: &SignedData, info: &SignerInfo, content: &[u8]) -> Option<Vec<u8>> {
    let Some(attrs) = &info.signed_attrs else {
        return (signed.encap_content_info.econtent_type == ID_DATA).then(|| content.to_vec());
    };
    let digest = attribute(info, ID_MESSAGE_DIGEST)?
        .decode_as::<OctetString>()
        .ok()?;
    let content_type = attribute(info, ID_CONTENT_TYPE)?
        .decode_as::<ObjectIdentifier>()
        .ok()?;
    let expected = keys::digest(info.digest_alg.oid, content)?;
    (content_type == signed.encap_content_info.econtent_type && digest.as_bytes() == expected)
        .then(|| attrs.to_der().ok())
        .flatten()
}

/// Cryptographic Message Syntax (RFC 5652) through RustCrypto `cms`.
#[pyclass(name = "CMS", module = "oxcrypto.pki.cms", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Cms {
    #[pyo3(name = "SIGNED_DATA")]
    SignedData,
}

#[pymethods]
impl Cms {
    /// Sign `message` as a DER `ContentInfo` holding `SignedData` with signed attributes.
    #[pyo3(signature = (message, /, *, certificate, private_key, algorithm = None, detached = false, certificates = Vec::new()))]
    #[allow(clippy::too_many_arguments)]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        certificate: PyRef<'_, Certificate>,
        private_key: &Bound<'py, PyAny>,
        algorithm: Option<&Bound<'py, PyAny>>,
        detached: bool,
        certificates: Vec<PyRef<'_, Certificate>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let signer = Signer::new(private_key, algorithm)?;
        check_issuer(&certificate, &signer)?;
        let digest_alg = AlgorithmIdentifierOwned {
            oid: signer.digest_algorithm()?,
            parameters: None,
        };
        let econtent = Any::new(Tag::OctetString, message).map_err(value_error)?;
        let encap_content_info = EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: (!detached).then_some(econtent),
        };
        let external = detached
            .then(|| keys::digest(digest_alg.oid, message))
            .flatten();
        let tbs = certificate.inner.tbs_certificate();
        let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer().clone(),
            serial_number: tbs.serial_number().clone(),
        });
        let builder = cms::builder::SignerInfoBuilder::new(
            sid,
            digest_alg.clone(),
            &encap_content_info,
            external.as_deref(),
        )
        .map_err(value_error)?;
        let signer_info = build(builder, &signer)?;
        let mut set = SetOfVec::new();
        for cert in std::iter::once(&certificate).chain(&certificates) {
            set.insert(CertificateChoices::Certificate(cert.inner.clone()))
                .map_err(value_error)?;
        }
        let signed = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![digest_alg])
                .map_err(value_error)?,
            encap_content_info,
            certificates: Some(CertificateSet(set)),
            crls: None,
            signer_infos: SignerInfos::try_from(vec![signer_info]).map_err(value_error)?,
        };
        let info = ContentInfo {
            content_type: ID_SIGNED_DATA,
            content: Any::encode_from(&signed).map_err(value_error)?,
        };
        Ok(PyBytes::new(py, &info.to_der().map_err(value_error)?))
    }

    /// Return whether a signer identified by `certificate` signed the SignedData.
    ///
    /// Pass `content` for detached signatures. The certificate itself is not validated; use
    /// `oxcrypto.pki.path` for that.
    #[pyo3(signature = (signed_data, /, *, certificate, content = None))]
    fn verify(
        &self,
        py: Python<'_>,
        signed_data: &[u8],
        certificate: PyRef<'_, Certificate>,
        content: Option<&Bound<'_, PyBytes>>,
    ) -> PyResult<bool> {
        let Ok(signed) = parse(signed_data) else {
            return Ok(false);
        };
        let Ok(embedded) = encapsulated(&signed) else {
            return Ok(false);
        };
        let content = match (embedded.as_deref(), content.map(|bytes| bytes.as_bytes())) {
            (Some(_), Some(_)) => {
                return Err(PyValueError::new_err(
                    "content must be None for encapsulated content",
                ));
            }
            (Some(content), None) | (None, Some(content)) => content,
            (None, None) => {
                return Err(PyValueError::new_err(
                    "content is required for detached SignedData",
                ));
            }
        };
        let tbs = certificate.inner.tbs_certificate();
        let spki = certificate.spki_der()?;
        for info in signed.signer_infos.0.iter() {
            let SignerIdentifier::IssuerAndSerialNumber(sid) = &info.sid else {
                continue; // shortcut: subjectKeyIdentifier signers are skipped, match them via the SKI extension if needed
            };
            if sid.issuer != *tbs.issuer() || sid.serial_number != *tbs.serial_number() {
                continue;
            }
            let Some(message) = py.detach(|| signed_message(&signed, info, content)) else {
                continue;
            };
            let algorithm =
                keys::cms_signature_algorithm(&info.signature_algorithm, info.digest_alg.oid);
            if keys::verify(py, &algorithm, &spki, &message, info.signature.as_bytes())? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Return the encapsulated content, or `None` for detached SignedData.
    #[pyo3(signature = (signed_data, /))]
    fn content<'py>(
        &self,
        py: Python<'py>,
        signed_data: &[u8],
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        Ok(encapsulated(&parse(signed_data)?)?.map(|content| PyBytes::new(py, &content)))
    }

    /// Return the X.509 certificates carried in the SignedData.
    #[pyo3(signature = (signed_data, /))]
    fn certificates(&self, signed_data: &[u8]) -> PyResult<Vec<Certificate>> {
        let signed = parse(signed_data)?;
        let Some(set) = signed.certificates else {
            return Ok(Vec::new());
        };
        set.0
            .into_vec()
            .into_iter()
            .filter_map(|choice| match choice {
                CertificateChoices::Certificate(cert) => Some(Certificate::new(cert)),
                CertificateChoices::Other(_) => None,
            })
            .collect()
    }

    fn __repr__(&self) -> &'static str {
        "CMS.SIGNED_DATA"
    }
}

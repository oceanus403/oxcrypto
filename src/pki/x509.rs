use std::str::FromStr;
use std::time::Duration;

use const_oid::AssociatedOid;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder, CertificateBuilder, CrlBuilder, RequestBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::crl::{CertificateList, RevokedCert};
use x509_cert::der::asn1::{AnyRef, BitString, Ia5String};
use x509_cert::der::pem::{LineEnding, PemLabel};
use x509_cert::der::{DateTime, asn1::Uint};
use x509_cert::der::{Decode, DecodeOwned, Encode, EncodePem};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CrlNumber, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::request::CertReq;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

use super::keys::{self, Signer, value_error};

pub(super) fn to_time(value: &Bound<'_, PyAny>) -> PyResult<Time> {
    if value.getattr("tzinfo")?.is_none() {
        return Err(PyValueError::new_err("datetime must be timezone-aware"));
    }
    let seconds: f64 = value.call_method0("timestamp")?.extract()?;
    if !(0.0..=253_402_300_799.0).contains(&seconds) {
        return Err(PyValueError::new_err(
            "datetime must be between 1970 and 9999",
        ));
    }
    let time = DateTime::from_unix_duration(Duration::from_secs(seconds.floor() as u64))
        .map_err(value_error)?;
    Ok(time.into())
}

pub(super) fn from_time<'py>(py: Python<'py>, time: &Time) -> PyResult<Bound<'py, PyAny>> {
    let datetime = py.import("datetime")?;
    let utc = datetime.getattr("timezone")?.getattr("utc")?;
    datetime
        .getattr("datetime")?
        .call_method1("fromtimestamp", (time.to_unix_duration().as_secs(), utc))
}

fn to_serial(value: &Bound<'_, PyInt>) -> PyResult<SerialNumber> {
    let bits: usize = value.call_method0("bit_length")?.extract()?;
    if value.lt(1)? || bits > 159 {
        return Err(PyValueError::new_err(
            "serial_number must be in [1, 2**159)",
        ));
    }
    let bytes: Vec<u8> = value
        .call_method1("to_bytes", (bits.div_ceil(8), "big"))?
        .extract()?;
    SerialNumber::new(&bytes).map_err(value_error)
}

fn from_serial<'py>(py: Python<'py>, serial: &SerialNumber) -> PyResult<Bound<'py, PyAny>> {
    let encoded = serial.to_der().map_err(value_error)?;
    let bytes = AnyRef::from_der(&encoded).map_err(value_error)?.value();
    let options = pyo3::types::PyDict::new(py);
    options.set_item("signed", true)?;
    py.get_type::<PyInt>().call_method(
        "from_bytes",
        (PyBytes::new(py, bytes), "big"),
        Some(&options),
    )
}

fn to_name(value: &str) -> PyResult<Name> {
    Name::from_str(value).map_err(|error| PyValueError::new_err(format!("invalid name: {error}")))
}

fn extensions(
    py: Python<'_>,
    extensions: Option<&Vec<Extension>>,
) -> Vec<(String, bool, Py<PyBytes>)> {
    extensions
        .into_iter()
        .flatten()
        .map(|ext| {
            let value = PyBytes::new(py, ext.extn_value.as_bytes()).unbind();
            (ext.extn_id.to_string(), ext.critical, value)
        })
        .collect()
}

fn verify_signed<T: Encode>(
    py: Python<'_>,
    tbs: &T,
    algorithm: &x509_cert::spki::AlgorithmIdentifierOwned,
    signature: &BitString,
    spki: &[u8],
) -> PyResult<bool> {
    let (Ok(tbs), Some(signature)) = (tbs.to_der(), signature.as_bytes()) else {
        return Ok(false);
    };
    keys::verify(py, algorithm, spki, &tbs, signature)
}

pub(super) fn build<B: Builder>(mut builder: B, signer: &Signer<'_>) -> PyResult<B::Output> {
    let tbs = builder.finalize(signer).map_err(value_error)?;
    let signature = BitString::from_bytes(&signer.sign(&tbs)?).map_err(value_error)?;
    builder.assemble(signature, signer).map_err(value_error)
}

fn load<T: DecodeOwned + PemLabel + Encode + Send>(
    py: Python<'_>,
    data: &[u8],
    pem: bool,
) -> PyResult<(T, Vec<u8>)> {
    py.detach(|| {
        let value = if pem {
            let (label, der) = x509_cert::der::pem::decode_vec(data).map_err(value_error)?;
            if label != T::PEM_LABEL {
                return Err(PyValueError::new_err(format!(
                    "expected PEM label {}",
                    T::PEM_LABEL
                )));
            }
            T::from_der(&der)
        } else {
            T::from_der(data)
        }
        .map_err(value_error)?;
        let der = value.to_der().map_err(value_error)?;
        Ok((value, der))
    })
}

fn pem<'py, T: EncodePem>(py: Python<'py>, value: &T) -> PyResult<Bound<'py, PyBytes>> {
    let pem = value.to_pem(LineEnding::LF).map_err(value_error)?;
    Ok(PyBytes::new(py, pem.as_bytes()))
}

macro_rules! der_object {
    ($name:ident, $inner:ty { $($methods:tt)* }) => {
        #[pymethods]
        impl $name {
            $($methods)*

            /// Return the DER encoding.
            fn to_der<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
                PyBytes::new(py, &self.der)
            }

            /// Return the PEM encoding.
            fn to_pem<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
                pem(py, &self.inner)
            }

            fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
                other.cast::<Self>().is_ok_and(|other| other.get().der == self.der)
            }

            fn __hash__(&self) -> u64 {
                use std::hash::{Hash, Hasher};
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                self.der.hash(&mut hasher);
                hasher.finish()
            }
        }

        impl $name {
            pub(super) fn new(inner: $inner) -> PyResult<Self> {
                let der = inner.to_der().map_err(value_error)?;
                Ok(Self { inner, der })
            }
        }
    };
}

/// An X.509 certificate (RFC 5280).
#[pyclass(name = "Certificate", module = "oxcrypto.pki.x509", frozen)]
pub(crate) struct Certificate {
    pub(super) inner: x509_cert::Certificate,
    pub(super) der: Vec<u8>,
}

impl Certificate {
    pub(super) fn spki_der(&self) -> PyResult<Vec<u8>> {
        self.inner
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(value_error)
    }
}

der_object!(Certificate, x509_cert::Certificate {
    #[getter]
    fn subject(&self) -> String {
        self.inner.tbs_certificate().subject().to_string()
    }

    #[getter]
    fn issuer(&self) -> String {
        self.inner.tbs_certificate().issuer().to_string()
    }

    #[getter]
    fn serial_number<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        from_serial(py, self.inner.tbs_certificate().serial_number())
    }

    #[getter]
    fn not_valid_before<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        from_time(py, &self.inner.tbs_certificate().validity().not_before)
    }

    #[getter]
    fn not_valid_after<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        from_time(py, &self.inner.tbs_certificate().validity().not_after)
    }

    /// The dotted OID of the signature algorithm.
    #[getter]
    fn signature_algorithm(&self) -> String {
        self.inner.signature_algorithm().oid.to_string()
    }

    /// `(oid, critical, DER value)` for each extension.
    #[getter]
    fn extensions(&self, py: Python<'_>) -> Vec<(String, bool, Py<PyBytes>)> {
        extensions(py, self.inner.tbs_certificate().extensions())
    }

    /// Return the subject public key as an `oxcrypto.signature` public key.
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        keys::load_public(py, &self.spki_der()?)
    }

    /// Return whether the certificate signature verifies under the issuer's `public_key`.
    #[pyo3(signature = (public_key, /))]
    fn verify(&self, py: Python<'_>, public_key: &Bound<'_, PyAny>) -> PyResult<bool> {
        let spki = keys::public_spki(public_key)?;
        let cert = &self.inner;
        verify_signed(py, cert.tbs_certificate(), cert.signature_algorithm(), cert.signature(), &spki)
    }

    fn __repr__(&self) -> String {
        format!("Certificate(subject={:?})", self.subject())
    }
});

/// A PKCS#10 certificate signing request (RFC 2986).
#[pyclass(
    name = "CertificateSigningRequest",
    module = "oxcrypto.pki.x509",
    frozen
)]
pub(crate) struct CertificateSigningRequest {
    inner: CertReq,
    der: Vec<u8>,
}

der_object!(CertificateSigningRequest, CertReq {
    #[getter]
    fn subject(&self) -> String {
        self.inner.info.subject.to_string()
    }

    #[getter]
    fn signature_algorithm(&self) -> String {
        self.inner.algorithm.oid.to_string()
    }

    /// `(oid, critical, DER value)` for each requested extension.
    #[getter]
    fn extensions(&self, py: Python<'_>) -> PyResult<Vec<(String, bool, Py<PyBytes>)>> {
        let mut requested = Vec::new();
        for attribute in self.inner.info.attributes.iter() {
            if attribute.oid != x509_cert::request::ExtensionReq::OID {
                continue;
            }
            for value in attribute.values.iter() {
                let req = value.decode_as::<x509_cert::request::ExtensionReq>().map_err(value_error)?;
                requested.extend(req.0);
            }
        }
        Ok(extensions(py, Some(&requested)))
    }

    /// Return the subject public key as an `oxcrypto.signature` public key.
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        keys::load_public(py, &self.inner.info.public_key.to_der().map_err(value_error)?)
    }

    /// Return whether the request is signed by the key it contains.
    fn verify(&self, py: Python<'_>) -> PyResult<bool> {
        let spki = self.inner.info.public_key.to_der().map_err(value_error)?;
        let req = &self.inner;
        verify_signed(py, &req.info, &req.algorithm, &req.signature, &spki)
    }

    fn __repr__(&self) -> String {
        format!("CertificateSigningRequest(subject={:?})", self.subject())
    }
});

/// An X.509 certificate revocation list (RFC 5280).
#[pyclass(
    name = "CertificateRevocationList",
    module = "oxcrypto.pki.x509",
    frozen
)]
pub(crate) struct CertificateRevocationList {
    inner: CertificateList,
    pub(super) der: Vec<u8>,
}

der_object!(CertificateRevocationList, CertificateList {
    #[getter]
    fn issuer(&self) -> String {
        self.inner.tbs_cert_list.issuer.to_string()
    }

    #[getter]
    fn this_update<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        from_time(py, &self.inner.tbs_cert_list.this_update)
    }

    #[getter]
    fn next_update<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.inner.tbs_cert_list.next_update.as_ref().map(|time| from_time(py, time)).transpose()
    }

    #[getter]
    fn signature_algorithm(&self) -> String {
        self.inner.signature_algorithm.oid.to_string()
    }

    /// `(serial_number, revocation_date)` for each revoked certificate.
    #[getter]
    fn revoked_certificates<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>)>> {
        self.inner
            .tbs_cert_list
            .revoked_certificates
            .iter()
            .flatten()
            .map(|revoked| {
                Ok((
                    from_serial(py, &revoked.serial_number)?,
                    from_time(py, &revoked.revocation_date)?,
                ))
            })
            .collect()
    }

    /// Return whether the CRL signature verifies under the issuer's `public_key`.
    #[pyo3(signature = (public_key, /))]
    fn verify(&self, py: Python<'_>, public_key: &Bound<'_, PyAny>) -> PyResult<bool> {
        let spki = keys::public_spki(public_key)?;
        let crl = &self.inner;
        verify_signed(py, &crl.tbs_cert_list, &crl.signature_algorithm, &crl.signature, &spki)
    }

    fn __repr__(&self) -> String {
        format!("CertificateRevocationList(issuer={:?})", self.issuer())
    }
});

struct Profile {
    issuer: Name,
    issuer_ski: Option<SubjectKeyIdentifier>,
    subject: Name,
    ca: bool,
    path_length: Option<u8>,
    dns_names: Vec<String>,
}

fn san(dns_names: &[String]) -> builder::Result<Option<SubjectAltName>> {
    if dns_names.is_empty() {
        return Ok(None);
    }
    let names = dns_names
        .iter()
        .map(|name| Ia5String::new(name).map(GeneralName::DnsName))
        .collect::<Result<_, _>>()?;
    Ok(Some(SubjectAltName(names)))
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let mut extensions = Vec::new();
        let constraints = BasicConstraints {
            ca: self.ca,
            path_len_constraint: self.path_length,
        };
        extensions.push(constraints.to_extension(subject, &extensions)?);
        let usage = if self.ca {
            KeyUsages::DigitalSignature | KeyUsages::KeyCertSign | KeyUsages::CRLSign
        } else {
            KeyUsages::DigitalSignature.into()
        };
        extensions.push(KeyUsage(usage).to_extension(subject, &extensions)?);
        let ski = SubjectKeyIdentifier::try_from(spk)?;
        extensions.push(ski.to_extension(subject, &extensions)?);
        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(match &self.issuer_ski {
                Some(ski) => ski.0.clone(),
                None => SubjectKeyIdentifier::try_from(issuer_spk)?.0,
            }),
            ..Default::default()
        };
        extensions.push(aki.to_extension(subject, &extensions)?);
        if let Some(san) = san(&self.dns_names)? {
            extensions.push(san.to_extension(subject, &extensions)?);
        }
        Ok(extensions)
    }
}

pub(super) fn check_issuer(issuer: &Certificate, signer: &Signer<'_>) -> PyResult<()> {
    use signature::Keypair;
    use x509_cert::spki::EncodePublicKey;
    let signer_spki = signer
        .verifying_key()
        .to_public_key_der()
        .map_err(value_error)?;
    if signer_spki.as_bytes() != issuer.spki_der()? {
        return Err(PyValueError::new_err(
            "issuer_private_key does not match the issuer certificate",
        ));
    }
    Ok(())
}

/// X.509 certificates, CSRs and CRLs (RFC 5280, RFC 2986).
#[pyclass(name = "X509", module = "oxcrypto.pki.x509", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum X509 {
    #[pyo3(name = "RFC5280")]
    Rfc5280,
}

#[pymethods]
impl X509 {
    #[pyo3(signature = (data, /))]
    fn load_certificate_der(&self, py: Python<'_>, data: &[u8]) -> PyResult<Certificate> {
        let (inner, der) = load(py, data, false)?;
        Ok(Certificate { inner, der })
    }

    #[pyo3(signature = (data, /))]
    fn load_certificate_pem(&self, py: Python<'_>, data: &[u8]) -> PyResult<Certificate> {
        let (inner, der) = load(py, data, true)?;
        Ok(Certificate { inner, der })
    }

    #[pyo3(signature = (data, /))]
    fn load_csr_der(&self, py: Python<'_>, data: &[u8]) -> PyResult<CertificateSigningRequest> {
        let (inner, der) = load(py, data, false)?;
        Ok(CertificateSigningRequest { inner, der })
    }

    #[pyo3(signature = (data, /))]
    fn load_csr_pem(&self, py: Python<'_>, data: &[u8]) -> PyResult<CertificateSigningRequest> {
        let (inner, der) = load(py, data, true)?;
        Ok(CertificateSigningRequest { inner, der })
    }

    #[pyo3(signature = (data, /))]
    fn load_crl_der(&self, py: Python<'_>, data: &[u8]) -> PyResult<CertificateRevocationList> {
        let (inner, der) = load(py, data, false)?;
        Ok(CertificateRevocationList { inner, der })
    }

    #[pyo3(signature = (data, /))]
    fn load_crl_pem(&self, py: Python<'_>, data: &[u8]) -> PyResult<CertificateRevocationList> {
        let (inner, der) = load(py, data, true)?;
        Ok(CertificateRevocationList { inner, der })
    }

    /// Issue a certificate for `public_key`, signed by `issuer_private_key`.
    ///
    /// `issuer=None` produces a self-signed certificate.
    #[pyo3(signature = (
        public_key, issuer_private_key, /, *, subject, serial_number, not_valid_before,
        not_valid_after, issuer = None, ca = false, path_length = None, dns_names = Vec::new(),
        algorithm = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn build_certificate(
        &self,
        public_key: &Bound<'_, PyAny>,
        issuer_private_key: &Bound<'_, PyAny>,
        subject: &str,
        serial_number: &Bound<'_, PyInt>,
        not_valid_before: &Bound<'_, PyAny>,
        not_valid_after: &Bound<'_, PyAny>,
        issuer: Option<PyRef<'_, Certificate>>,
        ca: bool,
        path_length: Option<u8>,
        dns_names: Vec<String>,
        algorithm: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Certificate> {
        let spki = SubjectPublicKeyInfoOwned::from_der(&keys::public_spki(public_key)?)
            .map_err(value_error)?;
        let signer = Signer::new(issuer_private_key, algorithm)?;
        if path_length.is_some() && !ca {
            return Err(PyValueError::new_err("path_length requires ca=True"));
        }
        let subject = to_name(subject)?;
        let (issuer, issuer_ski) = match issuer {
            Some(issuer) => {
                check_issuer(&issuer, &signer)?;
                let certificate = issuer.inner.tbs_certificate();
                let ski = certificate
                    .get_extension::<SubjectKeyIdentifier>()
                    .map_err(value_error)?
                    .map(|(_, ski)| ski);
                (certificate.subject().clone(), ski)
            }
            None => {
                use signature::Keypair;
                use x509_cert::spki::EncodePublicKey;
                let signer_spki = signer
                    .verifying_key()
                    .to_public_key_der()
                    .map_err(value_error)?;
                if signer_spki.as_bytes() != spki.to_der().map_err(value_error)? {
                    return Err(PyValueError::new_err(
                        "self-signed certificate requires matching subject and signing keys",
                    ));
                }
                (subject.clone(), None)
            }
        };
        let validity = Validity::new(to_time(not_valid_before)?, to_time(not_valid_after)?);
        if validity.not_after.to_unix_duration() < validity.not_before.to_unix_duration() {
            return Err(PyValueError::new_err(
                "not_valid_after precedes not_valid_before",
            ));
        }
        let profile = Profile {
            issuer,
            issuer_ski,
            subject,
            ca,
            path_length,
            dns_names,
        };
        let builder = CertificateBuilder::new(profile, to_serial(serial_number)?, validity, spki)
            .map_err(value_error)?;
        Certificate::new(build(builder, &signer)?)
    }

    /// Build a PKCS#10 request for `subject`, signed by `private_key`.
    #[pyo3(signature = (private_key, /, *, subject, dns_names = Vec::new(), algorithm = None))]
    fn build_csr(
        &self,
        private_key: &Bound<'_, PyAny>,
        subject: &str,
        dns_names: Vec<String>,
        algorithm: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<CertificateSigningRequest> {
        let signer = Signer::new(private_key, algorithm)?;
        let mut builder = RequestBuilder::new(to_name(subject)?).map_err(value_error)?;
        if let Some(san) = san(&dns_names).map_err(value_error)? {
            builder.add_extension(&san).map_err(value_error)?;
        }
        CertificateSigningRequest::new(build(builder, &signer)?)
    }

    /// Build a CRL for `issuer`, signed by `issuer_private_key`.
    ///
    /// `revoked` holds `(serial_number, revocation_date)` pairs.
    #[pyo3(signature = (
        issuer, issuer_private_key, /, *, crl_number, this_update, next_update = None,
        revoked = Vec::new(), algorithm = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn build_crl(
        &self,
        issuer: PyRef<'_, Certificate>,
        issuer_private_key: &Bound<'_, PyAny>,
        crl_number: &Bound<'_, PyInt>,
        this_update: &Bound<'_, PyAny>,
        next_update: Option<&Bound<'_, PyAny>>,
        revoked: Vec<(Bound<'_, PyInt>, Bound<'_, PyAny>)>,
        algorithm: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<CertificateRevocationList> {
        let signer = Signer::new(issuer_private_key, algorithm)?;
        check_issuer(&issuer, &signer)?;
        let bits: usize = crl_number.call_method0("bit_length")?.extract()?;
        if crl_number.lt(0)? || bits > 159 {
            return Err(PyValueError::new_err("crl_number must be in [0, 2**159)"));
        }
        let bytes: Vec<u8> = crl_number
            .call_method1("to_bytes", (bits.div_ceil(8).max(1), "big"))?
            .extract()?;
        let number = CrlNumber(Uint::new(&bytes).map_err(value_error)?);
        let revoked = revoked
            .iter()
            .map(|(serial, date)| {
                Ok(RevokedCert {
                    serial_number: to_serial(serial)?,
                    revocation_date: to_time(date)?,
                    crl_entry_extensions: None,
                })
            })
            .collect::<PyResult<Vec<_>>>()?;
        let builder =
            CrlBuilder::new_with_this_update(&issuer.inner, number, to_time(this_update)?)
                .map_err(value_error)?
                .with_next_update(next_update.map(to_time).transpose()?);
        let builder = if revoked.is_empty() {
            builder
        } else {
            builder.with_certificates(revoked.into_iter())
        };
        CertificateRevocationList::new(build(builder, &signer)?)
    }
}

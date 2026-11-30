use std::sync::Mutex;

use hpke::aead::{AeadCtxR, AeadCtxS};
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::keys::{PrivateKey, PublicKey};
use super::{Aead, Kdf, Kem, hpke_error, with_aead, with_kdf, with_kem};
use crate::errors::InvalidTag;
use crate::secret::{SecretBytes, key_material};

// Contexts keep the AEAD key schedule for their lifetime, so it must be wiped on drop.
const _: fn() = || {
    fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<<hpke::aead::AesGcm128 as hpke::aead::Aead>::AeadImpl>();
    zeroize_on_drop::<<hpke::aead::AesGcm256 as hpke::aead::Aead>::AeadImpl>();
    zeroize_on_drop::<<hpke::aead::ChaCha20Poly1305 as hpke::aead::Aead>::AeadImpl>();
};

type HpkeResult<T> = Result<T, hpke::HpkeError>;

trait Sender: Send {
    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> HpkeResult<Vec<u8>>;
    fn export(&self, exporter_context: &[u8], output: &mut [u8]) -> HpkeResult<()>;
}

trait Receiver: Send {
    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> HpkeResult<Vec<u8>>;
    fn export(&self, exporter_context: &[u8], output: &mut [u8]) -> HpkeResult<()>;
}

impl<A: hpke::aead::Aead, F: hpke::kdf::Kdf, K: KemTrait> Sender for AeadCtxS<A, F, K>
where
    Self: Send,
{
    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> HpkeResult<Vec<u8>> {
        AeadCtxS::seal(self, plaintext, aad)
    }

    fn export(&self, exporter_context: &[u8], output: &mut [u8]) -> HpkeResult<()> {
        AeadCtxS::export(self, exporter_context, output)
    }
}

impl<A: hpke::aead::Aead, F: hpke::kdf::Kdf, K: KemTrait> Receiver for AeadCtxR<A, F, K>
where
    Self: Send,
{
    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> HpkeResult<Vec<u8>> {
        AeadCtxR::open(self, ciphertext, aad)
    }

    fn export(&self, exporter_context: &[u8], output: &mut [u8]) -> HpkeResult<()> {
        AeadCtxR::export(self, exporter_context, output)
    }
}

/// The mode inputs shared by the sender and receiver: PSK bundle and sender identity.
struct Mode<'a, Identity> {
    info: &'a [u8],
    psk: Option<PskBundle<'a>>,
    identity: Option<Identity>,
}

fn mode<'a, Identity>(
    suite: &CipherSuite,
    info: &'a [u8],
    psk: Option<&'a Bound<'_, PyAny>>,
    psk_id: Option<&'a [u8]>,
    identity: Option<Identity>,
) -> PyResult<Mode<'a, Identity>> {
    let psk = psk.map(key_material).transpose()?;
    // hpke 0.15.2 panics on one-stage KDF inputs longer than u16::MAX bytes.
    let too_long = |input: Option<&[u8]>| input.is_some_and(|input| input.len() > u16::MAX.into());
    if suite.kdf.is_one_stage() && [Some(info), psk, psk_id].into_iter().any(too_long) {
        return Err(PyValueError::new_err(
            "info, psk and psk_id must be at most 65535 bytes with SHAKE or TurboSHAKE KDFs",
        ));
    }
    let psk = match (psk, psk_id) {
        (None, None) => None,
        (Some(psk), Some(psk_id)) if !psk.is_empty() && !psk_id.is_empty() => {
            Some(PskBundle::new(psk, psk_id).map_err(hpke_error)?)
        }
        _ => {
            return Err(PyValueError::new_err(
                "psk and psk_id must be given together and must not be empty",
            ));
        }
    };
    if identity.is_some() && !suite.kem.supports_auth() {
        return Err(PyValueError::new_err("auth modes require a DHKEM"));
    }
    Ok(Mode {
        info,
        psk,
        identity,
    })
}

fn setup_sender<A, F, K>(
    kem: Kem,
    public_key: &PublicKey,
    mode: Mode<'_, &PrivateKey>,
) -> PyResult<(Vec<u8>, Box<dyn Sender>)>
where
    A: hpke::aead::Aead,
    F: hpke::kdf::Kdf,
    K: KemTrait<PrivateKey: Send + Sync + 'static, PublicKey: Send + Sync + 'static>,
    AeadCtxS<A, F, K>: Send + 'static,
{
    let recipient = public_key.get::<K>(kem)?;
    let identity = match mode.identity {
        Some(key) => {
            let (private, public) = key.keypair::<K>(kem)?;
            Some((private.clone(), public.clone()))
        }
        None => None,
    };
    let op_mode = match (identity, mode.psk) {
        (None, None) => OpModeS::Base,
        (None, Some(psk)) => OpModeS::Psk(psk),
        (Some(identity), None) => OpModeS::Auth(identity),
        (Some(identity), Some(psk)) => OpModeS::AuthPsk(identity, psk),
    };
    let (enc, context) =
        hpke::setup_sender::<A, F, K>(&op_mode, recipient, mode.info).map_err(hpke_error)?;
    Ok((enc.to_bytes().to_vec(), Box::new(context)))
}

fn setup_receiver<A, F, K>(
    kem: Kem,
    private_key: &PrivateKey,
    enc: &[u8],
    mode: Mode<'_, &PublicKey>,
) -> PyResult<Box<dyn Receiver>>
where
    A: hpke::aead::Aead,
    F: hpke::kdf::Kdf,
    K: KemTrait<PrivateKey: Send + Sync + 'static, PublicKey: Send + Sync + 'static>,
    AeadCtxR<A, F, K>: Send + 'static,
{
    let (recipient, _) = private_key.keypair::<K>(kem)?;
    let enc = K::EncappedKey::from_bytes(enc)
        .map_err(|_| InvalidTag::new_err("invalid encapsulated key"))?;
    let identity = mode
        .identity
        .map(|key| key.get::<K>(kem).cloned())
        .transpose()?;
    let op_mode = match (identity, mode.psk) {
        (None, None) => OpModeR::Base,
        (None, Some(psk)) => OpModeR::Psk(psk),
        (Some(identity), None) => OpModeR::Auth(identity),
        (Some(identity), Some(psk)) => OpModeR::AuthPsk(identity, psk),
    };
    let context =
        hpke::setup_receiver::<A, F, K>(&op_mode, recipient, &enc, mode.info).map_err(|error| {
            match error {
                hpke::HpkeError::DecapError => InvalidTag::new_err("invalid encapsulated key"),
                error => hpke_error(error),
            }
        })?;
    Ok(Box::new(context))
}

fn check_export_length(length: usize) -> PyResult<()> {
    // No supported KDF exports more than 65535 bytes; checking first avoids a huge allocation.
    if length > u16::MAX.into() {
        return Err(PyValueError::new_err(
            "export length must be at most 65535 bytes",
        ));
    }
    Ok(())
}

fn export<'py>(
    py: Python<'py>,
    exporter_context: &[u8],
    length: usize,
    export: impl FnOnce(&[u8], &mut [u8]) -> HpkeResult<()>,
) -> PyResult<Bound<'py, PyBytes>> {
    check_export_length(length)?;
    PyBytes::new_with(py, length, |output| {
        export(exporter_context, output).map_err(hpke_error)
    })
}

fn export_secret(
    exporter_context: &[u8],
    length: usize,
    export: impl FnOnce(&[u8], &mut [u8]) -> HpkeResult<()>,
) -> PyResult<SecretBytes> {
    check_export_length(length)?;
    let mut output = Zeroizing::new(vec![0; length]);
    export(exporter_context, &mut output).map_err(hpke_error)?;
    Ok(SecretBytes(output))
}

fn require_encryption(aead: Aead) -> PyResult<()> {
    if aead == Aead::ExportOnly {
        return Err(PyValueError::new_err(
            "EXPORT_ONLY suites cannot encrypt or decrypt",
        ));
    }
    Ok(())
}

/// An HPKE ciphersuite: one KEM, one KDF and one AEAD (RFC 9180 §5).
#[pyclass(name = "CipherSuite", module = "oxcrypto.hpke", frozen, eq, hash)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CipherSuite {
    #[pyo3(get)]
    kem: Kem,
    #[pyo3(get)]
    kdf: Kdf,
    #[pyo3(get)]
    aead: Aead,
}

impl CipherSuite {
    fn sender(
        &self,
        py: Python<'_>,
        public_key: &PublicKey,
        mode: Mode<'_, &PrivateKey>,
    ) -> PyResult<(Vec<u8>, SenderContext)> {
        let (kem, kdf, aead) = (self.kem, self.kdf, self.aead);
        let (enc, context) = py.detach(|| {
            with_kem!(kem, K => with_kdf!(kdf, F => with_aead!(aead, A => {
                setup_sender::<A, F, K>(kem, public_key, mode)
            })))
        })?;
        Ok((
            enc,
            SenderContext {
                aead,
                context: Mutex::new(context),
            },
        ))
    }

    fn receiver(
        &self,
        py: Python<'_>,
        private_key: &PrivateKey,
        enc: &[u8],
        mode: Mode<'_, &PublicKey>,
    ) -> PyResult<ReceiverContext> {
        let (kem, kdf, aead) = (self.kem, self.kdf, self.aead);
        let context = py.detach(|| {
            with_kem!(kem, K => with_kdf!(kdf, F => with_aead!(aead, A => {
                setup_receiver::<A, F, K>(kem, private_key, enc, mode)
            })))
        })?;
        Ok(ReceiverContext {
            aead,
            context: Mutex::new(context),
        })
    }
}

#[pymethods]
impl CipherSuite {
    #[new]
    #[pyo3(signature = (kem, kdf, aead, /))]
    fn new(kem: Kem, kdf: Kdf, aead: Aead) -> PyResult<Self> {
        if kdf.is_one_stage() && aead == Aead::ExportOnly {
            // hpke 0.15.2 panics in its one-stage key schedule for this combination.
            return Err(PyValueError::new_err(
                "EXPORT_ONLY with SHAKE or TurboSHAKE KDFs is not supported yet",
            ));
        }
        Ok(Self { kem, kdf, aead })
    }

    /// Set up a sender context and return `(enc, context)`.
    #[pyo3(signature = (public_key, /, *, info = b"".as_slice(), psk = None, psk_id = None, sender_key = None))]
    fn setup_sender<'py>(
        &self,
        py: Python<'py>,
        public_key: &PublicKey,
        info: &[u8],
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_key: Option<PyRef<'_, PrivateKey>>,
    ) -> PyResult<(Bound<'py, PyBytes>, SenderContext)> {
        let mode = mode(self, info, psk, psk_id, sender_key.as_deref())?;
        let (enc, context) = self.sender(py, public_key, mode)?;
        Ok((PyBytes::new(py, &enc), context))
    }

    /// Set up a receiver context from the sender's `enc`.
    #[pyo3(signature = (private_key, enc, /, *, info = b"".as_slice(), psk = None, psk_id = None, sender_public_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn setup_receiver(
        &self,
        py: Python<'_>,
        private_key: &PrivateKey,
        enc: &[u8],
        info: &[u8],
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_public_key: Option<PyRef<'_, PublicKey>>,
    ) -> PyResult<ReceiverContext> {
        let mode = mode(self, info, psk, psk_id, sender_public_key.as_deref())?;
        self.receiver(py, private_key, enc, mode)
    }

    /// Encrypt one message to `public_key` and return `(enc, ciphertext)`.
    #[pyo3(name = "encrypt", signature = (public_key, plaintext, /, *, info = b"".as_slice(), associated_data = crate::data::Data::EMPTY, psk = None, psk_id = None, sender_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn seal<'py>(
        &self,
        py: Python<'py>,
        public_key: &PublicKey,
        plaintext: crate::data::Data<'_>,
        info: &[u8],
        associated_data: crate::data::Data<'_>,
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_key: Option<PyRef<'_, PrivateKey>>,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        require_encryption(self.aead)?;
        let mode = mode(self, info, psk, psk_id, sender_key.as_deref())?;
        let (enc, context) = self.sender(py, public_key, mode)?;
        Ok((
            PyBytes::new(py, &enc),
            context.seal(py, plaintext, associated_data)?,
        ))
    }

    /// Decrypt one message sealed to `private_key`.
    #[pyo3(name = "decrypt", signature = (private_key, enc, ciphertext, /, *, info = b"".as_slice(), associated_data = crate::data::Data::EMPTY, psk = None, psk_id = None, sender_public_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn open<'py>(
        &self,
        py: Python<'py>,
        private_key: &PrivateKey,
        enc: &[u8],
        ciphertext: crate::data::Data<'_>,
        info: &[u8],
        associated_data: crate::data::Data<'_>,
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_public_key: Option<PyRef<'_, PublicKey>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        require_encryption(self.aead)?;
        let mode = mode(self, info, psk, psk_id, sender_public_key.as_deref())?;
        self.receiver(py, private_key, enc, mode)?
            .open(py, ciphertext, associated_data)
    }

    /// Derive an exported secret for `public_key` and return `(enc, secret)` (SendExport).
    #[pyo3(signature = (public_key, exporter_context, length, /, *, info = b"".as_slice(), psk = None, psk_id = None, sender_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn send_export<'py>(
        &self,
        py: Python<'py>,
        public_key: &PublicKey,
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
        info: &[u8],
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_key: Option<PyRef<'_, PrivateKey>>,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let mode = mode(self, info, psk, psk_id, sender_key.as_deref())?;
        let (enc, context) = self.sender(py, public_key, mode)?;
        Ok((
            PyBytes::new(py, &enc),
            context.export(py, exporter_context, length)?,
        ))
    }

    /// Derive the exported secret matching `send_export` (ReceiveExport).
    #[pyo3(signature = (private_key, enc, exporter_context, length, /, *, info = b"".as_slice(), psk = None, psk_id = None, sender_public_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn receive_export<'py>(
        &self,
        py: Python<'py>,
        private_key: &PrivateKey,
        enc: &[u8],
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
        info: &[u8],
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_public_key: Option<PyRef<'_, PublicKey>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mode = mode(self, info, psk, psk_id, sender_public_key.as_deref())?;
        self.receiver(py, private_key, enc, mode)?
            .export(py, exporter_context, length)
    }

    /// Return the encapsulation and an opaque exported secret.
    #[pyo3(signature = (public_key, exporter_context, length, /, *, info = b"".as_slice(), psk = None, psk_id = None, sender_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn send_export_secret<'py>(
        &self,
        py: Python<'py>,
        public_key: &PublicKey,
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
        info: &[u8],
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_key: Option<PyRef<'_, PrivateKey>>,
    ) -> PyResult<(Bound<'py, PyBytes>, SecretBytes)> {
        let (enc, context) = self.setup_sender(py, public_key, info, psk, psk_id, sender_key)?;
        Ok((enc, context.export_secret(exporter_context, length)?))
    }

    /// Recover the opaque secret from `send_export_secret`.
    #[pyo3(signature = (private_key, enc, exporter_context, length, /, *, info = b"".as_slice(), psk = None, psk_id = None, sender_public_key = None))]
    #[allow(clippy::too_many_arguments)]
    fn receive_export_secret(
        &self,
        py: Python<'_>,
        private_key: &PrivateKey,
        enc: &[u8],
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
        info: &[u8],
        psk: Option<&Bound<'_, PyAny>>,
        psk_id: Option<&[u8]>,
        sender_public_key: Option<PyRef<'_, PublicKey>>,
    ) -> PyResult<SecretBytes> {
        self.setup_receiver(py, private_key, enc, info, psk, psk_id, sender_public_key)?
            .export_secret(exporter_context, length)
    }
}

/// The sender's encryption context. It cannot be copied or pickled.
#[pyclass(name = "SenderContext", module = "oxcrypto.hpke", frozen)]
pub(crate) struct SenderContext {
    aead: Aead,
    context: Mutex<Box<dyn Sender>>,
}

/// The receiver's decryption context. It cannot be copied or pickled.
#[pyclass(name = "ReceiverContext", module = "oxcrypto.hpke", frozen)]
pub(crate) struct ReceiverContext {
    aead: Aead,
    context: Mutex<Box<dyn Receiver>>,
}

#[pymethods]
impl SenderContext {
    /// Encrypt the next message in sequence.
    #[pyo3(name = "encrypt", signature = (plaintext, /, *, associated_data = crate::data::Data::EMPTY))]
    fn seal<'py>(
        &self,
        py: Python<'py>,
        plaintext: crate::data::Data<'_>,
        associated_data: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        require_encryption(self.aead)?;
        let mut guard = self.context.lock().expect("HPKE context lock poisoned");
        let context = &mut **guard;
        let ciphertext = py
            .detach(|| context.seal(&plaintext, &associated_data))
            .map_err(hpke_error)?;
        Ok(PyBytes::new(py, &ciphertext))
    }

    /// Derive `length` bytes from the exporter secret (RFC 9180 §5.3).
    #[pyo3(signature = (exporter_context, length, /))]
    fn export<'py>(
        &self,
        py: Python<'py>,
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let context = self.context.lock().expect("HPKE context lock poisoned");
        export(py, exporter_context, length, |info, output| {
            context.export(info, output)
        })
    }

    /// Derive an opaque secret for use by another cryptographic operation.
    #[pyo3(signature = (exporter_context, length, /))]
    fn export_secret(
        &self,
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<SecretBytes> {
        let context = self.context.lock().expect("HPKE context lock poisoned");
        export_secret(exporter_context, length, |info, output| {
            context.export(info, output)
        })
    }
}

#[pymethods]
impl ReceiverContext {
    /// Decrypt the next message in sequence. A failed open does not advance the sequence.
    #[pyo3(name = "decrypt", signature = (ciphertext, /, *, associated_data = crate::data::Data::EMPTY))]
    fn open<'py>(
        &self,
        py: Python<'py>,
        ciphertext: crate::data::Data<'_>,
        associated_data: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        require_encryption(self.aead)?;
        let mut guard = self.context.lock().expect("HPKE context lock poisoned");
        let context = &mut **guard;
        let plaintext = py
            .detach(|| {
                context
                    .open(&ciphertext, &associated_data)
                    .map(Zeroizing::new)
            })
            .map_err(hpke_error)?;
        Ok(PyBytes::new(py, &plaintext))
    }

    /// Derive `length` bytes from the exporter secret (RFC 9180 §5.3).
    #[pyo3(signature = (exporter_context, length, /))]
    fn export<'py>(
        &self,
        py: Python<'py>,
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let context = self.context.lock().expect("HPKE context lock poisoned");
        export(py, exporter_context, length, |info, output| {
            context.export(info, output)
        })
    }

    /// Derive an opaque secret for use by another cryptographic operation.
    #[pyo3(signature = (exporter_context, length, /))]
    fn export_secret(
        &self,
        exporter_context: &[u8],
        #[pyo3(from_py_with = crate::int::length)] length: usize,
    ) -> PyResult<SecretBytes> {
        let context = self.context.lock().expect("HPKE context lock poisoned");
        export_secret(exporter_context, length, |info, output| {
            context.export(info, output)
        })
    }
}

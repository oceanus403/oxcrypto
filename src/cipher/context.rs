use std::sync::Mutex;

use block_padding::{AnsiX923, Iso7816, Iso10126, Padding as _, Pkcs7};
use cipher::array::Array;
use cipher::typenum::{U1, Unsigned};
use cipher::{
    BlockModeDecrypt, BlockModeEncrypt, StreamCipher, StreamCipherCoreWrapper, StreamCipherSeek,
    common::InnerInit,
};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use super::block::{Block, Cipher, Sizes, Visit, inner_iv, new_cipher, value_error};
use super::ctr::Ctr;

/// A block mode that processes whole blocks.
pub(crate) trait Blocks: Send {
    fn block_size(&self) -> usize;
    fn process(&mut self, data: &mut [u8]);
}

/// A mode that processes data of any length.
pub(crate) trait Stream: Send {
    fn apply(&mut self, data: &mut [u8]) -> PyResult<()>;
}

/// A stream mode with a seekable keystream position.
pub(crate) trait Seekable: Stream {
    fn seek(&mut self, position: u64) -> PyResult<()>;
    fn position(&self) -> PyResult<u64>;
}

pub(crate) struct Enc<M>(pub(crate) M);
pub(crate) struct Dec<M>(pub(crate) M);
pub(crate) struct Keystream<S>(pub(crate) S);

impl<M: BlockModeEncrypt + Send> Blocks for Enc<M> {
    fn block_size(&self) -> usize {
        M::BlockSize::USIZE
    }

    fn process(&mut self, data: &mut [u8]) {
        self.0.encrypt_blocks(Array::slice_as_chunks_mut(data).0);
    }
}

impl<M: BlockModeDecrypt + Send> Blocks for Dec<M> {
    fn block_size(&self) -> usize {
        M::BlockSize::USIZE
    }

    fn process(&mut self, data: &mut [u8]) {
        self.0.decrypt_blocks(Array::slice_as_chunks_mut(data).0);
    }
}

// CFB-8 is a block mode over one-byte blocks, so it accepts any length.
impl<M: BlockModeEncrypt<BlockSize = U1> + Send> Stream for Enc<M> {
    fn apply(&mut self, data: &mut [u8]) -> PyResult<()> {
        self.0.encrypt_blocks(Array::slice_as_chunks_mut(data).0);
        Ok(())
    }
}

impl<M: BlockModeDecrypt<BlockSize = U1> + Send> Stream for Dec<M> {
    fn apply(&mut self, data: &mut [u8]) -> PyResult<()> {
        self.0.decrypt_blocks(Array::slice_as_chunks_mut(data).0);
        Ok(())
    }
}

impl<C: Block> Stream for cfb_mode::BufEncryptor<C> {
    fn apply(&mut self, data: &mut [u8]) -> PyResult<()> {
        self.encrypt(data);
        Ok(())
    }
}

impl<C: Block> Stream for cfb_mode::BufDecryptor<C> {
    fn apply(&mut self, data: &mut [u8]) -> PyResult<()> {
        self.decrypt(data);
        Ok(())
    }
}

impl<S: StreamCipher + Send> Stream for Keystream<S> {
    fn apply(&mut self, data: &mut [u8]) -> PyResult<()> {
        self.0
            .try_apply_keystream(data)
            .map_err(|_| value_error("keystream exhausted"))
    }
}

impl<S: StreamCipher + StreamCipherSeek + Send> Seekable for Keystream<S> {
    fn seek(&mut self, position: u64) -> PyResult<()> {
        self.0
            .try_seek(position)
            .map_err(|_| value_error("position is beyond the end of the keystream"))
    }

    fn position(&self) -> PyResult<u64> {
        self.0
            .try_current_pos()
            .map_err(|_| value_error("position does not fit in 64 bits"))
    }
}

/// Padding schemes for block modes.
#[pyclass(module = "oxcrypto.cipher", frozen, eq, from_py_object)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Padding {
    #[pyo3(name = "PKCS7")]
    Pkcs7,
    #[pyo3(name = "ISO10126")]
    Iso10126,
    #[pyo3(name = "ISO7816")]
    Iso7816,
    #[pyo3(name = "ANSI_X923")]
    AnsiX923,
    #[pyo3(name = "NONE")]
    Unpadded,
}

impl Padding {
    fn pad(self, block: &mut [u8], position: usize) {
        match self {
            Self::Pkcs7 => Pkcs7::raw_pad(block, position),
            Self::Iso10126 => Iso10126::raw_pad(block, position),
            Self::Iso7816 => Iso7816::raw_pad(block, position),
            Self::AnsiX923 => AnsiX923::raw_pad(block, position),
            Self::Unpadded => {}
        }
    }

    fn unpad(self, block: &[u8]) -> PyResult<usize> {
        match self {
            Self::Pkcs7 => Pkcs7::raw_unpad(block),
            Self::Iso10126 => Iso10126::raw_unpad(block),
            Self::Iso7816 => Iso7816::raw_unpad(block),
            Self::AnsiX923 => AnsiX923::raw_unpad(block),
            Self::Unpadded => Ok(block),
        }
        .map(<[u8]>::len)
        .map_err(|_| value_error("invalid padding"))
    }
}

/// Grows `buffer` without leaving an unzeroized copy of its contents behind.
fn reserve(buffer: &mut Zeroizing<Vec<u8>>, additional: usize) {
    if buffer.capacity() - buffer.len() < additional {
        let capacity = (buffer.len() + additional).max(buffer.capacity() * 2);
        let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
        grown.extend_from_slice(buffer);
        *buffer = grown;
    }
}

enum Engine {
    Block {
        mode: Box<dyn Blocks>,
        padding: Padding,
        decrypt: bool,
        buffer: Zeroizing<Vec<u8>>,
    },
    Stream(Box<dyn Stream>),
}

impl Engine {
    fn update(&mut self, data: &[u8]) -> PyResult<Zeroizing<Vec<u8>>> {
        match self {
            Self::Block {
                mode,
                padding,
                decrypt,
                buffer,
            } => {
                reserve(buffer, data.len());
                buffer.extend_from_slice(data);
                let block_size = mode.block_size();
                let mut ready = buffer.len() / block_size * block_size;
                // A padded decryption keeps the last block back for `finalize`.
                if *decrypt && *padding != Padding::Unpadded && ready == buffer.len() {
                    ready = ready.saturating_sub(block_size);
                }
                let mut output = Zeroizing::new(buffer.drain(..ready).collect::<Vec<u8>>());
                mode.process(&mut output);
                Ok(output)
            }
            Self::Stream(stream) => {
                let mut output = Zeroizing::new(data.to_vec());
                stream.apply(&mut output)?;
                Ok(output)
            }
        }
    }

    fn finalize(&mut self) -> PyResult<Zeroizing<Vec<u8>>> {
        let Self::Block {
            mode,
            padding,
            decrypt,
            buffer,
        } = self
        else {
            return Ok(Zeroizing::new(Vec::new()));
        };
        let block_size = mode.block_size();
        let mut output = Zeroizing::new(std::mem::take(&mut **buffer));
        if *padding == Padding::Unpadded {
            return if output.is_empty() {
                Ok(output)
            } else {
                Err(value_error(
                    "data length is not a multiple of the block size",
                ))
            };
        }
        if *decrypt {
            if output.len() != block_size {
                return Err(value_error(
                    "data length is not a multiple of the block size",
                ));
            }
            mode.process(&mut output);
            let length = padding.unpad(&output)?;
            output.truncate(length);
        } else {
            let position = output.len();
            reserve(&mut output, block_size - position);
            output.resize(block_size, 0);
            padding.pad(&mut output, position);
            mode.process(&mut output);
        }
        Ok(output)
    }
}

/// A single-use encryption or decryption context.
#[pyclass(module = "oxcrypto.cipher", frozen)]
pub(crate) struct CipherContext(Mutex<Option<Engine>>);

impl CipherContext {
    fn run<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        finalize: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = py.detach(|| {
            let mut state = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
            let engine = state
                .as_mut()
                .ok_or_else(|| value_error("context is already finalized"))?;
            let output = engine.update(data);
            if !finalize {
                return output;
            }
            let mut output = output?;
            let last = engine.finalize();
            *state = None;
            let last = last?;
            reserve(&mut output, last.len());
            output.extend_from_slice(&last);
            Ok(output)
        })?;
        Ok(PyBytes::new(py, &output))
    }

    pub(crate) fn one_shot<'py>(
        self,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, data, true)
    }
}

#[pymethods]
impl CipherContext {
    /// Process more data and return any output that is ready.
    #[pyo3(signature = (data, /))]
    fn update<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, data, false)
    }

    /// Process the remaining buffered data and close the context.
    fn finalize<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        self.run(py, &[], true)
    }
}

/// A seekable counter-mode context; encryption and decryption are the same operation.
#[pyclass(module = "oxcrypto.cipher", frozen)]
pub(crate) struct SeekableContext(Mutex<Box<dyn Seekable>>);

impl SeekableContext {
    pub(crate) fn new(stream: Box<dyn Seekable>) -> Self {
        Self(Mutex::new(stream))
    }

    fn with<R: Send>(&self, py: Python<'_>, f: impl FnOnce(&mut dyn Seekable) -> R + Send) -> R {
        py.detach(|| f(&mut **self.0.lock().unwrap_or_else(|poison| poison.into_inner())))
    }

    pub(crate) fn one_shot<'py>(
        self,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.update(py, data)
    }
}

#[pymethods]
impl SeekableContext {
    /// Apply the keystream to data and return the result.
    #[pyo3(signature = (data, /))]
    fn update<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let output = self.with(py, |stream| {
            let mut output = Zeroizing::new(data.to_vec());
            stream.apply(&mut output).map(|()| output)
        })?;
        Ok(PyBytes::new(py, &output))
    }

    /// Move to a byte offset in the keystream.
    #[pyo3(signature = (offset, /))]
    fn seek(
        &self,
        py: Python<'_>,
        #[pyo3(from_py_with = crate::int::extract)] offset: i128,
    ) -> PyResult<()> {
        let offset = u64::try_from(offset)
            .map_err(|_| value_error("offset must be a 64-bit unsigned integer"))?;
        self.with(py, |stream| stream.seek(offset))
    }

    /// Current byte offset in the keystream.
    #[getter]
    fn position(&self, py: Python<'_>) -> PyResult<u64> {
        self.with(py, |stream| stream.position())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum BlockMode {
    Cbc,
    Ecb,
    Pcbc,
    Ige,
}

#[derive(Clone, Copy)]
pub(crate) enum StreamMode {
    Cfb,
    Cfb8,
    Ofb,
}

struct BuildBlocks<'a> {
    mode: BlockMode,
    decrypt: bool,
    key: &'a [u8],
    iv: &'a [u8],
}

impl Visit for BuildBlocks<'_> {
    type Output = PyResult<Box<dyn Blocks>>;

    fn visit<C: Block>(self) -> Self::Output {
        let cipher = new_cipher::<C>(self.key)?;
        let iv = self.iv;
        Ok(match (self.mode, self.decrypt) {
            (BlockMode::Cbc, false) => Box::new(Enc(inner_iv::<cbc::Encryptor<C>>(cipher, iv)?)),
            (BlockMode::Cbc, true) => Box::new(Dec(inner_iv::<cbc::Decryptor<C>>(cipher, iv)?)),
            (BlockMode::Pcbc, false) => Box::new(Enc(inner_iv::<pcbc::Encryptor<C>>(cipher, iv)?)),
            (BlockMode::Pcbc, true) => Box::new(Dec(inner_iv::<pcbc::Decryptor<C>>(cipher, iv)?)),
            (BlockMode::Ecb, false) => Box::new(Enc(ecb::Encryptor::<C>::inner_init(cipher))),
            (BlockMode::Ecb, true) => Box::new(Dec(ecb::Decryptor::<C>::inner_init(cipher))),
            (BlockMode::Ige, decrypt) => return C::BlockSize::ige(decrypt, cipher, iv),
        })
    }
}

struct BuildStream<'a> {
    mode: StreamMode,
    decrypt: bool,
    key: &'a [u8],
    iv: &'a [u8],
}

impl Visit for BuildStream<'_> {
    type Output = PyResult<Box<dyn Stream>>;

    fn visit<C: Block>(self) -> Self::Output {
        let cipher = new_cipher::<C>(self.key)?;
        let iv = self.iv;
        Ok(match (self.mode, self.decrypt) {
            (StreamMode::Cfb, false) => {
                Box::new(inner_iv::<cfb_mode::BufEncryptor<C>>(cipher, iv)?)
            }
            (StreamMode::Cfb, true) => Box::new(inner_iv::<cfb_mode::BufDecryptor<C>>(cipher, iv)?),
            (StreamMode::Cfb8, false) => Box::new(Enc(inner_iv::<cfb8::Encryptor<C>>(cipher, iv)?)),
            (StreamMode::Cfb8, true) => Box::new(Dec(inner_iv::<cfb8::Decryptor<C>>(cipher, iv)?)),
            (StreamMode::Ofb, _) => {
                Box::new(Keystream(StreamCipherCoreWrapper::from_core(inner_iv::<
                    ofb::OfbCore<C>,
                >(
                    cipher, iv
                )?)))
            }
        })
    }
}

struct BuildCtr<'a> {
    flavor: Ctr,
    key: &'a [u8],
    iv: &'a [u8],
}

impl Visit for BuildCtr<'_> {
    type Output = PyResult<Box<dyn Seekable>>;

    fn visit<C: Block>(self) -> Self::Output {
        C::BlockSize::ctr(self.flavor, new_cipher::<C>(self.key)?, self.iv)
    }
}

pub(crate) fn block_context(
    cipher: &Bound<'_, PyAny>,
    mode: BlockMode,
    decrypt: bool,
    key: &[u8],
    iv: &[u8],
    padding: Padding,
) -> PyResult<CipherContext> {
    let mode = Cipher::extract(cipher)?.visit(BuildBlocks {
        mode,
        decrypt,
        key,
        iv,
    })?;
    Ok(CipherContext(Mutex::new(Some(Engine::Block {
        mode,
        padding,
        decrypt,
        buffer: Zeroizing::new(Vec::new()),
    }))))
}

pub(crate) fn stream_context(
    cipher: &Bound<'_, PyAny>,
    mode: StreamMode,
    decrypt: bool,
    key: &[u8],
    iv: &[u8],
) -> PyResult<CipherContext> {
    let stream = Cipher::extract(cipher)?.visit(BuildStream {
        mode,
        decrypt,
        key,
        iv,
    })?;
    Ok(CipherContext(Mutex::new(Some(Engine::Stream(stream)))))
}

pub(crate) fn ctr_context(
    cipher: &Bound<'_, PyAny>,
    flavor: Ctr,
    key: &[u8],
    iv: &[u8],
) -> PyResult<SeekableContext> {
    let stream = Cipher::extract(cipher)?.visit(BuildCtr { flavor, key, iv })?;
    Ok(SeekableContext::new(stream))
}

macro_rules! block_mode {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal, $mode:ident) => {
        $(#[$meta])*
        #[::pyo3::pyclass(name = $python_name, module = $python_module, frozen, eq)]
        #[derive(Clone, Copy, PartialEq)]
        pub(crate) enum $name {
            #[pyo3(name = $python_name)]
            Mode,
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Encrypt data in one call.
            #[pyo3(signature = (key, data, /, *, cipher, iv, padding = $crate::cipher::context::Padding::Pkcs7))]
            fn encrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &[u8],
                data: &[u8],
                cipher: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                iv: &[u8],
                padding: $crate::cipher::context::Padding,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.encryptor(key, cipher, iv, padding)?.one_shot(py, data)
            }

            /// Decrypt data in one call.
            #[pyo3(signature = (key, data, /, *, cipher, iv, padding = $crate::cipher::context::Padding::Pkcs7))]
            fn decrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &[u8],
                data: &[u8],
                cipher: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                iv: &[u8],
                padding: $crate::cipher::context::Padding,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.decryptor(key, cipher, iv, padding)?.one_shot(py, data)
            }

            /// Start a single-use encryption context.
            #[pyo3(signature = (key, /, *, cipher, iv, padding = $crate::cipher::context::Padding::Pkcs7))]
            fn encryptor(
                &self,
                key: &[u8],
                cipher: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                iv: &[u8],
                padding: $crate::cipher::context::Padding,
            ) -> ::pyo3::PyResult<$crate::cipher::context::CipherContext> {
                $crate::cipher::context::block_context(
                    cipher,
                    $crate::cipher::context::BlockMode::$mode,
                    false,
                    key,
                    iv,
                    padding,
                )
            }

            /// Start a single-use decryption context.
            #[pyo3(signature = (key, /, *, cipher, iv, padding = $crate::cipher::context::Padding::Pkcs7))]
            fn decryptor(
                &self,
                key: &[u8],
                cipher: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                iv: &[u8],
                padding: $crate::cipher::context::Padding,
            ) -> ::pyo3::PyResult<$crate::cipher::context::CipherContext> {
                $crate::cipher::context::block_context(
                    cipher,
                    $crate::cipher::context::BlockMode::$mode,
                    true,
                    key,
                    iv,
                    padding,
                )
            }
        }
    };
}

pub(crate) use block_mode;

macro_rules! stream_mode {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal, $mode:ident) => {
        $(#[$meta])*
        #[::pyo3::pyclass(name = $python_name, module = $python_module, frozen, eq)]
        #[derive(Clone, Copy, PartialEq)]
        pub(crate) enum $name {
            #[pyo3(name = $python_name)]
            Mode,
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Encrypt data in one call.
            #[pyo3(signature = (key, data, /, *, cipher, iv))]
            fn encrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &[u8],
                data: &[u8],
                cipher: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                iv: &[u8],
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.encryptor(key, cipher, iv)?.one_shot(py, data)
            }

            /// Decrypt data in one call.
            #[pyo3(signature = (key, data, /, *, cipher, iv))]
            fn decrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &[u8],
                data: &[u8],
                cipher: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                iv: &[u8],
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.decryptor(key, cipher, iv)?.one_shot(py, data)
            }

            /// Start a single-use encryption context.
            #[pyo3(signature = (key, /, *, cipher, iv))]
            fn encryptor(
                &self,
                key: &[u8],
                cipher: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                iv: &[u8],
            ) -> ::pyo3::PyResult<$crate::cipher::context::CipherContext> {
                $crate::cipher::context::stream_context(
                    cipher,
                    $crate::cipher::context::StreamMode::$mode,
                    false,
                    key,
                    iv,
                )
            }

            /// Start a single-use decryption context.
            #[pyo3(signature = (key, /, *, cipher, iv))]
            fn decryptor(
                &self,
                key: &[u8],
                cipher: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                iv: &[u8],
            ) -> ::pyo3::PyResult<$crate::cipher::context::CipherContext> {
                $crate::cipher::context::stream_context(
                    cipher,
                    $crate::cipher::context::StreamMode::$mode,
                    true,
                    key,
                    iv,
                )
            }
        }
    };
}

pub(crate) use stream_mode;

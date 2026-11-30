use std::marker::PhantomData;
use std::ops::Mul;

use digest::array::{Array, ArraySize};
use digest::common::KeySizeUser;
use digest::consts::{U8, U16, U24, U32, U48, U64};
use digest::typenum::Unsigned;
use digest::{KeyInit, Mac};
use hmac::{Hmac, SimpleHmac};
use kbkdf::{Counter, DoublePipeline, Feedback, Kbkdf as _, Params, sealed::R};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroize;

use super::support;

/// Output size marker: `kbkdf` takes the output length as a type parameter.
struct Output<N>(PhantomData<N>);

impl<N: ArraySize> KeySizeUser for Output<N> {
    type KeySize = N;
}

#[derive(Clone, Copy)]
enum Mode<'a> {
    Counter,
    Feedback(Option<&'a [u8]>),
    DoublePipeline,
}

fn derive_into<Prf, N, Bits>(
    mode: Mode<'_>,
    params: Params<'_, '_, '_>,
    output: &mut [u8],
) -> Result<(), kbkdf::Error>
where
    Prf: Mac + KeyInit,
    Prf::OutputSize: ArraySize + Mul<U8>,
    <Prf::OutputSize as Mul<U8>>::Output: Unsigned,
    N: ArraySize + Mul<U8>,
    <N as Mul<U8>>::Output: Unsigned,
    Bits: R,
{
    let mut key = match mode {
        Mode::Counter => Counter::<Prf, Output<N>, Bits>::default().derive(params),
        Mode::Feedback(iv) => {
            // The IV length is checked against the PRF output size before dispatch.
            let iv = iv.map(|iv| <&Array<u8, Prf::OutputSize>>::try_from(iv).unwrap());
            Feedback::<Prf, Output<N>, Bits>::new(iv).derive(params)
        }
        Mode::DoublePipeline => DoublePipeline::<Prf, Output<N>, Bits>::default().derive(params),
    }?;
    output.copy_from_slice(&key);
    key.as_mut_slice().zeroize();
    Ok(())
}

fn with_counter_bits<Prf, N>(
    counter_bits: u128,
    mode: Mode<'_>,
    params: Params<'_, '_, '_>,
    output: &mut [u8],
) -> Result<(), kbkdf::Error>
where
    Prf: Mac + KeyInit,
    Prf::OutputSize: ArraySize + Mul<U8>,
    <Prf::OutputSize as Mul<U8>>::Output: Unsigned,
    N: ArraySize + Mul<U8>,
    <N as Mul<U8>>::Output: Unsigned,
{
    match counter_bits {
        8 => derive_into::<Prf, N, U8>(mode, params, output),
        16 => derive_into::<Prf, N, U16>(mode, params, output),
        24 => derive_into::<Prf, N, U24>(mode, params, output),
        _ => derive_into::<Prf, N, U32>(mode, params, output),
    }
}

trait OutputBuffer<'py>: Sized {
    fn derive<E: std::fmt::Display>(
        py: Python<'py>,
        length: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E> + Send,
    ) -> PyResult<Self>;
}

impl<'py> OutputBuffer<'py> for Bound<'py, PyBytes> {
    fn derive<E: std::fmt::Display>(
        py: Python<'py>,
        length: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E> + Send,
    ) -> PyResult<Self> {
        support::derive(py, length, fill)
    }
}

impl<'py> OutputBuffer<'py> for crate::secret::SecretBytes {
    fn derive<E: std::fmt::Display>(
        py: Python<'py>,
        length: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E> + Send,
    ) -> PyResult<Self> {
        support::derive_secret(py, length, fill)
    }
}

#[allow(clippy::too_many_arguments)]
fn derive<'py, Prf, O: OutputBuffer<'py>>(
    py: Python<'py>,
    mode: Mode<'_>,
    key: &[u8],
    label: &[u8],
    context: &[u8],
    length: u128,
    counter_bits: u128,
    use_counter: bool,
    use_l: bool,
    use_separator: bool,
) -> PyResult<O>
where
    Prf: Mac + KeyInit,
    Prf::OutputSize: ArraySize + Mul<U8>,
    <Prf::OutputSize as Mul<U8>>::Output: Unsigned,
{
    // kbkdf 0.1.0-rc.1 takes the output size as a compile-time parameter.
    let length @ (16 | 24 | 32 | 48 | 64) = length else {
        return Err(PyValueError::new_err(
            "length must be one of 16, 24, 32, 48 or 64",
        ));
    };
    let counter_bits @ (8 | 16 | 24 | 32) = counter_bits else {
        return Err(PyValueError::new_err(
            "counter_bits must be one of 8, 16, 24 or 32",
        ));
    };
    // The upstream PRF constructor panics on a key it rejects (CMAC needs the AES key size).
    if Prf::new_from_slice(key).is_err() {
        return Err(PyValueError::new_err(format!(
            "key must be {} bytes",
            Prf::key_size()
        )));
    }
    if let Mode::Feedback(Some(iv)) = mode
        && iv.len() != Prf::output_size()
    {
        return Err(PyValueError::new_err(format!(
            "iv must be {} bytes",
            Prf::output_size()
        )));
    }
    // kbkdf 0.1.0-rc.1 omits [L] from A(0). Pass the encoded fixed input as
    // the label in double-pipeline mode to match SP 800-108.
    let fixed;
    let l = (length as u32 * 8).to_be_bytes();
    let (label, context, use_l, use_separator) = if let Mode::DoublePipeline = mode {
        fixed = [
            label,
            if use_separator { &[0] } else { &[] },
            context,
            if use_l { &l } else { &[] },
        ]
        .concat();
        (fixed.as_slice(), &[][..], false, false)
    } else {
        (label, context, use_l, use_separator)
    };
    O::derive(py, length as usize, |output| {
        let params = Params::builder(key)
            .with_label(label)
            .with_context(context)
            .use_counter(use_counter)
            .use_l(use_l)
            .use_separator(use_separator)
            .build();
        let run = match length {
            16 => with_counter_bits::<Prf, U16>,
            24 => with_counter_bits::<Prf, U24>,
            32 => with_counter_bits::<Prf, U32>,
            48 => with_counter_bits::<Prf, U48>,
            _ => with_counter_bits::<Prf, U64>,
        };
        run(counter_bits, mode, params, output)
    })
}

macro_rules! kbkdf {
    ($($variant:ident => $prf:ty),+ $(,)?) => {
        /// KBKDF (NIST SP 800-108r1) with HMAC and CMAC pseudorandom functions.
        #[pyclass(
            name = "KBKDF",
            module = "oxcrypto.kdf.kbkdf",
            frozen,
            eq, hash,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub(super) enum Kbkdf {
            $($variant),+
        }

        #[pymethods]
        impl Kbkdf {
            #[getter]
            fn counter(&self) -> CounterKbkdf {
                CounterKbkdf(*self)
            }

            #[getter]
            fn feedback(&self) -> FeedbackKbkdf {
                FeedbackKbkdf(*self)
            }

            #[getter]
            fn double_pipeline(&self) -> DoublePipelineKbkdf {
                DoublePipelineKbkdf(*self)
            }
        }

        #[pyclass(name = "CounterKBKDF", module = "oxcrypto.kdf.kbkdf", frozen)]
        pub(super) struct CounterKbkdf(Kbkdf);

        #[pymethods]
        impl CounterKbkdf {
            /// Counter mode: `PRF(secret, [i]_r || label || 0x00 || context || [L]_32)`.
            #[pyo3(signature = (
                secret, /, *, label = b"" as &[u8], context = b"" as &[u8], length,
                counter_bits = 32, use_l = true, use_separator = true
            ))]
            #[allow(clippy::too_many_arguments)]
            fn derive<'py>(
                &self,
                py: Python<'py>,
                secret: &[u8],
                label: &[u8],
                context: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
                #[pyo3(from_py_with = $crate::int::counter_bits)] counter_bits: u128,
                use_l: bool,
                use_separator: bool,
            ) -> PyResult<Bound<'py, PyBytes>> {
                match self.0 {
                    $(Kbkdf::$variant => derive::<$prf, _>(
                        py, Mode::Counter, secret, label, context, length, counter_bits,
                        true, use_l, use_separator,
                    )),+
                }
            }

            /// Counter mode: `PRF(secret, [i]_r || label || 0x00 || context || [L]_32)`.
            #[pyo3(signature = (
                secret, /, *, label = b"" as &[u8], context = b"" as &[u8], length,
                counter_bits = 32, use_l = true, use_separator = true
            ))]
            #[allow(clippy::too_many_arguments)]
            fn derive_secret<'py>(
                &self,
                py: Python<'py>,
                secret: &crate::secret::SecretBytes,
                label: &[u8],
                context: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
                #[pyo3(from_py_with = $crate::int::counter_bits)] counter_bits: u128,
                use_l: bool,
                use_separator: bool,
            ) -> PyResult<crate::secret::SecretBytes> {
                match self.0 {
                    $(Kbkdf::$variant => derive::<$prf, _>(
                        py, Mode::Counter, &secret.0, label, context, length, counter_bits,
                        true, use_l, use_separator,
                    )),+
                }
            }
        }

        #[pyclass(name = "FeedbackKBKDF", module = "oxcrypto.kdf.kbkdf", frozen)]
        pub(super) struct FeedbackKbkdf(Kbkdf);

        #[pymethods]
        impl FeedbackKbkdf {
            /// Feedback mode: `K(i) = PRF(secret, K(i-1) || [i]_r || fixed input)`, with `K(0) = iv`.
            #[pyo3(signature = (
                secret, /, *, label = b"" as &[u8], context = b"" as &[u8], length, iv = None,
                counter_bits = 32, use_counter = true, use_l = true, use_separator = true
            ))]
            #[allow(clippy::too_many_arguments)]
            fn derive<'py>(
                &self,
                py: Python<'py>,
                secret: &[u8],
                label: &[u8],
                context: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
                iv: Option<&[u8]>,
                #[pyo3(from_py_with = $crate::int::counter_bits)] counter_bits: u128,
                use_counter: bool,
                use_l: bool,
                use_separator: bool,
            ) -> PyResult<Bound<'py, PyBytes>> {
                match self.0 {
                    $(Kbkdf::$variant => derive::<$prf, _>(
                        py, Mode::Feedback(iv), secret, label, context, length, counter_bits,
                        use_counter, use_l, use_separator,
                    )),+
                }
            }

            /// Feedback mode: `K(i) = PRF(secret, K(i-1) || [i]_r || fixed input)`, with `K(0) = iv`.
            #[pyo3(signature = (
                secret, /, *, label = b"" as &[u8], context = b"" as &[u8], length, iv = None,
                counter_bits = 32, use_counter = true, use_l = true, use_separator = true
            ))]
            #[allow(clippy::too_many_arguments)]
            fn derive_secret<'py>(
                &self,
                py: Python<'py>,
                secret: &crate::secret::SecretBytes,
                label: &[u8],
                context: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
                iv: Option<&[u8]>,
                #[pyo3(from_py_with = $crate::int::counter_bits)] counter_bits: u128,
                use_counter: bool,
                use_l: bool,
                use_separator: bool,
            ) -> PyResult<crate::secret::SecretBytes> {
                match self.0 {
                    $(Kbkdf::$variant => derive::<$prf, _>(
                        py, Mode::Feedback(iv), &secret.0, label, context, length, counter_bits,
                        use_counter, use_l, use_separator,
                    )),+
                }
            }
        }

        #[pyclass(name = "DoublePipelineKBKDF", module = "oxcrypto.kdf.kbkdf", frozen)]
        pub(super) struct DoublePipelineKbkdf(Kbkdf);

        #[pymethods]
        impl DoublePipelineKbkdf {
            /// Double-pipeline mode: `K(i) = PRF(secret, A(i) || [i]_r || fixed input)`.
            #[pyo3(signature = (
                secret, /, *, label = b"" as &[u8], context = b"" as &[u8], length,
                counter_bits = 32, use_counter = true, use_l = true, use_separator = true
            ))]
            #[allow(clippy::too_many_arguments)]
            fn derive<'py>(
                &self,
                py: Python<'py>,
                secret: &[u8],
                label: &[u8],
                context: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
                #[pyo3(from_py_with = $crate::int::counter_bits)] counter_bits: u128,
                use_counter: bool,
                use_l: bool,
                use_separator: bool,
            ) -> PyResult<Bound<'py, PyBytes>> {
                match self.0 {
                    $(Kbkdf::$variant => derive::<$prf, _>(
                        py, Mode::DoublePipeline, secret, label, context, length, counter_bits,
                        use_counter, use_l, use_separator,
                    )),+
                }
            }

            /// Double-pipeline mode: `K(i) = PRF(secret, A(i) || [i]_r || fixed input)`.
            #[pyo3(signature = (
                secret, /, *, label = b"" as &[u8], context = b"" as &[u8], length,
                counter_bits = 32, use_counter = true, use_l = true, use_separator = true
            ))]
            #[allow(clippy::too_many_arguments)]
            fn derive_secret<'py>(
                &self,
                py: Python<'py>,
                secret: &crate::secret::SecretBytes,
                label: &[u8],
                context: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
                #[pyo3(from_py_with = $crate::int::counter_bits)] counter_bits: u128,
                use_counter: bool,
                use_l: bool,
                use_separator: bool,
            ) -> PyResult<crate::secret::SecretBytes> {
                match self.0 {
                    $(Kbkdf::$variant => derive::<$prf, _>(
                        py, Mode::DoublePipeline, &secret.0, label, context, length, counter_bits,
                        use_counter, use_l, use_separator,
                    )),+
                }
            }
        }
    };
}

kbkdf! {
    CmacAes128 => cmac::Cmac<aes::Aes128>,
    CmacAes192 => cmac::Cmac<aes::Aes192>,
    CmacAes256 => cmac::Cmac<aes::Aes256>,
    HmacSha1 => Hmac<sha1::Sha1>,
    HmacSha224 => Hmac<sha2::Sha224>,
    HmacSha256 => Hmac<sha2::Sha256>,
    HmacSha384 => Hmac<sha2::Sha384>,
    HmacSha512 => Hmac<sha2::Sha512>,
    HmacSha512_224 => Hmac<sha2::Sha512_224>,
    HmacSha512_256 => Hmac<sha2::Sha512_256>,
    HmacSha3_224 => SimpleHmac<sha3::Sha3_224>,
    HmacSha3_256 => SimpleHmac<sha3::Sha3_256>,
    HmacSha3_384 => SimpleHmac<sha3::Sha3_384>,
    HmacSha3_512 => SimpleHmac<sha3::Sha3_512>,
}

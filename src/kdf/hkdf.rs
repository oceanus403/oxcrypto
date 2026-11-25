use hkdf::hmac::{Hmac, SimpleHmac};
use hkdf::{GenericHkdf, HmacImpl};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::{Zeroize, Zeroizing};

use super::support;
use crate::secret::SecretBytes;

fn extract<'py, H: HmacImpl>(
    py: Python<'py>,
    ikm: &[u8],
    salt: Option<&[u8]>,
) -> Bound<'py, PyBytes> {
    let mut prk = py.detach(|| GenericHkdf::<H>::extract(salt, ikm).0);
    let output = PyBytes::new(py, &prk);
    prk.as_mut_slice().zeroize();
    output
}

fn output_length<H: HmacImpl>(length: u128) -> PyResult<usize> {
    support::length(length, 0, 255 * H::output_size() as u64)
}

fn expand<'py, H: HmacImpl + Sync>(
    py: Python<'py>,
    prk: &[u8],
    info: &[u8],
    length: u128,
) -> PyResult<Bound<'py, PyBytes>> {
    let length = output_length::<H>(length)?;
    let hkdf = GenericHkdf::<H>::from_prk(prk).map_err(|_| {
        PyValueError::new_err(format!("prk must be at least {} bytes", H::output_size()))
    })?;
    support::derive(py, length, |output| hkdf.expand(info, output))
}

fn derive<'py, H: HmacImpl>(
    py: Python<'py>,
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    length: u128,
) -> PyResult<Bound<'py, PyBytes>> {
    let length = output_length::<H>(length)?;
    support::derive(py, length, |output| {
        GenericHkdf::<H>::new(salt, ikm).expand(info, output)
    })
}

fn derive_secret<H: HmacImpl>(
    py: Python<'_>,
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    length: u128,
) -> PyResult<SecretBytes> {
    let length = output_length::<H>(length)?;
    let mut output = Zeroizing::new(vec![0; length]);
    py.detach(|| GenericHkdf::<H>::new(salt, ikm).expand(info, &mut output))
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(SecretBytes(output))
}

macro_rules! hkdf {
    ($($variant:ident => $hmac:ty),+ $(,)?) => {
        /// HKDF (RFC 5869) over the fixed-output hash functions of `oxcrypto.hash`.
        #[pyclass(
            name = "HKDF",
            module = "oxcrypto.kdf.hkdf",
            frozen,
            eq,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(PartialEq)]
        pub(super) enum Hkdf {
            $($variant),+
        }

        #[pymethods]
        impl Hkdf {
            /// HKDF-Extract: return the pseudorandom key for `ikm` and `salt`
            /// (`HashLen` zero bytes when omitted).
            #[pyo3(signature = (ikm, /, *, salt = None))]
            fn extract<'py>(&self, py: Python<'py>, ikm: &[u8], salt: Option<&[u8]>) -> Bound<'py, PyBytes> {
                match self {
                    $(Self::$variant => extract::<$hmac>(py, ikm, salt)),+
                }
            }

            /// HKDF-Expand: derive `length` bytes from a pseudorandom key.
            #[pyo3(signature = (prk, /, *, info = b"" as &[u8], length))]
            fn expand<'py>(
                &self,
                py: Python<'py>,
                prk: &[u8],
                info: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
            ) -> PyResult<Bound<'py, PyBytes>> {
                match self {
                    $(Self::$variant => expand::<$hmac>(py, prk, info, length)),+
                }
            }

            /// HKDF-Extract followed by HKDF-Expand.
            #[pyo3(signature = (ikm, /, *, salt = None, info = b"" as &[u8], length))]
            fn derive<'py>(
                &self,
                py: Python<'py>,
                ikm: &[u8],
                salt: Option<&[u8]>,
                info: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
            ) -> PyResult<Bound<'py, PyBytes>> {
                match self {
                    $(Self::$variant => derive::<$hmac>(py, ikm, salt, info, length)),+
                }
            }

            /// Derive key material into a Rust-owned buffer.
            #[pyo3(signature = (ikm, /, *, salt = None, info = b"" as &[u8], length))]
            fn derive_secret(
                &self,
                py: Python<'_>,
                ikm: &SecretBytes,
                salt: Option<&[u8]>,
                info: &[u8],
                #[pyo3(from_py_with = $crate::int::length)] length: u128,
            ) -> PyResult<SecretBytes> {
                match self {
                    $(Self::$variant => derive_secret::<$hmac>(py, &ikm.0, salt, info, length)),+
                }
            }
        }
    };
}

hkdf! {
    AsconHash256 => Hmac<ascon_hash256::AsconHash256>,
    BashHash256 => Hmac<bash_hash::BashHash256>,
    BashHash384 => Hmac<bash_hash::BashHash384>,
    BashHash512 => Hmac<bash_hash::BashHash512>,
    BeltHash => Hmac<belt_hash::BeltHash>,
    Blake2b128 => SimpleHmac<blake2::Blake2b128>,
    Blake2b256 => SimpleHmac<blake2::Blake2b256>,
    Blake2b512 => SimpleHmac<blake2::Blake2b512>,
    Blake2s128 => SimpleHmac<blake2::Blake2s128>,
    Blake2s256 => SimpleHmac<blake2::Blake2s256>,
    Blake3 => SimpleHmac<blake3::Hasher>,
    Fsb160 => Hmac<fsb::Fsb160>,
    Fsb224 => Hmac<fsb::Fsb224>,
    Fsb256 => Hmac<fsb::Fsb256>,
    Fsb384 => Hmac<fsb::Fsb384>,
    Fsb512 => Hmac<fsb::Fsb512>,
    Gost94CryptoPro => Hmac<gost94::Gost94CryptoPro>,
    Gost94S2015 => Hmac<gost94::Gost94s2015>,
    Gost94Test => Hmac<gost94::Gost94Test>,
    Gost94Ua => Hmac<gost94::Gost94UA>,
    Groestl224 => Hmac<groestl::Groestl224>,
    Groestl256 => Hmac<groestl::Groestl256>,
    Groestl384 => Hmac<groestl::Groestl384>,
    Groestl512 => Hmac<groestl::Groestl512>,
    Jh224 => Hmac<jh::Jh224>,
    Jh256 => Hmac<jh::Jh256>,
    Jh384 => Hmac<jh::Jh384>,
    Jh512 => Hmac<jh::Jh512>,
    Keccak224 => SimpleHmac<sha3::Keccak224>,
    Keccak256 => SimpleHmac<sha3::Keccak256>,
    Keccak384 => SimpleHmac<sha3::Keccak384>,
    Keccak512 => SimpleHmac<sha3::Keccak512>,
    Keccak256Full => SimpleHmac<sha3::Keccak256Full>,
    Kupyna224 => Hmac<kupyna::Kupyna224>,
    Kupyna256 => Hmac<kupyna::Kupyna256>,
    Kupyna384 => Hmac<kupyna::Kupyna384>,
    Kupyna512 => Hmac<kupyna::Kupyna512>,
    Md2 => Hmac<md2::Md2>,
    Md4 => Hmac<md4::Md4>,
    Md5 => Hmac<md5::Md5>,
    Ripemd128 => Hmac<ripemd::Ripemd128>,
    Ripemd160 => Hmac<ripemd::Ripemd160>,
    Ripemd256 => Hmac<ripemd::Ripemd256>,
    Ripemd320 => Hmac<ripemd::Ripemd320>,
    Sha1 => Hmac<sha1::Sha1>,
    Sha224 => Hmac<sha2::Sha224>,
    Sha256 => Hmac<sha2::Sha256>,
    Sha384 => Hmac<sha2::Sha384>,
    Sha512 => Hmac<sha2::Sha512>,
    Sha512_224 => Hmac<sha2::Sha512_224>,
    Sha512_256 => Hmac<sha2::Sha512_256>,
    Sha3_224 => SimpleHmac<sha3::Sha3_224>,
    Sha3_256 => SimpleHmac<sha3::Sha3_256>,
    Sha3_384 => SimpleHmac<sha3::Sha3_384>,
    Sha3_512 => SimpleHmac<sha3::Sha3_512>,
    Shabal192 => Hmac<shabal::Shabal192>,
    Shabal224 => Hmac<shabal::Shabal224>,
    Shabal256 => Hmac<shabal::Shabal256>,
    Shabal384 => Hmac<shabal::Shabal384>,
    Shabal512 => Hmac<shabal::Shabal512>,
    Skein256_256 => SimpleHmac<skein::Skein256_256>,
    Skein256_512 => SimpleHmac<skein::Skein256_512>,
    Skein512_256 => SimpleHmac<skein::Skein512_256>,
    Skein512_512 => SimpleHmac<skein::Skein512_512>,
    Skein1024_256 => SimpleHmac<skein::Skein1024_256>,
    Skein1024_512 => SimpleHmac<skein::Skein1024_512>,
    Skein1024_1024 => SimpleHmac<skein::Skein1024_1024>,
    Sm3 => Hmac<sm3::Sm3>,
    Streebog256 => Hmac<streebog::Streebog256>,
    Streebog512 => Hmac<streebog::Streebog512>,
    Tiger => Hmac<tiger::Tiger>,
    Tiger2 => Hmac<tiger::Tiger2>,
    Whirlpool => Hmac<whirlpool::Whirlpool>,
}

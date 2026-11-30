use block_buffer::BlockSizes;
use cipher::typenum::{U2, U4, U6, U8, U12, U16, U32, U64, U128, Unsigned};
use cipher::zeroize::ZeroizeOnDrop;
use cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, InnerIvInit, KeyInit, KeySizeUser,
    StreamCipherCoreWrapper,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::context::{Blocks, Dec, Enc, Keystream, Seekable};
use super::ctr::Ctr;

/// Bounds shared by every block cipher reachable from Python.
pub(crate) trait Block:
    BlockCipherEncrypt
    + BlockCipherDecrypt
    + KeyInit
    + ZeroizeOnDrop
    + Send
    + Sync
    + 'static
    + BlockSizeUser<BlockSize: Sizes>
{
}

impl<C> Block for C
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit + ZeroizeOnDrop + Send + Sync + 'static,
    C::BlockSize: Sizes,
{
}

/// An operation generic over the concrete cipher type behind a selector.
pub(crate) trait Visit {
    type Output;
    fn visit<C: Block>(self) -> Self::Output;
}

pub(crate) fn value_error(message: &str) -> PyErr {
    PyValueError::new_err(message.to_owned())
}

pub(crate) fn new_cipher<C: KeyInit>(key: &[u8]) -> PyResult<C> {
    C::new_from_slice(key).map_err(|_| value_error("invalid key length"))
}

pub(crate) fn inner_iv<M: InnerIvInit + ZeroizeOnDrop>(cipher: M::Inner, iv: &[u8]) -> PyResult<M> {
    M::inner_iv_slice_init(cipher, iv).map_err(|_| value_error("invalid IV length"))
}

/// Mode constructors whose trait bounds depend on the concrete block size.
pub(crate) trait Sizes: BlockSizes {
    fn ctr<C: Block<BlockSize = Self>>(
        flavor: Ctr,
        cipher: C,
        iv: &[u8],
    ) -> PyResult<Box<dyn Seekable>>;

    fn ige<C: Block<BlockSize = Self>>(
        decrypt: bool,
        cipher: C,
        iv: &[u8],
    ) -> PyResult<Box<dyn Blocks>>;
}

macro_rules! sizes {
    ($($size:ty: [$($flavor:ident),*];)+) => {$(
        impl Sizes for $size {
            #[allow(unused_variables)]
            fn ctr<C: Block<BlockSize = Self>>(
                flavor: Ctr,
                cipher: C,
                iv: &[u8],
            ) -> PyResult<Box<dyn Seekable>> {
                #[allow(unreachable_patterns)]
                match flavor {
                    $(Ctr::$flavor => Ok(Box::new(Keystream(StreamCipherCoreWrapper::from_core(
                        inner_iv::<::ctr::CtrCore<C, ::ctr::flavors::$flavor>>(cipher, iv)?,
                    )))),)*
                    _ => Err(value_error("counter size does not divide the cipher block size")),
                }
            }

            fn ige<C: Block<BlockSize = Self>>(
                decrypt: bool,
                cipher: C,
                iv: &[u8],
            ) -> PyResult<Box<dyn Blocks>> {
                Ok(if decrypt {
                    Box::new(Dec(inner_iv::<::ige::Decryptor<C>>(cipher, iv)?))
                } else {
                    Box::new(Enc(inner_iv::<::ige::Encryptor<C>>(cipher, iv)?))
                })
            }
        }
    )+};
}

sizes! {
    U2: [];
    U4: [Ctr32BE, Ctr32LE];
    U6: [];
    U8: [Ctr32BE, Ctr32LE, Ctr64BE, Ctr64LE];
    U12: [Ctr32BE, Ctr32LE];
    U16: [Ctr32BE, Ctr32LE, Ctr64BE, Ctr64LE, Ctr128BE, Ctr128LE];
    U32: [Ctr32BE, Ctr32LE, Ctr64BE, Ctr64LE, Ctr128BE, Ctr128LE];
    U64: [Ctr32BE, Ctr32LE, Ctr64BE, Ctr64LE, Ctr128BE, Ctr128LE];
    U128: [Ctr32BE, Ctr32LE, Ctr64BE, Ctr64LE, Ctr128BE, Ctr128LE];
}

macro_rules! block_cipher {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal {
        $($variant:ident = $variant_name:literal => $backend:ty),+ $(,)?
    }) => {
        $(#[$meta])*
        #[::pyo3::pyclass(name = $python_name, module = $python_module, frozen, eq, hash)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(non_camel_case_types, clippy::enum_variant_names)]
        pub(crate) enum $name {
            $(#[pyo3(name = $variant_name)] $variant),+
        }

        impl $name {
            pub(crate) fn visit<V: $crate::cipher::block::Visit>(self, visitor: V) -> V::Output {
                match self {
                    $(Self::$variant => visitor.visit::<$backend>()),+
                }
            }
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Block size in bytes.
            #[getter]
            fn block_size(&self) -> usize {
                self.visit($crate::cipher::block::Info).0
            }

            /// Key size in bytes used by `generate` (the maximum for variable-length keys).
            #[getter]
            fn key_size(&self) -> usize {
                self.visit($crate::cipher::block::Info).1
            }

            fn generate(&self) -> ::pyo3::PyResult<$crate::cipher::block::BlockCipherKey> {
                let mut key = ::zeroize::Zeroizing::new(vec![0; self.key_size()]);
                ::getrandom::fill(&mut key)
                    .map_err(|error| ::pyo3::exceptions::PyOSError::new_err(error.to_string()))?;
                self.key_from_bytes(&key)
            }

            #[pyo3(name = "from_bytes", signature = (key, /))]
            fn key_from_bytes(&self, key: &[u8]) -> ::pyo3::PyResult<$crate::cipher::block::BlockCipherKey> {
                self.visit($crate::cipher::block::CheckKey(key))?;
                Ok($crate::cipher::block::BlockCipherKey::new((*self).into(), key))
            }

            #[pyo3(name = "from_secret", signature = (key, /))]
            fn key_from_secret(&self, key: &$crate::secret::SecretBytes) -> ::pyo3::PyResult<$crate::cipher::block::BlockCipherKey> {
                self.key_from_bytes(&key.0)
            }
        }
    };
}

pub(crate) use block_cipher;

pub(crate) struct Info;

impl Visit for Info {
    type Output = (usize, usize);
    fn visit<C: Block>(self) -> Self::Output {
        (C::BlockSize::USIZE, <C as KeySizeUser>::KeySize::USIZE)
    }
}

pub(crate) struct CheckKey<'a>(pub(crate) &'a [u8]);

impl Visit for CheckKey<'_> {
    type Output = PyResult<()>;

    fn visit<C: Block>(self) -> Self::Output {
        new_cipher::<C>(self.0).map(drop)
    }
}

#[pyclass(module = "oxcrypto.cipher", frozen)]
pub(crate) struct BlockCipherKey {
    pub(crate) cipher: Cipher,
    pub(crate) bytes: zeroize::Zeroizing<Vec<u8>>,
}

impl BlockCipherKey {
    pub(crate) fn new(cipher: Cipher, key: &[u8]) -> Self {
        Self {
            cipher,
            bytes: zeroize::Zeroizing::new(key.to_vec()),
        }
    }
}

macro_rules! ciphers {
    ($($variant:ident($selector:path)),+ $(,)?) => {
        /// Any block cipher selector.
        #[derive(Clone, Copy)]
        pub(crate) enum Cipher {
            $($variant($selector)),+
        }

        $(impl From<$selector> for Cipher {
            fn from(selector: $selector) -> Self {
                Self::$variant(selector)
            }
        })+

        impl Cipher {
            pub(crate) fn visit<V: Visit>(self, visitor: V) -> V::Output {
                match self {
                    $(Self::$variant(selector) => selector.visit(visitor)),+
                }
            }
        }
    };
}

ciphers! {
    Aes(super::aes::Aes),
    Aria(super::aria::Aria),
    BeltBlock(super::belt_block::BeltBlock),
    Blowfish(super::blowfish::Blowfish),
    Camellia(super::camellia::Camellia),
    Cast5(super::cast5::Cast5),
    Cast6(super::cast6::Cast6),
    Des(super::des::Des),
    Gift(super::gift::Gift),
    Idea(super::idea::Idea),
    Kuznyechik(super::kuznyechik::Kuznyechik),
    Magma(super::magma::Magma),
    Rc2(super::rc2::Rc2),
    Rc5(super::rc5::Rc5),
    Serpent(super::serpent::Serpent),
    Sm4(super::sm4::Sm4),
    Speck(super::speck::Speck),
    Threefish(super::threefish::Threefish),
    Twofish(super::twofish::Twofish),
    Xtea(super::xtea::Xtea),
}

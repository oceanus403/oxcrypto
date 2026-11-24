use cipher::array::Array;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::block::{Block, Cipher, Visit, new_cipher, value_error};

struct RawBlock<'a> {
    decrypt: bool,
    key: &'a [u8],
    block: &'a mut [u8],
}

impl Visit for RawBlock<'_> {
    type Output = PyResult<()>;

    fn visit<C: Block>(self) -> Self::Output {
        let cipher = new_cipher::<C>(self.key)?;
        let block = <&mut Array<u8, C::BlockSize>>::try_from(self.block)
            .map_err(|_| value_error("block length must equal the cipher block size"))?;
        if self.decrypt {
            cipher.decrypt_block(block);
        } else {
            cipher.encrypt_block(block);
        }
        Ok(())
    }
}

fn raw_block<'py>(
    py: Python<'py>,
    decrypt: bool,
    key: &[u8],
    block: &[u8],
    cipher: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let mut output = zeroize::Zeroizing::new(block.to_vec());
    Cipher::extract(cipher)?.visit(RawBlock {
        decrypt,
        key,
        block: &mut output,
    })?;
    Ok(PyBytes::new(py, &output))
}

/// Encrypt exactly one block with the raw block cipher.
#[pyfunction]
#[pyo3(signature = (key, block, /, *, cipher))]
pub(crate) fn encrypt_block<'py>(
    py: Python<'py>,
    key: &[u8],
    block: &[u8],
    cipher: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    raw_block(py, false, key, block, cipher)
}

/// Decrypt exactly one block with the raw block cipher.
#[pyfunction]
#[pyo3(signature = (key, block, /, *, cipher))]
pub(crate) fn decrypt_block<'py>(
    py: Python<'py>,
    key: &[u8],
    block: &[u8],
    cipher: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    raw_block(py, true, key, block, cipher)
}

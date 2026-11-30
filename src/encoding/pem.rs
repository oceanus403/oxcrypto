use pem_rfc7468::LineEnding;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use super::template::{self, value_error};

/// RFC 7468 textual encoding with a type label and Base64 body.
#[pyclass(name = "PEM", module = "oxcrypto.encoding.pem", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Pem {
    #[pyo3(name = "RFC7468")]
    Rfc7468,
}

#[pymethods]
impl Pem {
    /// Encode bytes as a PEM document wrapped at 64 columns.
    #[pyo3(signature = (data, /, *, label, line_ending = "\n"))]
    fn encode<'py>(
        &self,
        data: &Bound<'py, PyBytes>,
        label: &str,
        line_ending: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let line_ending = match line_ending {
            "\n" => LineEnding::LF,
            "\r\n" => LineEnding::CRLF,
            "\r" => LineEnding::CR,
            _ => {
                return Err(PyValueError::new_err(
                    r#"line_ending must be "\n", "\r\n" or "\r""#,
                ));
            }
        };
        let length =
            pem_rfc7468::encoded_len(label, line_ending, data.as_bytes()).map_err(value_error)?;
        template::encode(data, length, |src, dst| {
            pem_rfc7468::encode(label, line_ending, src, dst).map(drop)
        })
    }

    /// Decode a strict RFC 7468 document and return its type label and data.
    #[pyo3(signature = (data, /))]
    fn decode<'py>(&self, data: &Bound<'py, PyBytes>) -> PyResult<(String, Bound<'py, PyBytes>)> {
        let input = data.as_bytes();
        let mut buffer = Zeroizing::new(vec![0; input.len()]);
        let (label, output) = data
            .py()
            .detach(|| pem_rfc7468::decode(input, &mut buffer).map_err(value_error))?;
        Ok((label.to_owned(), PyBytes::new(data.py(), output)))
    }
}

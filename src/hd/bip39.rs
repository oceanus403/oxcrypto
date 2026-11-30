use coins_bip39::{
    ChineseSimplified, ChineseTraditional, Czech, English, Entropy, French, Italian, Japanese,
    Korean, Mnemonic as Phrase, Portuguese, Spanish, WordCount,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::secret::SecretBytes;
use crate::signature::template::os_error;

/// BIP-39 mnemonic wordlists.
#[pyclass(
    name = "BIP39",
    module = "oxcrypto.hd.bip39",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Bip39 {
    English,
    ChineseSimplified,
    ChineseTraditional,
    Czech,
    French,
    Italian,
    Japanese,
    Korean,
    Portuguese,
    Spanish,
}

macro_rules! with_wordlist {
    ($language:expr, $wordlist:ident => $body:expr) => {
        match $language {
            Bip39::English => {
                type $wordlist = English;
                $body
            }
            Bip39::ChineseSimplified => {
                type $wordlist = ChineseSimplified;
                $body
            }
            Bip39::ChineseTraditional => {
                type $wordlist = ChineseTraditional;
                $body
            }
            Bip39::Czech => {
                type $wordlist = Czech;
                $body
            }
            Bip39::French => {
                type $wordlist = French;
                $body
            }
            Bip39::Italian => {
                type $wordlist = Italian;
                $body
            }
            Bip39::Japanese => {
                type $wordlist = Japanese;
                $body
            }
            Bip39::Korean => {
                type $wordlist = Korean;
                $body
            }
            Bip39::Portuguese => {
                type $wordlist = Portuguese;
                $body
            }
            Bip39::Spanish => {
                type $wordlist = Spanish;
                $body
            }
        }
    };
}

fn value_error(error: impl ToString) -> PyErr {
    PyValueError::new_err(error.to_string())
}

impl Bip39 {
    fn name(self) -> &'static str {
        match self {
            Self::English => "ENGLISH",
            Self::ChineseSimplified => "CHINESE_SIMPLIFIED",
            Self::ChineseTraditional => "CHINESE_TRADITIONAL",
            Self::Czech => "CZECH",
            Self::French => "FRENCH",
            Self::Italian => "ITALIAN",
            Self::Japanese => "JAPANESE",
            Self::Korean => "KOREAN",
            Self::Portuguese => "PORTUGUESE",
            Self::Spanish => "SPANISH",
        }
    }

    fn mnemonic(self, entropy: &[u8]) -> PyResult<Mnemonic> {
        Ok(Mnemonic {
            language: self,
            entropy: Entropy::from_slice(entropy).map_err(value_error)?,
        })
    }
}

#[pymethods]
impl Bip39 {
    /// Generate a mnemonic of `words` words from the operating system CSPRNG.
    #[pyo3(signature = (*, words = 24))]
    fn generate(&self, words: usize) -> PyResult<Mnemonic> {
        let count = WordCount::try_from(words).map_err(value_error)?;
        let mut entropy = Zeroizing::new([0u8; 32]);
        let entropy = &mut entropy[..count.entropy_bytes()];
        getrandom::fill(entropy).map_err(os_error)?;
        self.mnemonic(entropy)
    }

    /// Load a mnemonic from 16, 20, 24, 28 or 32 bytes of entropy.
    #[pyo3(signature = (entropy, /))]
    fn load_entropy(&self, entropy: &[u8]) -> PyResult<Mnemonic> {
        self.mnemonic(entropy)
    }

    /// Parse a phrase, checking its words and checksum.
    #[pyo3(signature = (phrase, /))]
    fn load_phrase(&self, phrase: &str) -> PyResult<Mnemonic> {
        let entropy = with_wordlist!(self, W => Phrase::<W>::new_from_phrase(phrase)
            .map(|phrase| phrase.entropy().clone()))
        .map_err(value_error)?;
        Ok(Mnemonic {
            language: *self,
            entropy,
        })
    }
}

/// A BIP-39 mnemonic. Its entropy is zeroized on drop by the `coins-bip39` crate.
#[pyclass(name = "Mnemonic", module = "oxcrypto.hd.bip39", frozen)]
pub(crate) struct Mnemonic {
    language: Bip39,
    entropy: Entropy,
}

impl Mnemonic {
    pub(crate) fn seed(&self, py: Python<'_>, passphrase: &str) -> Zeroizing<[u8; 64]> {
        py.detach(|| {
            with_wordlist!(self.language, W => Phrase::<W>::new_from_entropy(self.entropy.clone())
                .to_seed(Some(passphrase)))
        })
        .expect("PBKDF2 output length is valid")
    }
}

#[pymethods]
impl Mnemonic {
    #[getter]
    fn language(&self) -> Bip39 {
        self.language
    }

    #[getter]
    fn words(&self) -> usize {
        self.entropy.word_count().words()
    }

    /// Return the entropy.
    fn to_entropy<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.entropy.as_bytes())
    }

    /// Return the phrase; Japanese words are separated by U+3000 as BIP-39 recommends.
    fn to_phrase<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        let phrase = with_wordlist!(self.language, W => Phrase::<W>::new_from_entropy(
            self.entropy.clone()).to_phrase());
        if self.language != Bip39::Japanese {
            return PyString::new(py, &phrase);
        }
        let mut japanese = Zeroizing::new(String::with_capacity(phrase.len() * 2));
        japanese.extend(
            phrase
                .chars()
                .map(|c| if c == ' ' { '\u{3000}' } else { c }),
        );
        PyString::new(py, &japanese)
    }

    /// Derive the 64-byte seed with PBKDF2-HMAC-SHA512 (2048 iterations).
    #[pyo3(signature = (*, passphrase = ""))]
    fn to_seed<'py>(&self, py: Python<'py>, passphrase: &str) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.seed(py, passphrase).as_slice())
    }

    /// Derive the seed as `SecretBytes`.
    #[pyo3(signature = (*, passphrase = ""))]
    fn to_seed_secret(&self, py: Python<'_>, passphrase: &str) -> SecretBytes {
        SecretBytes(Zeroizing::new(self.seed(py, passphrase).to_vec()))
    }

    /// Compare in constant time.
    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other.cast::<Self>().is_ok_and(|other| {
            let other = other.get();
            self.language == other.language && bool::from(self.entropy.ct_eq(&other.entropy))
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "Mnemonic(language=BIP39.{}, words={})",
            self.language.name(),
            self.words()
        )
    }
}

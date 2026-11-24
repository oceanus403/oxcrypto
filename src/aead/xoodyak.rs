use aead::consts::U16;
use aead::inout::InOutBuf;
use aead::{AeadCore, AeadInOut, Key, KeyInit, KeySizeUser, Nonce, Tag, TagPosition};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use xoodyak::{XoodyakCommon, XoodyakKeyed, XoodyakTag};
use zeroize::Zeroizing;

use super::template::{Backend, aead_family};

/// Xoodyak AEAD as in the NIST LWC reference: `Cyclist(K, N, ε)`, `Absorb(A)`,
/// `Crypt(P)`, `Squeeze(16)`, on top of the `xoodyak` crate.
pub(super) struct XoodyakAead(Zeroizing<[u8; 16]>);

impl XoodyakAead {
    fn keyed(&self, nonce: &[u8], associated_data: &[u8]) -> aead::Result<XoodyakKeyed> {
        let mut state = XoodyakKeyed::new(self.0.as_slice(), Some(nonce), None, None)
            .map_err(|_| aead::Error)?;
        state.absorb(associated_data);
        Ok(state)
    }
}

impl KeySizeUser for XoodyakAead {
    type KeySize = U16;
}

impl KeyInit for XoodyakAead {
    fn new(key: &Key<Self>) -> Self {
        Self(Zeroizing::new((*key).into()))
    }
}

impl AeadCore for XoodyakAead {
    type NonceSize = U16;
    type TagSize = U16;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl AeadInOut for XoodyakAead {
    fn encrypt_inout_detached(
        &self,
        nonce: &Nonce<Self>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
    ) -> aead::Result<Tag<Self>> {
        // shortcut: xoodyak 0.8.5 skips Crypt for empty input, which breaks the LWC KATs; reject until fixed upstream.
        if buffer.is_empty() {
            return Err(aead::Error);
        }
        let tag = self
            .keyed(nonce, associated_data)?
            .aead_encrypt_in_place_detached(buffer.into_out_with_copied_in());
        Ok(<[u8; 16]>::from(tag).into())
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &Nonce<Self>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag<Self>,
    ) -> aead::Result<()> {
        if buffer.is_empty() {
            return Err(aead::Error);
        }
        let tag = XoodyakTag::from(<[u8; 16]>::from(*tag));
        self.keyed(nonce, associated_data)?
            .aead_decrypt_in_place_detached(buffer.into_out_with_copied_in(), &tag)
            .map_err(|_| aead::Error)
    }
}

aead_family! {
    @common
    /// Xoodyak AEAD (NIST LWC finalist) with a 128-bit key, nonce and tag.
    XoodyakFamily, "XOODYAK", XoodyakKey, "XoodyakKey", "oxcrypto.aead.xoodyak", [Xoodyak]
}

impl XoodyakFamily {
    fn backend(
        &self,
        _tag_length: Option<usize>,
        _nonce_length: Option<usize>,
    ) -> PyResult<Backend> {
        // xoodyak 0.8.5 runs SSSE3 code on every x86_64 CPU without checking; elsewhere it is portable.
        // shortcut: untested because test machines have SSSE3; drop once xoodyak detects it at run time.
        #[cfg(target_arch = "x86_64")]
        if !std::arch::is_x86_feature_detected!("ssse3") {
            return Err(PyRuntimeError::new_err("Xoodyak requires a CPU with SSSE3"));
        }
        Ok(Backend::of::<XoodyakAead>())
    }
}

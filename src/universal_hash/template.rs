use digest::common::{BlockSizeUser, Key, KeySizeUser};
use digest::{FixedOutput, KeyInit, MacMarker, Output, OutputSizeUser, Update};
use universal_hash::UniversalHash;
use zeroize::Zeroizing;

/// Finishes a universal hash over the trailing partial block.
pub(super) trait Finish: UniversalHash + Clone {
    fn finish(self, tail: &[u8]) -> universal_hash::Block<Self>;
}

/// Adapts a universal hash to the byte-oriented `digest::Mac` interface by
/// buffering the trailing partial block until finalization.
#[derive(Clone)]
pub(super) struct OneTime<U: BlockSizeUser> {
    hash: U,
    pending: Zeroizing<universal_hash::Block<U>>,
    len: usize,
}

impl<U: KeySizeUser + BlockSizeUser> KeySizeUser for OneTime<U> {
    type KeySize = U::KeySize;
}

impl<U: KeyInit + BlockSizeUser> KeyInit for OneTime<U> {
    fn new(key: &Key<Self>) -> Self {
        Self {
            hash: U::new(key),
            pending: Zeroizing::default(),
            len: 0,
        }
    }
}

impl<U: BlockSizeUser> OutputSizeUser for OneTime<U> {
    type OutputSize = U::BlockSize;
}

impl<U: BlockSizeUser> MacMarker for OneTime<U> {}

impl<U: Finish> Update for OneTime<U> {
    fn update(&mut self, mut data: &[u8]) {
        let block_size = U::block_size();
        if self.len > 0 {
            let take = (block_size - self.len).min(data.len());
            self.pending[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len < block_size {
                return;
            }
            self.hash.update_padded(&self.pending[..]);
            self.len = 0;
        }
        let full = data.len() - data.len() % block_size;
        self.hash.update_padded(&data[..full]);
        self.len = data.len() - full;
        self.pending[..self.len].copy_from_slice(&data[full..]);
    }
}

impl<U: Finish> FixedOutput for OneTime<U> {
    fn finalize_into(self, out: &mut Output<Self>) {
        *out = self.hash.finish(&self.pending[..self.len]);
    }
}

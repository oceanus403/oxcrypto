use digest::common::{BlockSizeUser, Key, KeySizeUser};
use digest::{FixedOutput, KeyInit, MacMarker, Output, OutputSizeUser, Update};
use universal_hash::UniversalHash;

/// Finishes a universal hash over the trailing partial block.
pub(super) trait Finish: UniversalHash + Clone {
    fn finish(self, tail: &[u8]) -> universal_hash::Block<Self>;
}

/// Adapts a universal hash to the byte-oriented `digest::Mac` interface by
/// buffering the trailing partial block until finalization.
#[derive(Clone)]
pub(super) struct OneTime<U> {
    hash: U,
    pending: Vec<u8>,
}

impl<U: KeySizeUser> KeySizeUser for OneTime<U> {
    type KeySize = U::KeySize;
}

impl<U: KeyInit> KeyInit for OneTime<U> {
    fn new(key: &Key<Self>) -> Self {
        Self {
            hash: U::new(key),
            pending: Vec::new(),
        }
    }
}

impl<U: BlockSizeUser> OutputSizeUser for OneTime<U> {
    type OutputSize = U::BlockSize;
}

impl<U> MacMarker for OneTime<U> {}

impl<U: Finish> Update for OneTime<U> {
    fn update(&mut self, mut data: &[u8]) {
        let block_size = U::block_size();
        if !self.pending.is_empty() {
            let take = (block_size - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() < block_size {
                return;
            }
            self.hash.update_padded(&self.pending);
            self.pending.clear();
        }
        let full = data.len() - data.len() % block_size;
        self.hash.update_padded(&data[..full]);
        self.pending.extend_from_slice(&data[full..]);
    }
}

impl<U: Finish> FixedOutput for OneTime<U> {
    fn finalize_into(self, out: &mut Output<Self>) {
        *out = self.hash.finish(&self.pending);
    }
}

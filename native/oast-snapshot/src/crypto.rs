//! 快照用的密钥派生和 AEAD 封装。
//!
//! 算法只用库，不自己造。块编号和密钥都按槽位分开，跨槽位看不出重复。

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use oast_core::SlotId;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Result, SnapshotError};

pub(crate) const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// 槽位级主密钥。出了这个模块就不再露面，丢了自动擦。
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SlotKey([u8; 32]);

impl SlotKey {
    pub(crate) fn derive(master: &[u8; 32], slot: SlotId) -> Self {
        let mut msg = Vec::with_capacity(24);
        msg.extend_from_slice(b"oastxx/snapshot/slot/v1");
        msg.extend_from_slice(&slot.get().to_le_bytes());
        Self(hmac_sha256(master, &msg))
    }

    pub(crate) fn chunk_id(&self, data: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new(&self.0);
        mac.update(b"oastxx/snapshot/chunk-id/v1");
        mac.update(data);
        mac.finish()
    }

    pub(crate) fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| SnapshotError::Crypto)?;
        cipher
            .encrypt(Nonce::from_slice(nonce), Payload { msg: data, aad })
            .map_err(|_| SnapshotError::Crypto)
    }

    /// 解密不区分「坏了」和「密钥不对」，统一返回 `None`，由调用方换成人能看懂的错。
    pub(crate) fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &[u8],
    ) -> Option<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: data, aad })
            .ok()
    }

    pub(crate) fn chunk_aead(&self, id: &[u8; 32]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
        (
            Zeroizing::new(self.derive_label(b"oastxx/snapshot/chunk-key/v1", id)),
            self.derive_nonce(b"oastxx/snapshot/chunk-nonce/v1", id),
        )
    }

    pub(crate) fn manifest_aead(&self, snapshot_id: &[u8; 16]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
        (
            Zeroizing::new(self.derive_label(b"oastxx/snapshot/manifest-key/v1", snapshot_id)),
            self.derive_nonce(b"oastxx/snapshot/manifest-nonce/v1", snapshot_id),
        )
    }

    fn derive_label(&self, domain: &[u8], input: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new(&self.0);
        mac.update(domain);
        mac.update(input);
        mac.finish()
    }

    fn derive_nonce(&self, domain: &[u8], input: &[u8]) -> [u8; NONCE_LEN] {
        let digest = self.derive_label(domain, input);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&digest[..NONCE_LEN]);
        nonce
    }
}

/// RFC 2104 的 HMAC-SHA256。只做这一个算法，几行就够。
struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 64];
        if key.len() > block.len() {
            let digest: [u8; 32] = Sha256::digest(key).into();
            block[..digest.len()].copy_from_slice(&digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, slot) in block.iter().enumerate() {
            ipad[i] ^= slot;
            opad[i] ^= slot;
        }

        let mut inner = Sha256::new();
        inner.update(ipad);
        let mut outer = Sha256::new();
        outer.update(opad);

        ipad.zeroize();
        opad.zeroize();
        block.zeroize();
        Self { inner, outer }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finish(self) -> [u8; 32] {
        let inner_digest: [u8; 32] = self.inner.finalize().into();
        let mut outer = self.outer;
        outer.update(inner_digest);
        outer.finalize().into()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finish()
}

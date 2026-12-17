//! 加密数据块。地址按槽位密钥算，同槽相同内容只存一份。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::crypto::{SlotKey, TAG_LEN};
use crate::format::CHUNK_SIZE;
use crate::util::{hex_encode, write_new_file};
use crate::{Result, SnapshotError};

const OBJ_MAGIC: &[u8; 4] = b"OBJ1";
const OBJ_HEADER_LEN: usize = 4 + 4 + 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PutOutcome {
    New,
    Reused,
}

pub(crate) fn put(
    objects_root: &Path,
    key: &SlotKey,
    plaintext: &[u8],
) -> Result<([u8; 32], PutOutcome)> {
    if plaintext.is_empty() || plaintext.len() > CHUNK_SIZE {
        return Err(SnapshotError::BadManifest("chunk-len"));
    }
    let id = key.chunk_id(plaintext);
    let path = object_path(objects_root, &id);
    let len = plaintext.len() as u32;

    match fs::read(&path) {
        Ok(existing) => {
            open_object(&existing, key, &id, len)?;
            return Ok((id, PutOutcome::Reused));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let mut header = [0u8; OBJ_HEADER_LEN];
    header[..4].copy_from_slice(OBJ_MAGIC);
    header[4..8].copy_from_slice(&len.to_le_bytes());
    header[8..40].copy_from_slice(&id);

    let (enc_key, nonce) = key.chunk_aead(&id);
    let ciphertext = key.seal(&enc_key, &nonce, &header, plaintext)?;
    let mut body = Vec::with_capacity(OBJ_HEADER_LEN + ciphertext.len());
    body.extend_from_slice(&header);
    body.extend_from_slice(&ciphertext);

    let shard = path
        .parent()
        .ok_or(SnapshotError::BadManifest("chunk-path"))?;
    let text = hex_encode(&id);
    if write_new_file(shard, &text[..16], &path, &body)? {
        return Ok((id, PutOutcome::New));
    }

    // 另一个写手刚好抢先落了同一块，验一下直接算复用。
    let existing = fs::read(&path)?;
    open_object(&existing, key, &id, len)?;
    Ok((id, PutOutcome::Reused))
}

pub(crate) fn read(
    objects_root: &Path,
    key: &SlotKey,
    id: &[u8; 32],
    expected_len: u32,
) -> Result<Vec<u8>> {
    let path = object_path(objects_root, id);
    let text = hex_encode(id);
    let body = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotError::ChunkMissing(text));
        }
        Err(err) => return Err(err.into()),
    };
    open_object(&body, key, id, expected_len)
}

fn open_object(body: &[u8], key: &SlotKey, id: &[u8; 32], expected_len: u32) -> Result<Vec<u8>> {
    let text = hex_encode(id);
    let expected_total = OBJ_HEADER_LEN + expected_len as usize + TAG_LEN;
    if body.len() != expected_total {
        return Err(SnapshotError::CorruptChunk(text));
    }
    check_header(body, id, expected_len)?;

    let header = &body[..OBJ_HEADER_LEN];
    let ciphertext = &body[OBJ_HEADER_LEN..];
    let (enc_key, nonce) = key.chunk_aead(id);
    let plaintext = key
        .open(&enc_key, &nonce, header, ciphertext)
        .ok_or_else(|| SnapshotError::CorruptChunk(text.clone()))?;
    if plaintext.len() != expected_len as usize || key.chunk_id(&plaintext) != *id {
        return Err(SnapshotError::CorruptChunk(text));
    }
    Ok(plaintext)
}

fn check_header(body: &[u8], id: &[u8; 32], expected_len: u32) -> Result<()> {
    if body.len() < OBJ_HEADER_LEN || &body[..4] != OBJ_MAGIC {
        return Err(SnapshotError::CorruptChunk(hex_encode(id)));
    }
    let stored_len = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
    if stored_len != expected_len || body[8..40] != id[..] {
        return Err(SnapshotError::CorruptChunk(hex_encode(id)));
    }
    Ok(())
}

fn object_path(objects_root: &Path, id: &[u8; 32]) -> PathBuf {
    let text = hex_encode(id);
    objects_root.join(&text[..2]).join(format!("{text}.obj"))
}

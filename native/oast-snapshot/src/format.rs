//! 快照的公开索引头、加密清单和路径规矩。
//!
//! 索引头不加密，只放编号、时间和几个计数；真正的文件表整份加密。

use std::collections::BTreeSet;

use oast_core::SlotId;
use serde::{Deserialize, Serialize};

use crate::crypto::TAG_LEN;
use crate::util::{hex_decode, hex_encode};
use crate::{Result, SnapshotError, SnapshotInfo};

pub(crate) const CHUNK_SIZE: usize = 256 * 1024;
pub(crate) const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub(crate) const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub(crate) const MAX_FILES: usize = 200_000;
pub(crate) const MAX_DIRS: usize = 100_000;
pub(crate) const MAX_CHUNKS: usize = 1_000_000;
pub(crate) const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_DEPTH: usize = 64;
const MAX_PATH_BYTES: usize = 4096;
const MAX_COMPONENT_BYTES: usize = 255;
pub(crate) const MANIFEST_VERSION: u32 = 1;

const INDEX_MAGIC: &[u8; 8] = b"OIDX0001";
pub(crate) const HEADER_LEN: usize = 79;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexHeader {
    pub slot: u16,
    pub id: [u8; 16],
    pub parent: Option<[u8; 16]>,
    pub created_at_ms: u64,
    pub files: u32,
    pub dirs: u32,
    pub total_bytes: u64,
    pub chunks_new: u32,
    pub chunks_reused: u32,
    pub manifest_plain_len: u32,
}

impl IndexHeader {
    pub(crate) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..8].copy_from_slice(INDEX_MAGIC);
        out[8..10].copy_from_slice(&self.slot.to_le_bytes());
        out[10..26].copy_from_slice(&self.id);
        out[26..34].copy_from_slice(&self.created_at_ms.to_le_bytes());
        out[34] = u8::from(self.parent.is_some());
        if let Some(parent) = self.parent {
            out[35..51].copy_from_slice(&parent);
        }
        out[51..55].copy_from_slice(&self.files.to_le_bytes());
        out[55..59].copy_from_slice(&self.dirs.to_le_bytes());
        out[59..67].copy_from_slice(&self.total_bytes.to_le_bytes());
        out[67..71].copy_from_slice(&self.chunks_new.to_le_bytes());
        out[71..75].copy_from_slice(&self.chunks_reused.to_le_bytes());
        out[75..79].copy_from_slice(&self.manifest_plain_len.to_le_bytes());
        out
    }

    pub(crate) fn to_info(&self) -> Result<SnapshotInfo> {
        let slot = SlotId::new(self.slot).map_err(|_| SnapshotError::BadHeader("slot"))?;
        Ok(SnapshotInfo {
            id: hex_encode(&self.id),
            parent: self.parent.map(|bytes| hex_encode(&bytes)),
            slot,
            created_at_ms: self.created_at_ms,
            files: self.files,
            dirs: self.dirs,
            total_bytes: self.total_bytes,
            chunks_new: self.chunks_new,
            chunks_reused: self.chunks_reused,
        })
    }
}

pub(crate) fn decode_header(
    bytes: &[u8],
    total_len: u64,
    expected_slot: SlotId,
) -> Result<IndexHeader> {
    if bytes.len() < HEADER_LEN {
        return Err(SnapshotError::BadHeader("short"));
    }
    if &bytes[..8] != INDEX_MAGIC {
        return Err(SnapshotError::BadHeader("magic"));
    }

    let slot = read_u16(bytes, 8);
    if slot != expected_slot.get() {
        return Err(SnapshotError::ForeignSlot {
            expected: expected_slot.get(),
            found: slot,
        });
    }

    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[10..26]);
    let created_at_ms = read_u64(bytes, 26);
    let parent_flag = bytes[34];
    let mut parent_bytes = [0u8; 16];
    parent_bytes.copy_from_slice(&bytes[35..51]);
    let parent = match parent_flag {
        0 => {
            if parent_bytes != [0u8; 16] {
                return Err(SnapshotError::BadHeader("parent"));
            }
            None
        }
        1 => {
            if parent_bytes == id {
                return Err(SnapshotError::BadHeader("parent"));
            }
            Some(parent_bytes)
        }
        _ => return Err(SnapshotError::BadHeader("parent")),
    };

    let files = read_u32(bytes, 51);
    let dirs = read_u32(bytes, 55);
    let total_bytes = read_u64(bytes, 59);
    let chunks_new = read_u32(bytes, 67);
    let chunks_reused = read_u32(bytes, 71);
    let manifest_plain_len = read_u32(bytes, 75);

    if files as usize > MAX_FILES || dirs as usize > MAX_DIRS {
        return Err(SnapshotError::BadHeader("count"));
    }
    if total_bytes > MAX_TOTAL_BYTES {
        return Err(SnapshotError::BadHeader("size"));
    }
    if (chunks_new as usize).saturating_add(chunks_reused as usize) > MAX_CHUNKS {
        return Err(SnapshotError::BadHeader("chunks"));
    }
    let plain_len = manifest_plain_len as usize;
    if plain_len == 0 || plain_len > MAX_MANIFEST_BYTES {
        return Err(SnapshotError::BadHeader("manifest-size"));
    }
    if total_len != (HEADER_LEN + plain_len + TAG_LEN) as u64 {
        return Err(SnapshotError::BadHeader("length"));
    }

    Ok(IndexHeader {
        slot,
        id,
        parent,
        created_at_ms,
        files,
        dirs,
        total_bytes,
        chunks_new,
        chunks_reused,
        manifest_plain_len,
    })
}

fn read_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(buf)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub version: u32,
    pub root_mode: u32,
    pub dirs: Vec<DirEntry>,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirEntry {
    pub path: String,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileEntry {
    pub path: String,
    pub mode: u32,
    pub size: u64,
    pub mtime_ms: i64,
    pub chunks: Vec<ChunkRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChunkRef {
    pub id: String,
    pub len: u32,
}

impl Manifest {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.version != MANIFEST_VERSION {
            return Err(SnapshotError::BadManifest("version"));
        }
        if self.root_mode > 0o777 {
            return Err(SnapshotError::BadManifest("mode"));
        }
        if self.dirs.len() > MAX_DIRS {
            return Err(SnapshotError::TooLarge("dirs"));
        }
        if self.files.len() > MAX_FILES {
            return Err(SnapshotError::TooLarge("files"));
        }

        let mut dirs = BTreeSet::new();
        let mut prev_dir: Option<&str> = None;
        for dir in &self.dirs {
            validate_rel_path(&dir.path)?;
            if dir.mode > 0o777 {
                return Err(SnapshotError::BadManifest("mode"));
            }
            if prev_dir.is_some_and(|prev| prev.as_bytes() >= dir.path.as_bytes()) {
                return Err(SnapshotError::BadManifest("dir-order"));
            }
            if let Some(parent) = parent_path(&dir.path) {
                if !dirs.contains(parent) {
                    return Err(SnapshotError::BadManifest("dir-parent"));
                }
            }
            dirs.insert(dir.path.as_str());
            prev_dir = Some(&dir.path);
        }

        let mut total_bytes = 0u64;
        let mut total_chunks = 0usize;
        let mut prev_file: Option<&str> = None;
        for file in &self.files {
            validate_rel_path(&file.path)?;
            if file.mode > 0o777 {
                return Err(SnapshotError::BadManifest("mode"));
            }
            if prev_file.is_some_and(|prev| prev.as_bytes() >= file.path.as_bytes()) {
                return Err(SnapshotError::BadManifest("file-order"));
            }
            if dirs.contains(file.path.as_str()) {
                return Err(SnapshotError::BadManifest("file-dir-clash"));
            }
            if let Some(parent) = parent_path(&file.path) {
                if !dirs.contains(parent) {
                    return Err(SnapshotError::BadManifest("file-parent"));
                }
            }
            if file.size > MAX_FILE_BYTES {
                return Err(SnapshotError::TooLarge("file"));
            }

            let mut sum = 0u64;
            let last_index = file.chunks.len().saturating_sub(1);
            for (index, chunk) in file.chunks.iter().enumerate() {
                if chunk.id.len() != 64 || hex_decode::<32>(&chunk.id).is_none() {
                    return Err(SnapshotError::BadManifest("chunk-id"));
                }
                let len = chunk.len as usize;
                if len == 0 || len > CHUNK_SIZE {
                    return Err(SnapshotError::BadManifest("chunk-len"));
                }
                if index != last_index && len != CHUNK_SIZE {
                    return Err(SnapshotError::BadManifest("chunk-split"));
                }
                sum = sum
                    .checked_add(u64::from(chunk.len))
                    .ok_or(SnapshotError::BadManifest("size"))?;
            }
            if sum != file.size {
                return Err(SnapshotError::BadManifest("size"));
            }
            if (file.size == 0) != file.chunks.is_empty() {
                return Err(SnapshotError::BadManifest("chunks"));
            }
            total_chunks = total_chunks
                .checked_add(file.chunks.len())
                .ok_or(SnapshotError::TooLarge("chunks"))?;
            if total_chunks > MAX_CHUNKS {
                return Err(SnapshotError::TooLarge("chunks"));
            }
            total_bytes = total_bytes
                .checked_add(file.size)
                .ok_or(SnapshotError::TooLarge("bytes"))?;
            if total_bytes > MAX_TOTAL_BYTES {
                return Err(SnapshotError::TooLarge("bytes"));
            }
            prev_file = Some(&file.path);
        }
        Ok(())
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        self.files.iter().map(|file| file.size).sum()
    }

    pub(crate) fn total_chunks(&self) -> usize {
        self.files.iter().map(|file| file.chunks.len()).sum()
    }
}

pub(crate) fn validate_rel_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\0')
    {
        return Err(SnapshotError::InvalidPath(path.to_owned()));
    }
    let mut depth = 0usize;
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.len() > MAX_COMPONENT_BYTES {
            return Err(SnapshotError::InvalidPath(path.to_owned()));
        }
        depth += 1;
        if depth > MAX_DEPTH {
            return Err(SnapshotError::TooLarge("depth"));
        }
    }
    Ok(())
}

pub(crate) fn parent_path(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(parent, _)| parent)
}

pub(crate) fn parse_snapshot_id(text: &str) -> Result<[u8; 16]> {
    hex_decode::<16>(text).ok_or_else(|| SnapshotError::BadSnapshotId(text.to_owned()))
}

pub(crate) fn decode_chunk_id(text: &str) -> Option<[u8; 32]> {
    hex_decode::<32>(text)
}

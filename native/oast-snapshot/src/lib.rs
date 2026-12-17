//! 槽位数据的分块加密快照。
//!
//! 每次快照都从源目录现扫，内容按 256 KiB 切块去重，块和文件清单都加密。
//! 恢复先写到同级的临时目录，写完校验过再改名，半截数据不会碰到正式目录。

mod chunk;
mod crypto;
mod format;
mod util;

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oast_core::SlotId;
use thiserror::Error;

use crate::chunk::PutOutcome;
use crate::crypto::SlotKey;
use crate::format::{
    CHUNK_SIZE, ChunkRef, DirEntry, FileEntry, HEADER_LEN, IndexHeader, MANIFEST_VERSION,
    MAX_CHUNKS, MAX_DIRS, MAX_FILE_BYTES, MAX_FILES, MAX_MANIFEST_BYTES, MAX_TOTAL_BYTES, Manifest,
    decode_chunk_id, decode_header, parse_snapshot_id, validate_rel_path,
};
use crate::util::{hex_decode, hex_encode, open_dir, random_bytes, sync_dir, write_new_file};

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("文件读写出错：{0}")]
    Io(#[from] io::Error),

    #[error("系统随机源出错")]
    Rng,

    #[error("加密失败")]
    Crypto,

    #[error("加密清单校验不过，文件改过或密钥不对")]
    CorruptManifest,

    #[error("快照编号不合法：{0}")]
    BadSnapshotId(String),

    #[error("路径不合法：{0}")]
    InvalidPath(String),

    #[error("快照索引头不合法：{0}")]
    BadHeader(&'static str),

    #[error("快照清单不合法：{0}")]
    BadManifest(&'static str),

    #[error("槽位 {expected} 的快照库里混进了槽位 {found} 的记录")]
    ForeignSlot { expected: u16, found: u16 },

    #[error("找不到快照：{0}")]
    SnapshotMissing(String),

    #[error("快照已经存在：{0}")]
    SnapshotExists(String),

    #[error("找不到数据块：{0}")]
    ChunkMissing(String),

    #[error("数据块坏了：{0}")]
    CorruptChunk(String),

    #[error("这个条目不能进快照（符号链接或特殊文件）：{0}")]
    UnsupportedEntry(String),

    #[error("路径不是 UTF-8：{0}")]
    NonUtf8Path(String),

    #[error("超过上限：{0}")]
    TooLarge(&'static str),

    #[error("快照期间文件变了：{0}")]
    Changed(String),

    #[error("目标已经存在：{0}")]
    TargetExists(String),

    #[error("目标路径不合法：{0}")]
    BadTarget(String),

    #[error("锁坏了")]
    Lock,
}

pub type Result<T> = std::result::Result<T, SnapshotError>;

/// 一个快照的公开信息。不含文件表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub id: String,
    pub parent: Option<String>,
    pub slot: SlotId,
    pub created_at_ms: u64,
    pub files: u32,
    pub dirs: u32,
    pub total_bytes: u64,
    pub chunks_new: u32,
    pub chunks_reused: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreReport {
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    pub chunks: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyReport {
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    pub chunks: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneReport {
    pub kept_chunks: usize,
    pub removed_chunks: usize,
    pub removed_bytes: u64,
}

/// 某个槽位的快照库。创建、恢复、校验和清理由它统一管。
pub struct SnapshotStore {
    root: PathBuf,
    slot: SlotId,
    key: SlotKey,
    lock: Mutex<()>,
}

impl SnapshotStore {
    pub fn open(root: impl Into<PathBuf>, slot: SlotId, master: &[u8; 32]) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("index"))?;
        fs::create_dir_all(root.join("objects"))?;
        Ok(Self {
            root,
            slot,
            key: SlotKey::derive(master, slot),
            lock: Mutex::new(()),
        })
    }

    /// 扫一遍 `source` 存一份新快照。`parent` 只记谱系，去重靠块内容自己。
    pub fn create(
        &self,
        source: &Path,
        created_at_ms: u64,
        parent: Option<&str>,
    ) -> Result<SnapshotInfo> {
        let _guard = self.lock.lock().map_err(|_| SnapshotError::Lock)?;
        self.create_locked(source, created_at_ms, parent)
    }

    pub fn list(&self) -> Result<Vec<SnapshotInfo>> {
        let _guard = self.lock.lock().map_err(|_| SnapshotError::Lock)?;
        self.list_locked()
    }

    pub fn verify(&self, id: &str) -> Result<VerifyReport> {
        let _guard = self.lock.lock().map_err(|_| SnapshotError::Lock)?;
        self.verify_locked(id)
    }

    /// 把快照解到 `target`。目标必须还不存在，写完整块再整体改名过去。
    pub fn restore(&self, id: &str, target: &Path) -> Result<RestoreReport> {
        let _guard = self.lock.lock().map_err(|_| SnapshotError::Lock)?;
        self.restore_locked(id, target)
    }

    pub fn delete(&self, id: &str) -> Result<bool> {
        let _guard = self.lock.lock().map_err(|_| SnapshotError::Lock)?;
        self.delete_locked(id)
    }

    /// 清掉没有快照引用的块。先读完所有清单再动手，坏一份就整轮不动。
    pub fn prune(&self) -> Result<PruneReport> {
        let _guard = self.lock.lock().map_err(|_| SnapshotError::Lock)?;
        self.prune_locked()
    }

    fn index_dir(&self) -> PathBuf {
        self.root.join("index")
    }

    fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    fn index_path(&self, id: &[u8; 16]) -> PathBuf {
        self.index_dir().join(format!("{}.idx", hex_encode(id)))
    }

    fn create_locked(
        &self,
        source: &Path,
        created_at_ms: u64,
        parent: Option<&str>,
    ) -> Result<SnapshotInfo> {
        let parent_id = match parent {
            Some(text) => {
                let bytes = parse_snapshot_id(text)?;
                match fs::symlink_metadata(self.index_path(&bytes)) {
                    Ok(meta) if meta.file_type().is_file() => {}
                    Ok(_) => return Err(SnapshotError::BadHeader("type")),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Err(SnapshotError::SnapshotMissing(text.to_owned()));
                    }
                    Err(err) => return Err(err.into()),
                }
                Some(bytes)
            }
            None => None,
        };

        let source_meta = fs::symlink_metadata(source)?;
        if source_meta.file_type().is_symlink() || !source_meta.file_type().is_dir() {
            return Err(SnapshotError::UnsupportedEntry(
                source.to_string_lossy().into_owned(),
            ));
        }
        let root_mode = source_meta.mode() & 0o777;

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        walk_dir(source, "", 0, &mut dirs, &mut files)?;
        dirs.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut manifest_files = Vec::with_capacity(files.len());
        let mut total_bytes = 0u64;
        let mut chunks_new = 0u32;
        let mut chunks_reused = 0u32;

        for file in files {
            let (entry, new_count, reused_count) = self.store_file(&file, &mut buf)?;
            chunks_new = chunks_new
                .checked_add(new_count)
                .ok_or(SnapshotError::TooLarge("chunks"))?;
            chunks_reused = chunks_reused
                .checked_add(reused_count)
                .ok_or(SnapshotError::TooLarge("chunks"))?;
            if (chunks_new as usize).saturating_add(chunks_reused as usize) > MAX_CHUNKS {
                return Err(SnapshotError::TooLarge("chunks"));
            }
            total_bytes = total_bytes
                .checked_add(entry.size)
                .ok_or(SnapshotError::TooLarge("bytes"))?;
            if total_bytes > MAX_TOTAL_BYTES {
                return Err(SnapshotError::TooLarge("bytes"));
            }
            manifest_files.push(entry);
        }

        let manifest = Manifest {
            version: MANIFEST_VERSION,
            root_mode,
            dirs,
            files: manifest_files,
        };
        manifest.validate()?;
        let manifest_bytes =
            serde_json::to_vec(&manifest).map_err(|_| SnapshotError::BadManifest("json"))?;
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(SnapshotError::TooLarge("manifest"));
        }

        let id = self.new_snapshot_id()?;
        if parent_id == Some(id) {
            return Err(SnapshotError::BadHeader("parent"));
        }

        let header = IndexHeader {
            slot: self.slot.get(),
            id,
            parent: parent_id,
            created_at_ms,
            files: to_u32(manifest.files.len(), "files")?,
            dirs: to_u32(manifest.dirs.len(), "dirs")?,
            total_bytes,
            chunks_new,
            chunks_reused,
            manifest_plain_len: to_u32(manifest_bytes.len(), "manifest")?,
        };
        let header_bytes = header.encode();
        let (mkey, mnonce) = self.key.manifest_aead(&id);
        let ciphertext = self
            .key
            .seal(&mkey, &mnonce, &header_bytes, &manifest_bytes)?;

        let mut body = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        body.extend_from_slice(&header_bytes);
        body.extend_from_slice(&ciphertext);

        let text = hex_encode(&id);
        if !write_new_file(&self.index_dir(), &text, &self.index_path(&id), &body)? {
            return Err(SnapshotError::SnapshotExists(text));
        }
        header.to_info()
    }

    fn new_snapshot_id(&self) -> Result<[u8; 16]> {
        for _ in 0..8 {
            let id = random_bytes::<16>()?;
            match fs::symlink_metadata(self.index_path(&id)) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(id),
                Err(err) => return Err(err.into()),
            }
        }
        Err(SnapshotError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "快照编号连撞了几次",
        )))
    }

    fn store_file(&self, file: &WalkFile, buf: &mut [u8]) -> Result<(FileEntry, u32, u32)> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut opened = match options.open(&file.abs) {
            Ok(handle) => handle,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(SnapshotError::UnsupportedEntry(file.path.clone()));
            }
            Err(err) => return Err(err.into()),
        };
        let meta = opened.metadata()?;
        if !same_file_state(&meta, &file.meta) {
            return Err(SnapshotError::Changed(file.path.clone()));
        }

        let mut chunks = Vec::new();
        let mut read_total = 0u64;
        let mut new_count = 0u32;
        let mut reused_count = 0u32;
        loop {
            let got = read_chunk(&mut opened, buf)?;
            if got == 0 {
                break;
            }
            let (id, outcome) = chunk::put(&self.objects_dir(), &self.key, &buf[..got])?;
            match outcome {
                PutOutcome::New => new_count += 1,
                PutOutcome::Reused => reused_count += 1,
            }
            chunks.push(ChunkRef {
                id: hex_encode(&id),
                len: to_u32(got, "chunk-len")?,
            });
            read_total = read_total
                .checked_add(got as u64)
                .ok_or(SnapshotError::TooLarge("file"))?;
        }

        let after = opened.metadata()?;
        if !same_file_state(&after, &meta) || read_total != after.len() {
            return Err(SnapshotError::Changed(file.path.clone()));
        }
        let mtime_ms = after
            .mtime()
            .saturating_mul(1000)
            .saturating_add(after.mtime_nsec() / 1_000_000);

        Ok((
            FileEntry {
                path: file.path.clone(),
                mode: after.mode() & 0o777,
                size: read_total,
                mtime_ms,
                chunks,
            },
            new_count,
            reused_count,
        ))
    }

    fn load_manifest_locked(&self, id_text: &str) -> Result<(IndexHeader, Manifest)> {
        let id = parse_snapshot_id(id_text)?;
        let path = self.index_path(&id);
        let total_len = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => meta.len(),
            Ok(_) => return Err(SnapshotError::BadHeader("type")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(SnapshotError::SnapshotMissing(id_text.to_owned()));
            }
            Err(err) => return Err(err.into()),
        };
        if total_len > (HEADER_LEN + MAX_MANIFEST_BYTES + crypto::TAG_LEN) as u64 {
            return Err(SnapshotError::BadHeader("length"));
        }

        let body = fs::read(&path)?;
        let header = decode_header(&body, total_len, self.slot)?;
        if header.id != id {
            return Err(SnapshotError::BadHeader("id"));
        }

        let (mkey, mnonce) = self.key.manifest_aead(&id);
        let plaintext = self
            .key
            .open(&mkey, &mnonce, &body[..HEADER_LEN], &body[HEADER_LEN..])
            .ok_or(SnapshotError::CorruptManifest)?;
        if plaintext.len() != header.manifest_plain_len as usize {
            return Err(SnapshotError::BadManifest("length"));
        }
        let manifest: Manifest =
            serde_json::from_slice(&plaintext).map_err(|_| SnapshotError::BadManifest("json"))?;
        manifest.validate()?;
        if manifest.files.len() != header.files as usize
            || manifest.dirs.len() != header.dirs as usize
            || manifest.total_bytes() != header.total_bytes
            || manifest.total_chunks()
                != (header.chunks_new as usize).saturating_add(header.chunks_reused as usize)
        {
            return Err(SnapshotError::BadManifest("summary"));
        }
        Ok((header, manifest))
    }

    fn list_locked(&self) -> Result<Vec<SnapshotInfo>> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(self.index_dir()) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(err) => return Err(err.into()),
        };
        for entry in entries {
            let entry = entry?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Some(stem) = name.strip_suffix(".idx") else {
                continue;
            };
            let id = parse_snapshot_id(stem)?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                return Err(SnapshotError::BadHeader("type"));
            }
            let total_len = meta.len();
            if total_len < HEADER_LEN as u64 {
                return Err(SnapshotError::BadHeader("short"));
            }
            let mut first = [0u8; HEADER_LEN];
            File::open(&path)?.read_exact(&mut first)?;
            let header = decode_header(&first, total_len, self.slot)?;
            if header.id != id {
                return Err(SnapshotError::BadHeader("id"));
            }
            out.push(header.to_info()?);
        }
        out.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    fn verify_locked(&self, id_text: &str) -> Result<VerifyReport> {
        let (_header, manifest) = self.load_manifest_locked(id_text)?;
        let mut report = VerifyReport {
            files: manifest.files.len(),
            directories: manifest.dirs.len(),
            bytes: 0,
            chunks: 0,
        };
        for file in &manifest.files {
            for chunk_ref in &file.chunks {
                let id =
                    decode_chunk_id(&chunk_ref.id).ok_or(SnapshotError::BadManifest("chunk-id"))?;
                let plain = chunk::read(&self.objects_dir(), &self.key, &id, chunk_ref.len)?;
                if plain.len() != chunk_ref.len as usize {
                    return Err(SnapshotError::CorruptChunk(chunk_ref.id.clone()));
                }
                report.chunks = report
                    .chunks
                    .checked_add(1)
                    .ok_or(SnapshotError::TooLarge("chunks"))?;
            }
            report.bytes = report
                .bytes
                .checked_add(file.size)
                .ok_or(SnapshotError::TooLarge("bytes"))?;
        }
        Ok(report)
    }

    fn restore_locked(&self, id_text: &str, target: &Path) -> Result<RestoreReport> {
        let (_header, manifest) = self.load_manifest_locked(id_text)?;
        if target.file_name().is_none() {
            return Err(SnapshotError::BadTarget(
                target.to_string_lossy().into_owned(),
            ));
        }
        let parent = target
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => {
                return Err(SnapshotError::BadTarget(
                    target.to_string_lossy().into_owned(),
                ));
            }
        }

        match fs::symlink_metadata(target) {
            Ok(_) => {
                return Err(SnapshotError::TargetExists(
                    target.to_string_lossy().into_owned(),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let stage = create_stage(parent)?;
        let report = match self.fill_stage(&manifest, &stage) {
            Ok(report) => report,
            Err(err) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
        };

        match fs::symlink_metadata(target) {
            Ok(_) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(SnapshotError::TargetExists(
                    target.to_string_lossy().into_owned(),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(err.into());
            }
        }

        match rename_noreplace(&stage, target) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EEXIST) | Some(libc::ENOTEMPTY)
                ) =>
            {
                let _ = fs::remove_dir_all(&stage);
                return Err(SnapshotError::TargetExists(
                    target.to_string_lossy().into_owned(),
                ));
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(err.into());
            }
        }
        sync_dir(parent)?;
        Ok(report)
    }

    fn fill_stage(&self, manifest: &Manifest, stage: &Path) -> Result<RestoreReport> {
        for dir in &manifest.dirs {
            create_private_dir(&stage.join(&dir.path))?;
        }

        let mut report = RestoreReport {
            files: 0,
            directories: manifest.dirs.len(),
            bytes: 0,
            chunks: 0,
        };

        for entry in &manifest.files {
            let path = stage.join(&entry.path);
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let mut file = options.open(&path)?;
            let mut written = 0u64;
            for chunk_ref in &entry.chunks {
                let id =
                    decode_chunk_id(&chunk_ref.id).ok_or(SnapshotError::BadManifest("chunk-id"))?;
                let plain = chunk::read(&self.objects_dir(), &self.key, &id, chunk_ref.len)?;
                file.write_all(&plain)?;
                written = written
                    .checked_add(plain.len() as u64)
                    .ok_or(SnapshotError::BadManifest("size"))?;
                report.chunks += 1;
            }
            if written != entry.size {
                return Err(SnapshotError::BadManifest("size"));
            }
            file.set_permissions(fs::Permissions::from_mode(entry.mode))?;
            file.set_modified(system_time_from_ms(entry.mtime_ms)?)?;
            file.sync_all()?;
            report.files += 1;
            report.bytes = report
                .bytes
                .checked_add(written)
                .ok_or(SnapshotError::BadManifest("size"))?;
        }

        for dir in manifest.dirs.iter().rev() {
            finish_dir(&stage.join(&dir.path), dir.mode)?;
        }
        finish_dir(stage, manifest.root_mode)?;
        Ok(report)
    }

    fn delete_locked(&self, id_text: &str) -> Result<bool> {
        let id = parse_snapshot_id(id_text)?;
        let path = self.index_path(&id);
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_dir(&self.index_dir())?;
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn prune_locked(&self) -> Result<PruneReport> {
        let infos = self.list_locked()?;
        let mut referenced = HashSet::new();
        for info in &infos {
            let (_header, manifest) = self.load_manifest_locked(&info.id)?;
            for file in &manifest.files {
                for chunk_ref in &file.chunks {
                    let id = decode_chunk_id(&chunk_ref.id)
                        .ok_or(SnapshotError::BadManifest("chunk-id"))?;
                    referenced.insert(id);
                }
            }
        }

        let mut removed_chunks = 0usize;
        let mut removed_bytes = 0u64;
        let shards = match fs::read_dir(self.objects_dir()) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(PruneReport {
                    kept_chunks: referenced.len(),
                    removed_chunks,
                    removed_bytes,
                });
            }
            Err(err) => return Err(err.into()),
        };

        for shard in shards {
            let shard = shard?;
            let shard_path = shard.path();
            let shard_meta = fs::symlink_metadata(&shard_path)?;
            if !shard_meta.file_type().is_dir() {
                continue;
            }
            let name_os = shard.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }

            let mut dirty = false;
            for entry in fs::read_dir(&shard_path)? {
                let entry = entry?;
                let file_name = entry.file_name();
                let Some(file_name) = file_name.to_str() else {
                    continue;
                };
                if file_name.starts_with('.') {
                    continue;
                }
                let Some(stem) = file_name.strip_suffix(".obj") else {
                    continue;
                };
                let Some(id) = hex_decode::<32>(stem) else {
                    continue;
                };
                if referenced.contains(&id) {
                    continue;
                }
                let path = entry.path();
                let len = fs::symlink_metadata(&path)?.len();
                match fs::remove_file(&path) {
                    Ok(()) => {
                        removed_chunks += 1;
                        removed_bytes = removed_bytes
                            .checked_add(len)
                            .ok_or(SnapshotError::TooLarge("bytes"))?;
                        dirty = true;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
            }
            if dirty {
                sync_dir(&shard_path)?;
            }
        }

        Ok(PruneReport {
            kept_chunks: referenced.len(),
            removed_chunks,
            removed_bytes,
        })
    }
}

struct WalkFile {
    path: String,
    abs: PathBuf,
    meta: fs::Metadata,
}

fn walk_dir(
    dir: &Path,
    prefix: &str,
    depth: usize,
    dirs: &mut Vec<DirEntry>,
    files: &mut Vec<WalkFile>,
) -> Result<()> {
    if depth > format::MAX_DEPTH {
        return Err(SnapshotError::TooLarge("depth"));
    }

    let mut children = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(SnapshotError::NonUtf8Path(
                entry.path().to_string_lossy().into_owned(),
            ));
        };
        let rel = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        validate_rel_path(&rel)?;
        children.push((rel, entry.path()));
    }
    children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    for (rel, path) in children {
        let meta = fs::symlink_metadata(&path)?;
        let kind = meta.file_type();
        if kind.is_symlink() {
            return Err(SnapshotError::UnsupportedEntry(rel));
        }
        if kind.is_dir() {
            if dirs.len() >= MAX_DIRS {
                return Err(SnapshotError::TooLarge("dirs"));
            }
            dirs.push(DirEntry {
                path: rel.clone(),
                mode: meta.mode() & 0o777,
            });
            walk_dir(&path, &rel, depth + 1, dirs, files)?;
        } else if kind.is_file() {
            if files.len() >= MAX_FILES {
                return Err(SnapshotError::TooLarge("files"));
            }
            if meta.len() > MAX_FILE_BYTES {
                return Err(SnapshotError::TooLarge("file"));
            }
            files.push(WalkFile {
                path: rel,
                abs: path,
                meta,
            });
        } else {
            return Err(SnapshotError::UnsupportedEntry(rel));
        }
    }
    Ok(())
}

fn read_chunk(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut got = 0usize;
    while got < buf.len() {
        match file.read(&mut buf[got..])? {
            0 => break,
            n => got += n,
        }
    }
    Ok(got)
}

fn create_stage(parent: &Path) -> Result<PathBuf> {
    for _ in 0..8 {
        let token = random_bytes::<8>()?;
        let path = parent.join(format!(".oast-restore-{}", hex_encode(&token)));
        match create_private_dir(&path) {
            Ok(()) => return Ok(path),
            Err(SnapshotError::Io(err)) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(SnapshotError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "恢复临时目录连撞了几次",
    )))
}

fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)?;
    let prepared = (|| -> Result<()> {
        let dir = open_dir(path)?;
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        Ok(())
    })();
    if prepared.is_err() {
        let _ = fs::remove_dir(path);
    }
    prepared
}

fn finish_dir(path: &Path, mode: u32) -> Result<()> {
    let dir = open_dir(path)?;
    dir.set_permissions(fs::Permissions::from_mode(mode))?;
    dir.sync_all()?;
    Ok(())
}

fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "路径里有 NUL"))?;
    let to_c = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "路径里有 NUL"))?;
    // renameat2 的 RENAME_NOREPLACE 是 1。
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            1,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
        return match fs::symlink_metadata(to) {
            Ok(_) => Err(io::Error::from_raw_os_error(libc::EEXIST)),
            Err(missing) if missing.kind() == io::ErrorKind::NotFound => fs::rename(from, to),
            Err(other) => Err(other),
        };
    }
    Err(err)
}

fn same_file_state(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.file_type().is_file()
        && right.file_type().is_file()
        && left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

fn system_time_from_ms(ms: i64) -> Result<SystemTime> {
    let span = Duration::from_millis(ms.unsigned_abs());
    let time = if ms >= 0 {
        UNIX_EPOCH.checked_add(span)
    } else {
        UNIX_EPOCH.checked_sub(span)
    };
    time.ok_or(SnapshotError::BadManifest("mtime"))
}

fn to_u32(value: usize, what: &'static str) -> Result<u32> {
    u32::try_from(value).map_err(|_| SnapshotError::TooLarge(what))
}

//! 随机数、十六进制和落盘的小工具。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::{Result, SnapshotError};

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    let mut filled = 0usize;
    while filled < N {
        // 指针指向 out 里还没填的区间，长度如实传，内核只写这一小段。
        let rc = unsafe {
            libc::getrandom(
                out[filled..].as_mut_ptr().cast::<libc::c_void>(),
                N - filled,
                0,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if rc == 0 {
            return Err(SnapshotError::Rng);
        }
        filled += rc as usize;
    }
    Ok(out)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

pub(crate) fn hex_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let raw = text.as_bytes();
    for (index, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[index * 2])?;
        let lo = hex_nibble(raw[index * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn open_dir(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    Ok(options.open(path)?)
}

pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    open_dir(path)?.sync_all()?;
    Ok(())
}

/// 先写临时文件，再硬链接到正式名字。链接自带「不覆盖」语义。
pub(crate) fn write_new_file(
    dir: &Path,
    stem: &str,
    final_path: &Path,
    bytes: &[u8],
) -> Result<bool> {
    fs::create_dir_all(dir)?;
    let (temp_path, mut file) = create_temp(dir, stem)?;

    let result = (|| -> Result<bool> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        match fs::hard_link(&temp_path, final_path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err.into()),
        }
    })();

    let _ = fs::remove_file(&temp_path);
    match result {
        Ok(true) => {
            sync_dir(dir)?;
            Ok(true)
        }
        Ok(false) => Ok(false),
        Err(err) => Err(err),
    }
}

fn create_temp(dir: &Path, stem: &str) -> Result<(PathBuf, File)> {
    for _ in 0..8 {
        let token = random_bytes::<8>()?;
        let name = format!(".{stem}.tmp-{}-{}", std::process::id(), hex_encode(&token));
        let path = dir.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "临时文件名字撞了").into())
}

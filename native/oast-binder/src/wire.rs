//! Binder 命令流、ioctl 号和 Parcel 对象类型。
//!
//! 这里不依赖 libbinder，也不假设命令缓冲区按 8 字节对齐。所有字段都按
//! 协议里的小端字节序读写。

pub const BINDER_WRITE_READ: u64 = ioc(3, b'b', 1, 48) as u64;

pub const BINDER_TYPE_BINDER: u32 = 0x7362_2a85;
pub const BINDER_TYPE_WEAK_BINDER: u32 = 0x7762_2a85;
pub const BINDER_TYPE_HANDLE: u32 = 0x7368_2a85;
pub const BINDER_TYPE_WEAK_HANDLE: u32 = 0x7768_2a85;
pub const BINDER_TYPE_FD: u32 = 0x6664_2a85;
pub const BINDER_TYPE_FDA: u32 = 0x6664_6185;
pub const BINDER_TYPE_PTR: u32 = 0x7074_2a85;

pub const BC_TRANSACTION: u32 = ioc(1, b'c', 0, 64);
pub const BC_REPLY: u32 = ioc(1, b'c', 1, 64);
pub const BC_ACQUIRE_RESULT: u32 = ioc(1, b'c', 2, 4);
pub const BC_FREE_BUFFER: u32 = ioc(1, b'c', 3, 8);
pub const BC_INCREFS: u32 = ioc(1, b'c', 4, 4);
pub const BC_ACQUIRE: u32 = ioc(1, b'c', 5, 4);
pub const BC_RELEASE: u32 = ioc(1, b'c', 6, 4);
pub const BC_DECREFS: u32 = ioc(1, b'c', 7, 4);
pub const BC_INCREFS_DONE: u32 = ioc(1, b'c', 8, 16);
pub const BC_ACQUIRE_DONE: u32 = ioc(1, b'c', 9, 16);
pub const BC_ATTEMPT_ACQUIRE: u32 = ioc(1, b'c', 10, 8);
pub const BC_REGISTER_LOOPER: u32 = ioc(0, b'c', 11, 0);
pub const BC_ENTER_LOOPER: u32 = ioc(0, b'c', 12, 0);
pub const BC_EXIT_LOOPER: u32 = ioc(0, b'c', 13, 0);
pub const BC_REQUEST_DEATH_NOTIFICATION: u32 = ioc(1, b'c', 14, 12);
pub const BC_CLEAR_DEATH_NOTIFICATION: u32 = ioc(1, b'c', 15, 12);
pub const BC_DEAD_BINDER_DONE: u32 = ioc(1, b'c', 16, 8);
pub const BC_TRANSACTION_SG: u32 = ioc(1, b'c', 17, 72);
pub const BC_REPLY_SG: u32 = ioc(1, b'c', 18, 72);

pub const BR_ERROR: u32 = ioc(2, b'r', 0, 4);
pub const BR_OK: u32 = ioc(0, b'r', 1, 0);
pub const BR_TRANSACTION_SEC_CTX: u32 = ioc(2, b'r', 2, 72);
pub const BR_TRANSACTION: u32 = ioc(2, b'r', 2, 64);
pub const BR_REPLY: u32 = ioc(2, b'r', 3, 64);
pub const BR_ACQUIRE_RESULT: u32 = ioc(2, b'r', 4, 4);
pub const BR_DEAD_REPLY: u32 = ioc(0, b'r', 5, 0);
pub const BR_TRANSACTION_COMPLETE: u32 = ioc(0, b'r', 6, 0);
pub const BR_INCREFS: u32 = ioc(2, b'r', 7, 16);
pub const BR_ACQUIRE: u32 = ioc(2, b'r', 8, 16);
pub const BR_RELEASE: u32 = ioc(2, b'r', 9, 16);
pub const BR_DECREFS: u32 = ioc(2, b'r', 10, 16);
pub const BR_ATTEMPT_ACQUIRE: u32 = ioc(2, b'r', 11, 24);
pub const BR_NOOP: u32 = ioc(0, b'r', 12, 0);
pub const BR_SPAWN_LOOPER: u32 = ioc(0, b'r', 13, 0);
pub const BR_FINISHED: u32 = ioc(0, b'r', 14, 0);
pub const BR_DEAD_BINDER: u32 = ioc(2, b'r', 15, 8);
pub const BR_CLEAR_DEATH_NOTIFICATION_DONE: u32 = ioc(2, b'r', 16, 8);
pub const BR_FAILED_REPLY: u32 = ioc(0, b'r', 17, 0);
pub const BR_FROZEN_REPLY: u32 = ioc(0, b'r', 18, 0);
pub const BR_ONEWAY_SPAM_SUSPECT: u32 = ioc(0, b'r', 19, 0);

const fn ioc(dir: u32, kind: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((kind as u32) << 8) | nr as u32
}

pub fn get_u16(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub fn get_u32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn get_u64(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// `struct binder_write_read`，固定 48 字节。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteRead {
    pub write_size: u64,
    pub write_consumed: u64,
    pub write_buffer: u64,
    pub read_size: u64,
    pub read_consumed: u64,
    pub read_buffer: u64,
}

impl WriteRead {
    pub const SIZE: usize = 48;

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            write_size: get_u64(buf, 0)?,
            write_consumed: get_u64(buf, 8)?,
            write_buffer: get_u64(buf, 16)?,
            read_size: get_u64(buf, 24)?,
            read_consumed: get_u64(buf, 32)?,
            read_buffer: get_u64(buf, 40)?,
        })
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        put_u64(&mut out, 0, self.write_size);
        put_u64(&mut out, 8, self.write_consumed);
        put_u64(&mut out, 16, self.write_buffer);
        put_u64(&mut out, 24, self.read_size);
        put_u64(&mut out, 32, self.read_consumed);
        put_u64(&mut out, 40, self.read_buffer);
        out
    }
}

/// `struct binder_transaction_data`，64 位 ABI 下 64 字节。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionData {
    pub target: u64,
    pub cookie: u64,
    pub code: u32,
    pub flags: u32,
    pub sender_pid: i32,
    pub sender_euid: u32,
    pub data_size: u64,
    pub offsets_size: u64,
    pub buffer: u64,
    pub offsets: u64,
}

impl TransactionData {
    pub const SIZE: usize = 64;

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            target: get_u64(buf, 0)?,
            cookie: get_u64(buf, 8)?,
            code: get_u32(buf, 16)?,
            flags: get_u32(buf, 20)?,
            sender_pid: get_u32(buf, 24)? as i32,
            sender_euid: get_u32(buf, 28)?,
            data_size: get_u64(buf, 32)?,
            offsets_size: get_u64(buf, 40)?,
            buffer: get_u64(buf, 48)?,
            offsets: get_u64(buf, 56)?,
        })
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        put_u64(&mut out, 0, self.target);
        put_u64(&mut out, 8, self.cookie);
        put_u32(&mut out, 16, self.code);
        put_u32(&mut out, 20, self.flags);
        put_u32(&mut out, 24, self.sender_pid as u32);
        put_u32(&mut out, 28, self.sender_euid);
        put_u64(&mut out, 32, self.data_size);
        put_u64(&mut out, 40, self.offsets_size);
        put_u64(&mut out, 48, self.buffer);
        put_u64(&mut out, 56, self.offsets);
        out
    }

    pub fn target_handle(&self) -> u32 {
        self.target as u32
    }

    pub fn set_target_handle(&mut self, handle: u32) {
        let high = self.target & !0xffff_ffff;
        self.target = high | handle as u64;
    }
}

/// 写方向命令的负载长度。None 表示不认识的命令，调用方应放弃改写。
pub fn write_payload_len(cmd: u32) -> Option<usize> {
    match cmd {
        BC_TRANSACTION | BC_REPLY => Some(64),
        BC_TRANSACTION_SG | BC_REPLY_SG => Some(72),
        BC_ACQUIRE_RESULT => Some(4),
        BC_FREE_BUFFER => Some(8),
        BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => Some(4),
        BC_INCREFS_DONE | BC_ACQUIRE_DONE => Some(16),
        BC_ATTEMPT_ACQUIRE => Some(8),
        BC_REGISTER_LOOPER | BC_ENTER_LOOPER | BC_EXIT_LOOPER => Some(0),
        BC_REQUEST_DEATH_NOTIFICATION | BC_CLEAR_DEATH_NOTIFICATION => Some(12),
        BC_DEAD_BINDER_DONE => Some(8),
        _ => None,
    }
}

/// 读方向命令的负载长度。None 表示停下，不碰后面的字节。
pub fn read_payload_len(cmd: u32) -> Option<usize> {
    match cmd {
        BR_ERROR | BR_ACQUIRE_RESULT => Some(4),
        BR_OK
        | BR_DEAD_REPLY
        | BR_TRANSACTION_COMPLETE
        | BR_NOOP
        | BR_SPAWN_LOOPER
        | BR_FINISHED
        | BR_FAILED_REPLY
        | BR_FROZEN_REPLY
        | BR_ONEWAY_SPAM_SUSPECT => Some(0),
        BR_TRANSACTION | BR_REPLY => Some(64),
        BR_TRANSACTION_SEC_CTX => Some(72),
        BR_INCREFS | BR_ACQUIRE | BR_RELEASE | BR_DECREFS => Some(16),
        BR_ATTEMPT_ACQUIRE => Some(24),
        BR_DEAD_BINDER | BR_CLEAR_DEATH_NOTIFICATION_DONE => Some(8),
        _ => None,
    }
}

/// Parcel offsets 表里的对象长度；类型未知就返回 None。
pub fn object_len(kind: u32) -> Option<usize> {
    match kind {
        BINDER_TYPE_BINDER
        | BINDER_TYPE_WEAK_BINDER
        | BINDER_TYPE_HANDLE
        | BINDER_TYPE_WEAK_HANDLE
        | BINDER_TYPE_FD => Some(24),
        BINDER_TYPE_FDA => Some(32),
        BINDER_TYPE_PTR => Some(40),
        _ => None,
    }
}

//! 无锁对象池：incoming Parcel 临时缓冲映射和 binder 代理句柄映射。
//!
//! 槽位固定，热路径里不分配、不睡眠。池满了就用原值，绝不把事务弄丢。

use std::sync::atomic::{AtomicU64, Ordering};

const BUFFER_SLOTS: usize = 128;
const HANDLE_SLOTS: usize = 256;
const EMPTY: u64 = 0;
const RESERVED: u64 = u64::MAX;

/// 接收方向换出来的临时 Parcel 缓冲：临时指针 -> 原来的 binder 缓冲指针。
pub(crate) struct BufferPool {
    keys: [AtomicU64; BUFFER_SLOTS],
    orig: [AtomicU64; BUFFER_SLOTS],
    lens: [AtomicU64; BUFFER_SLOTS],
}

impl BufferPool {
    pub(crate) const fn new() -> Self {
        Self {
            keys: [const { AtomicU64::new(0) }; BUFFER_SLOTS],
            orig: [const { AtomicU64::new(0) }; BUFFER_SLOTS],
            lens: [const { AtomicU64::new(0) }; BUFFER_SLOTS],
        }
    }

    pub(crate) fn insert(&self, key: u64, orig: u64, len: usize) -> bool {
        if key == EMPTY || key == RESERVED {
            return false;
        }
        for i in 0..BUFFER_SLOTS {
            if self.keys[i].load(Ordering::Relaxed) != EMPTY {
                continue;
            }
            if self.keys[i]
                .compare_exchange(EMPTY, RESERVED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            self.orig[i].store(orig, Ordering::Relaxed);
            self.lens[i].store(len as u64, Ordering::Relaxed);
            self.keys[i].store(key, Ordering::Release);
            return true;
        }
        false
    }

    pub(crate) fn lookup(&self, key: u64) -> Option<u64> {
        if key == EMPTY || key == RESERVED {
            return None;
        }
        for i in 0..BUFFER_SLOTS {
            if self.keys[i].load(Ordering::Acquire) == key {
                return Some(self.orig[i].load(Ordering::Relaxed));
            }
        }
        None
    }

    /// 返回 (原 binder 缓冲指针, 映射长度)。
    pub(crate) fn remove(&self, key: u64) -> Option<(u64, usize)> {
        if key == EMPTY || key == RESERVED {
            return None;
        }
        loop {
            let mut found = None;
            for i in 0..BUFFER_SLOTS {
                if self.keys[i].load(Ordering::Acquire) == key {
                    let orig = self.orig[i].load(Ordering::Relaxed);
                    let len = self.lens[i].load(Ordering::Relaxed) as usize;
                    if self.keys[i]
                        .compare_exchange(key, EMPTY, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return Some((orig, len));
                    }
                    found = Some(());
                    break;
                }
            }
            found?;
        }
    }
}

/// binder 代理句柄：真实句柄与槽位内虚拟句柄互查。
///
/// 虚拟句柄从 0x4000 开始排，避开内核发的小句柄，0 号 servicemanager 不映射。
/// 别往高位放：libbinder 拿句柄当下标，高位句柄会把它那张表撑到几十 G。
pub(crate) struct HandlePool {
    slots: [AtomicU64; HANDLE_SLOTS],
}

impl HandlePool {
    const BASE: u32 = 0x4000;

    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { AtomicU64::new(0) }; HANDLE_SLOTS],
        }
    }

    fn unpack(word: u64) -> Option<(u32, u32)> {
        if word == EMPTY || word == RESERVED {
            return None;
        }
        Some((word as u32, (word >> 32) as u32))
    }

    pub(crate) fn resolve_virtual(&self, virtual_handle: u32) -> Option<u32> {
        if virtual_handle == 0 || virtual_handle < Self::BASE {
            return None;
        }
        for slot in &self.slots {
            if let Some((real, virt)) = Self::unpack(slot.load(Ordering::Acquire))
                && virt == virtual_handle
            {
                return Some(real);
            }
        }
        None
    }

    pub(crate) fn virtualize(&self, real_handle: u32) -> Option<u32> {
        if real_handle == 0 || real_handle >= Self::BASE {
            return None;
        }
        for slot in &self.slots {
            if let Some((real, virt)) = Self::unpack(slot.load(Ordering::Acquire))
                && real == real_handle
            {
                return Some(virt);
            }
        }
        for (index, slot) in self.slots.iter().enumerate() {
            if slot
                .compare_exchange(EMPTY, RESERVED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let virt = Self::BASE.wrapping_add(index as u32);
            slot.store(
                (u64::from(virt) << 32) | u64::from(real_handle),
                Ordering::Release,
            );
            return Some(virt);
        }
        None
    }
}

pub(crate) struct ObjectPool {
    pub(crate) buffers: BufferPool,
    pub(crate) handles: HandlePool,
}

impl ObjectPool {
    pub(crate) const fn new() -> Self {
        Self {
            buffers: BufferPool::new(),
            handles: HandlePool::new(),
        }
    }
}

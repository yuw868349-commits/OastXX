//! 记账。
//!
//! 信号处理里不能拿锁，也不能分配。计数器走原子加，不认识的系统调用塞进一张固定大小的表，
//! 满了就只加总数，不覆盖旧记录。

use std::sync::atomic::{AtomicU64, Ordering};

const UNKNOWN_SLOTS: usize = 128;

/// 运行时各条路的计数。不同字段互斥，合起来等于 `total`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    pub total: u64,
    pub passthrough: u64,
    pub rewritten: u64,
    pub emulated: u64,
    pub denied: u64,
    pub unknown: u64,
    pub faulted: u64,
}

/// 记哪一路的账。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stat {
    Total,
    Passthrough,
    Rewritten,
    Emulated,
    Denied,
    Unknown,
    Faulted,
}

#[derive(Debug)]
pub(crate) struct Ledger {
    total: AtomicU64,
    passthrough: AtomicU64,
    rewritten: AtomicU64,
    emulated: AtomicU64,
    denied: AtomicU64,
    unknown: AtomicU64,
    faulted: AtomicU64,
    unknown_table: [AtomicU64; UNKNOWN_SLOTS],
}

impl Ledger {
    pub(crate) fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            passthrough: AtomicU64::new(0),
            rewritten: AtomicU64::new(0),
            emulated: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
            faulted: AtomicU64::new(0),
            unknown_table: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub(crate) fn bump(&self, kind: Stat) {
        let counter = match kind {
            Stat::Total => &self.total,
            Stat::Passthrough => &self.passthrough,
            Stat::Rewritten => &self.rewritten,
            Stat::Emulated => &self.emulated,
            Stat::Denied => &self.denied,
            Stat::Unknown => &self.unknown,
            Stat::Faulted => &self.faulted,
        };
        let _ = counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_unknown(&self, nr: u32) {
        let start = (nr.wrapping_mul(2_654_435_761) >> 24) as usize & (UNKNOWN_SLOTS - 1);
        for step in 0..UNKNOWN_SLOTS {
            let slot = &self.unknown_table[(start + step) & (UNKNOWN_SLOTS - 1)];
            loop {
                let cur = slot.load(Ordering::Relaxed);
                if cur == 0 {
                    let next = (u64::from(nr) << 32) | 1;
                    match slot.compare_exchange_weak(0, next, Ordering::Relaxed, Ordering::Relaxed)
                    {
                        Ok(_) => return,
                        Err(_) => continue,
                    }
                }
                if (cur >> 32) as u32 != nr {
                    break;
                }
                let count = u64::from((cur as u32).saturating_add(1));
                let next = (u64::from(nr) << 32) | count;
                match slot.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => return,
                    Err(_) => continue,
                }
            }
        }
    }

    pub(crate) fn snapshot(&self) -> RuntimeStats {
        RuntimeStats {
            total: self.total.load(Ordering::Relaxed),
            passthrough: self.passthrough.load(Ordering::Relaxed),
            rewritten: self.rewritten.load(Ordering::Relaxed),
            emulated: self.emulated.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            unknown: self.unknown.load(Ordering::Relaxed),
            faulted: self.faulted.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn unknown_list(&self) -> Vec<(u32, u64)> {
        let mut list = Vec::new();
        for slot in &self.unknown_table {
            let value = slot.load(Ordering::Relaxed);
            if value != 0 {
                list.push(((value >> 32) as u32, value & 0xffff_ffff));
            }
        }
        list.sort_unstable_by_key(|&(nr, _)| nr);
        list
    }
}

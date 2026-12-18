//! binder 驱动 ioctl 的事务转发。
//!
//! 出站 Parcel 把虚拟包名换成宿主包名，回包换回来；代理句柄在进出的
//! 路上换成槽位内的高位虚拟句柄。改不了或者认不出的包一律原样放行，
//! 不阻断调用方。

use std::sync::atomic::{AtomicU64, Ordering};

use crate::BinderError;
use crate::identity::{Direction, Identity, IdentityMode};
use crate::opaque::Opaque;
use crate::pool::ObjectPool;
use crate::rules::{Descriptor, RuleTable};
use crate::wire::{
    BC_ACQUIRE, BC_CLEAR_DEATH_NOTIFICATION, BC_DECREFS, BC_FREE_BUFFER, BC_INCREFS, BC_RELEASE,
    BC_REPLY, BC_REPLY_SG, BC_REQUEST_DEATH_NOTIFICATION, BC_TRANSACTION, BC_TRANSACTION_SG,
    BINDER_TYPE_HANDLE, BINDER_TYPE_WEAK_HANDLE, BINDER_WRITE_READ, BR_REPLY, BR_TRANSACTION,
    BR_TRANSACTION_SEC_CTX, TransactionData, WriteRead, get_u16, get_u32, get_u64, object_len,
    put_u32, put_u64, read_payload_len, write_payload_len,
};

const EINVAL: i64 = -22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinderOutcome {
    Done { rc: i64, rewritten: bool },
    Fault { rc: i64 },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BinderStats {
    pub write_reads: u64,
    pub outgoing_transactions: u64,
    pub outgoing_replies: u64,
    pub incoming_transactions: u64,
    pub incoming_replies: u64,
    pub strings_rewritten: u64,
    pub handles_mapped: u64,
    pub buffers_rewritten: u64,
    pub faults: u64,
    pub malformed: u64,
    pub pool_full: u64,
    pub map_failures: u64,
    pub read_stopped: u64,
}

#[derive(Default)]
struct Counters {
    write_reads: AtomicU64,
    outgoing_transactions: AtomicU64,
    outgoing_replies: AtomicU64,
    incoming_transactions: AtomicU64,
    incoming_replies: AtomicU64,
    strings_rewritten: AtomicU64,
    handles_mapped: AtomicU64,
    buffers_rewritten: AtomicU64,
    faults: AtomicU64,
    malformed: AtomicU64,
    pool_full: AtomicU64,
    map_failures: AtomicU64,
    read_stopped: AtomicU64,
}

impl Counters {
    fn load(&self, slot: &AtomicU64) -> u64 {
        slot.load(Ordering::Relaxed)
    }

    fn snapshot(&self) -> BinderStats {
        BinderStats {
            write_reads: self.load(&self.write_reads),
            outgoing_transactions: self.load(&self.outgoing_transactions),
            outgoing_replies: self.load(&self.outgoing_replies),
            incoming_transactions: self.load(&self.incoming_transactions),
            incoming_replies: self.load(&self.incoming_replies),
            strings_rewritten: self.load(&self.strings_rewritten),
            handles_mapped: self.load(&self.handles_mapped),
            buffers_rewritten: self.load(&self.buffers_rewritten),
            faults: self.load(&self.faults),
            malformed: self.load(&self.malformed),
            pool_full: self.load(&self.pool_full),
            map_failures: self.load(&self.map_failures),
            read_stopped: self.load(&self.read_stopped),
        }
    }
}

/// 门页后端给 binder 层的最窄接口。
///
/// `read`/`write` 走安全用户内存拷贝，`map`/`unmap` 拿匿名可写页，
/// `ioctl` 才是真正发给内核 binder 驱动的那一步。
pub trait BinderIo {
    fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), i64>;
    fn write(&self, addr: u64, src: &[u8]) -> Result<(), i64>;
    fn map(&self, len: usize) -> Result<u64, i64>;
    fn unmap(&self, addr: u64, len: usize);
    fn ioctl(&self, fd: i32, request: u64, arg: u64) -> i64;
}

pub struct BinderRuntime {
    identity: Identity,
    rules: RuleTable,
    pool: ObjectPool,
    counters: Counters,
}

impl std::fmt::Debug for BinderRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BinderRuntime")
            .field("virtual_package", &self.identity.virtual_package())
            .field("host_package", &self.identity.host_package())
            .field("rules", &self.rules.interfaces().len())
            .finish()
    }
}

impl BinderRuntime {
    pub fn new(
        virtual_package: &str,
        host_package: &str,
        rules: RuleTable,
    ) -> Result<Self, BinderError> {
        Ok(Self {
            identity: Identity::new(virtual_package, host_package)?,
            rules,
            pool: ObjectPool::new(),
            counters: Counters::default(),
        })
    }

    #[must_use]
    pub const fn handles(request: u64) -> bool {
        request == BINDER_WRITE_READ
    }

    #[must_use]
    pub fn virtual_package(&self) -> &str {
        self.identity.virtual_package()
    }

    #[must_use]
    pub fn host_package(&self) -> &str {
        self.identity.host_package()
    }

    #[must_use]
    pub fn rules(&self) -> &RuleTable {
        &self.rules
    }

    #[must_use]
    pub fn stats(&self) -> BinderStats {
        self.counters.snapshot()
    }

    pub fn handle_ioctl(
        &self,
        io: &dyn BinderIo,
        fd: i32,
        request: u64,
        arg: u64,
    ) -> BinderOutcome {
        if request != BINDER_WRITE_READ {
            let rc = io.ioctl(fd, request, arg);
            return BinderOutcome::Done {
                rc,
                rewritten: false,
            };
        }
        self.handle_write_read(io, fd, request, arg)
    }

    fn handle_write_read(
        &self,
        io: &dyn BinderIo,
        fd: i32,
        request: u64,
        arg: u64,
    ) -> BinderOutcome {
        self.counters.write_reads.fetch_add(1, Ordering::Relaxed);
        let mut raw = [0u8; WriteRead::SIZE];
        if let Err(rc) = io.read(arg, &mut raw) {
            self.counters.faults.fetch_add(1, Ordering::Relaxed);
            return BinderOutcome::Fault { rc };
        }
        let Some(wwr) = WriteRead::decode(&raw) else {
            return BinderOutcome::Fault { rc: EINVAL };
        };

        let mut write_stack = [0u8; 2048];
        let mut scratch_write: Option<Mapping<'_>> = None;
        let mut write_ptr = wwr.write_buffer;
        let mut out_maps = OutMaps::new(io);
        let mut rewritten = false;

        if wwr.write_size > 0 && wwr.write_buffer != 0 {
            if let Ok(write_len) = usize::try_from(wwr.write_size) {
                if write_len <= write_stack.len() {
                    let buf = &mut write_stack[..write_len];
                    if io.read(wwr.write_buffer, buf).is_ok() {
                        match self.transform_write(io, buf, &mut out_maps) {
                            Ok(changed) => {
                                rewritten |= changed;
                                write_ptr = buf.as_ptr() as u64;
                            }
                            Err(()) => {
                                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                } else {
                    match Mapping::map(io, write_len) {
                        Ok(mut map) => {
                            if io.read(wwr.write_buffer, map.as_mut()).is_ok() {
                                match self.transform_write(io, map.as_mut(), &mut out_maps) {
                                    Ok(changed) => {
                                        rewritten |= changed;
                                        write_ptr = map.addr;
                                        scratch_write = Some(map);
                                    }
                                    Err(()) => {
                                        self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            self.counters.map_failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        let mut kernel_wwr = wwr;
        kernel_wwr.write_buffer = write_ptr;
        let mut kernel_bytes = kernel_wwr.encode();
        let rc = io.ioctl(fd, request, kernel_bytes.as_mut_ptr() as u64);
        drop(scratch_write);
        if rc < 0 {
            return BinderOutcome::Done {
                rc,
                rewritten: false,
            };
        }
        let Some(after) = WriteRead::decode(&kernel_bytes) else {
            return BinderOutcome::Fault { rc: EINVAL };
        };

        if after.read_consumed > after.read_size {
            self.counters.malformed.fetch_add(1, Ordering::Relaxed);
        } else if after.read_consumed > 0 && after.read_buffer != 0 {
            let Ok(consumed) = usize::try_from(after.read_consumed) else {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                return BinderOutcome::Fault { rc: EINVAL };
            };
            rewritten |= self.process_read(io, after.read_buffer, consumed);
        }

        if wwr.write_size > 0 && wwr.write_buffer != 0 {
            let consumed = after.write_consumed.min(wwr.write_size);
            self.finish_frees(io, wwr.write_buffer, consumed);
        }

        let mut reply = wwr;
        reply.write_consumed = after.write_consumed;
        reply.read_consumed = after.read_consumed;
        if let Err(rc) = io.write(arg, &reply.encode()) {
            self.counters.faults.fetch_add(1, Ordering::Relaxed);
            return BinderOutcome::Fault { rc };
        }
        BinderOutcome::Done { rc, rewritten }
    }

    fn finish_frees(&self, io: &dyn BinderIo, write_buffer: u64, consumed: u64) {
        let mut pos = 0u64;
        let mut head = [0u8; 4];
        while pos + 4 <= consumed {
            if io.read(write_buffer.wrapping_add(pos), &mut head).is_err() {
                break;
            }
            let cmd = get_u32(&head, 0).unwrap_or(0);
            let Some(payload) = write_payload_len(cmd) else {
                break;
            };
            let Some(total) = 4u64.checked_add(payload as u64) else {
                break;
            };
            let Some(end) = pos.checked_add(total) else {
                break;
            };
            if end > consumed {
                break;
            }
            if cmd == BC_FREE_BUFFER {
                let mut raw = [0u8; 8];
                if io
                    .read(write_buffer.wrapping_add(pos + 4), &mut raw)
                    .is_err()
                {
                    break;
                }
                let ptr = get_u64(&raw, 0).unwrap_or(0);
                if let Some((_, len)) = self.pool.buffers.remove(ptr) {
                    io.unmap(ptr, len);
                }
            }
            pos = end;
        }
    }

    fn transform_write(
        &self,
        io: &dyn BinderIo,
        buf: &mut [u8],
        out_maps: &mut OutMaps<'_>,
    ) -> Result<bool, ()> {
        let mut pos = 0usize;
        let mut changed = false;
        while pos < buf.len() {
            if buf.len() - pos < 4 {
                return Err(());
            }
            let cmd = get_u32(buf, pos).ok_or(())?;
            let payload_len = write_payload_len(cmd).ok_or(())?;
            let total = 4usize.checked_add(payload_len).ok_or(())?;
            let end = pos.checked_add(total).ok_or(())?;
            if end > buf.len() {
                return Err(());
            }
            let payload = pos + 4;
            match cmd {
                BC_TRANSACTION | BC_REPLY | BC_TRANSACTION_SG | BC_REPLY_SG => {
                    let is_tx = cmd == BC_TRANSACTION || cmd == BC_TRANSACTION_SG;
                    if is_tx {
                        self.counters
                            .outgoing_transactions
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.counters
                            .outgoing_replies
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let mut tr = TransactionData::decode(&buf[payload..payload + 64]).ok_or(())?;
                    if is_tx {
                        let handle = tr.target_handle();
                        if let Some(real) = self.pool.handles.resolve_virtual(handle) {
                            tr.set_target_handle(real);
                            changed = true;
                            self.counters.handles_mapped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if tr.data_size > 0 && tr.buffer != 0 {
                        let hit = match self.rewrite_parcel(
                            io,
                            tr.buffer,
                            tr.data_size,
                            tr.offsets,
                            tr.offsets_size,
                            Direction::Outgoing,
                            tr.code,
                            is_tx,
                        ) {
                            Ok(hit) => hit,
                            Err(()) => {
                                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                                None
                            }
                        };
                        if let Some(hit) = hit {
                            if out_maps.push(hit.addr, hit.len) {
                                tr.data_size = hit.new_size as u64;
                                tr.buffer = hit.addr;
                                if tr.offsets_size > 0 {
                                    tr.offsets = hit
                                        .addr
                                        .checked_add(align8(hit.new_size) as u64)
                                        .ok_or(())?;
                                }
                                changed = true;
                            } else {
                                io.unmap(hit.addr, hit.len);
                            }
                        }
                    }
                    let encoded = tr.encode();
                    buf[payload..payload + 64].copy_from_slice(&encoded);
                }
                BC_FREE_BUFFER => {
                    let ptr = get_u64(buf, payload).ok_or(())?;
                    if let Some(orig) = self.pool.buffers.lookup(ptr) {
                        put_u64(buf, payload, orig);
                        changed = true;
                    }
                }
                BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => {
                    let handle = get_u32(buf, payload).ok_or(())?;
                    if let Some(real) = self.pool.handles.resolve_virtual(handle) {
                        put_u32(buf, payload, real);
                        changed = true;
                        self.counters.handles_mapped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                BC_REQUEST_DEATH_NOTIFICATION | BC_CLEAR_DEATH_NOTIFICATION => {
                    let handle = get_u32(buf, payload).ok_or(())?;
                    if let Some(real) = self.pool.handles.resolve_virtual(handle) {
                        put_u32(buf, payload, real);
                        changed = true;
                        self.counters.handles_mapped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
            pos = end;
        }
        Ok(changed)
    }

    fn process_read(&self, io: &dyn BinderIo, buf: u64, consumed: usize) -> bool {
        let mut pos = 0usize;
        let mut changed = false;
        while pos + 4 <= consumed {
            let mut head = [0u8; 4];
            if io.read(buf + pos as u64, &mut head).is_err() {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                break;
            }
            let cmd = get_u32(&head, 0).unwrap_or(0);
            let Some(payload_len) = read_payload_len(cmd) else {
                self.counters.read_stopped.fetch_add(1, Ordering::Relaxed);
                break;
            };
            let Some(total) = 4usize.checked_add(payload_len) else {
                break;
            };
            if pos.checked_add(total).is_none_or(|end| end > consumed) {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                break;
            }
            if matches!(cmd, BR_TRANSACTION | BR_REPLY | BR_TRANSACTION_SEC_CTX) {
                if cmd == BR_TRANSACTION || cmd == BR_TRANSACTION_SEC_CTX {
                    self.counters
                        .incoming_transactions
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.counters
                        .incoming_replies
                        .fetch_add(1, Ordering::Relaxed);
                }
                let mut raw = [0u8; 64];
                if io.read(buf + (pos + 4) as u64, &mut raw).is_err() {
                    break;
                }
                if let Some(mut tr) = TransactionData::decode(&raw) {
                    if tr.data_size > 0 && tr.buffer != 0 {
                        match self.rewrite_parcel(
                            io,
                            tr.buffer,
                            tr.data_size,
                            tr.offsets,
                            tr.offsets_size,
                            Direction::Incoming,
                            tr.code,
                            cmd != BR_REPLY,
                        ) {
                            Ok(Some(hit)) => {
                                if self.pool.buffers.insert(hit.addr, tr.buffer, hit.len) {
                                    tr.data_size = hit.new_size as u64;
                                    tr.buffer = hit.addr;
                                    if tr.offsets_size > 0 {
                                        tr.offsets =
                                            hit.addr.wrapping_add(align8(hit.new_size) as u64);
                                    }
                                    let encoded = tr.encode();
                                    if io.write(buf + (pos + 4) as u64, &encoded).is_err() {
                                        if let Some((_, len)) = self.pool.buffers.remove(hit.addr) {
                                            io.unmap(hit.addr, len);
                                        }
                                    } else {
                                        changed = true;
                                    }
                                } else {
                                    self.counters.pool_full.fetch_add(1, Ordering::Relaxed);
                                    io.unmap(hit.addr, hit.len);
                                }
                            }
                            Ok(None) => {}
                            Err(()) => {
                                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            pos += total;
        }
        changed
    }

    #[allow(clippy::too_many_arguments)]
    fn rewrite_parcel(
        &self,
        io: &dyn BinderIo,
        data_ptr: u64,
        data_size: u64,
        offsets_ptr: u64,
        offsets_size: u64,
        direction: Direction,
        code: u32,
        has_interface: bool,
    ) -> Result<Option<Rewritten>, ()> {
        let Ok(data_len) = usize::try_from(data_size) else {
            return Ok(None);
        };
        let Ok(off_len) = usize::try_from(offsets_size) else {
            return Ok(None);
        };
        if data_len == 0 {
            return Ok(None);
        }
        if off_len % 8 != 0 || (off_len > 0 && offsets_ptr == 0) {
            self.counters.malformed.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        let in_off = align8(data_len);
        let Some(in_len) = in_off.checked_add(off_len) else {
            return Ok(None);
        };

        let mut stack = [0u8; 4096];
        if in_len <= stack.len() {
            if io.read(data_ptr, &mut stack[..data_len]).is_err() {
                return Ok(None);
            }
            if off_len > 0
                && io
                    .read(offsets_ptr, &mut stack[in_off..in_off + off_len])
                    .is_err()
            {
                return Ok(None);
            }
            return self.rewrite_loaded(
                io,
                &stack[..in_len],
                data_len,
                in_off,
                off_len,
                direction,
                code,
                has_interface,
            );
        }

        let mut input = match Mapping::map(io, in_len) {
            Ok(map) => map,
            Err(_) => {
                self.counters.map_failures.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };
        if io.read(data_ptr, &mut input.as_mut()[..data_len]).is_err() {
            return Ok(None);
        }
        if off_len > 0
            && io
                .read(offsets_ptr, &mut input.as_mut()[in_off..in_off + off_len])
                .is_err()
        {
            return Ok(None);
        }
        let slice = input.as_slice();
        self.rewrite_loaded(
            io,
            slice,
            data_len,
            in_off,
            off_len,
            direction,
            code,
            has_interface,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rewrite_loaded(
        &self,
        io: &dyn BinderIo,
        input: &[u8],
        data_len: usize,
        in_off: usize,
        off_len: usize,
        direction: Direction,
        code: u32,
        has_interface: bool,
    ) -> Result<Option<Rewritten>, ()> {
        let data = &input[..data_len];
        let offsets = &input[in_off..in_off + off_len];
        let objects = match Objects::new(data, offsets) {
            Ok(objects) => objects,
            Err(()) => {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };
        let (descriptor, token_skip) = if has_interface {
            let token = interface_token(data);
            (token.descriptor, token.skip)
        } else {
            (None, None)
        };
        let mode = self.rules.mode_for(descriptor, code);
        let skip = token_skip.filter(|&(start, end)| !objects.overlaps_range(start, end));
        let Some(opaque) = Opaque::scan(data) else {
            return Ok(None);
        };
        let (new_len, changed) = match plan_scan(
            data,
            &objects,
            skip,
            &opaque,
            &self.identity,
            mode,
            direction,
            &self.pool,
        ) {
            Ok(plan) => plan,
            Err(()) => {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };
        if !changed {
            return Ok(None);
        }
        if new_len == 0 || new_len > i32::MAX as usize {
            return Ok(None);
        }
        let out_off = align8(new_len);
        let Some(out_len) = out_off.checked_add(off_len) else {
            return Ok(None);
        };
        let mut output = match Mapping::map(io, out_len) {
            Ok(map) => map,
            Err(_) => {
                self.counters.map_failures.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };
        let (strings, handles) = {
            let out = output.as_mut();
            let (data_out, offsets_out) = out.split_at_mut(out_off);
            emit_parcel(
                data,
                &objects,
                skip,
                &opaque,
                &mut data_out[..new_len],
                &mut offsets_out[..off_len],
                &self.identity,
                mode,
                direction,
                &self.pool,
            )?
        };
        self.counters
            .strings_rewritten
            .fetch_add(strings, Ordering::Relaxed);
        self.counters
            .handles_mapped
            .fetch_add(handles, Ordering::Relaxed);
        self.counters
            .buffers_rewritten
            .fetch_add(1, Ordering::Relaxed);
        let (addr, len) = output.disarm();
        Ok(Some(Rewritten {
            addr,
            len,
            new_size: new_len,
        }))
    }
}

struct Rewritten {
    addr: u64,
    len: usize,
    new_size: usize,
}

struct Mapping<'a> {
    io: &'a dyn BinderIo,
    addr: u64,
    len: usize,
    armed: bool,
}

impl<'a> Mapping<'a> {
    fn map(io: &'a dyn BinderIo, len: usize) -> Result<Self, i64> {
        if len == 0 {
            return Err(EINVAL);
        }
        let addr = io.map(len)?;
        if addr == 0 || addr == u64::MAX {
            return Err(-12);
        }
        Ok(Self {
            io,
            addr,
            len,
            armed: true,
        })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: map 返回的是本进程内可读写的匿名页，长度就是申请时的 len。
        unsafe { std::slice::from_raw_parts(self.addr as *const u8, self.len) }
    }

    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: 同上；一次事务里只有当前线程在写这块临时页。
        unsafe { std::slice::from_raw_parts_mut(self.addr as *mut u8, self.len) }
    }

    fn disarm(mut self) -> (u64, usize) {
        self.armed = false;
        (self.addr, self.len)
    }
}

impl Drop for Mapping<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.io.unmap(self.addr, self.len);
        }
    }
}

struct OutMaps<'a> {
    io: &'a dyn BinderIo,
    items: [(u64, usize); 64],
    count: usize,
}

impl<'a> OutMaps<'a> {
    fn new(io: &'a dyn BinderIo) -> Self {
        Self {
            io,
            items: [(0, 0); 64],
            count: 0,
        }
    }

    fn push(&mut self, addr: u64, len: usize) -> bool {
        if self.count >= self.items.len() {
            return false;
        }
        self.items[self.count] = (addr, len);
        self.count += 1;
        true
    }
}

impl Drop for OutMaps<'_> {
    fn drop(&mut self) {
        for &(addr, len) in &self.items[..self.count] {
            self.io.unmap(addr, len);
        }
    }
}

struct Objects<'a> {
    data: &'a [u8],
    offsets: &'a [u8],
    count: usize,
}

impl<'a> Objects<'a> {
    fn new(data: &'a [u8], offsets: &'a [u8]) -> Result<Self, ()> {
        if offsets.len() % 8 != 0 {
            return Err(());
        }
        let count = offsets.len() / 8;
        let mut prev_end = 0usize;
        for index in 0..count {
            let off = get_u64(offsets, index * 8).ok_or(())?;
            let off = usize::try_from(off).map_err(|_| ())?;
            if off % 4 != 0 || off < prev_end {
                return Err(());
            }
            let kind = get_u32(data, off).ok_or(())?;
            let len = object_len(kind).ok_or(())?;
            let end = off.checked_add(len).ok_or(())?;
            if end > data.len() {
                return Err(());
            }
            prev_end = end;
        }
        Ok(Self {
            data,
            offsets,
            count,
        })
    }

    fn offset(&self, index: usize) -> usize {
        usize::try_from(get_u64(self.offsets, index * 8).unwrap_or(0)).unwrap_or(0)
    }

    fn next_offset(&self, index: usize) -> Option<usize> {
        if index < self.count {
            Some(self.offset(index))
        } else {
            None
        }
    }

    fn kind(&self, index: usize) -> Option<u32> {
        get_u32(self.data, self.offset(index))
    }

    fn overlaps_range(&self, start: usize, end: usize) -> bool {
        for index in 0..self.count {
            let off = self.offset(index);
            let Some(kind) = self.kind(index) else {
                return true;
            };
            let Some(len) = object_len(kind) else {
                return true;
            };
            let Some(obj_end) = off.checked_add(len) else {
                return true;
            };
            if off < end && start < obj_end {
                return true;
            }
        }
        false
    }
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

struct Token<'a> {
    descriptor: Option<Descriptor<'a>>,
    skip: Option<(usize, usize)>,
}

/// 标准 AIDL 事务开头是 strictmode 策略 + UTF-16 接口名，接口名绝不参与身份改写。
fn interface_token(data: &[u8]) -> Token<'_> {
    for off in [4usize, 0usize] {
        let Some(parsed) = parse_string(data, off, data.len()) else {
            continue;
        };
        let units = parsed.units;
        let start = off + 4;
        let Some(bytes) = data.get(start..start + (units - 1) * 2) else {
            continue;
        };
        return Token {
            descriptor: Some(Descriptor::new(bytes, units - 1)),
            skip: Some((off, off + parsed.total)),
        };
    }
    Token {
        descriptor: None,
        skip: None,
    }
}

#[derive(Clone, Copy)]
struct ParsedString {
    total: usize,
    units: usize,
}

fn parse_string(data: &[u8], pos: usize, limit: usize) -> Option<ParsedString> {
    let raw = get_u32(data, pos)? as i32;
    if raw <= 1 {
        return None;
    }
    let units = raw as usize;
    let byte_len = units.checked_mul(2)?;
    let payload_start = pos.checked_add(4)?;
    let payload_end = payload_start.checked_add(byte_len)?;
    let total = 4usize.checked_add(align4(byte_len))?;
    let end = pos.checked_add(total)?;
    if end > limit || end > data.len() {
        return None;
    }
    if get_u16(data, payload_end.checked_sub(2)?) != Some(0) {
        return None;
    }
    let payload = data.get(payload_start..payload_end)?;
    if !valid_utf16(payload, units - 1) {
        return None;
    }
    Some(ParsedString { total, units })
}

fn valid_utf16(payload: &[u8], count: usize) -> bool {
    let mut i = 0usize;
    while i < count {
        let Some(unit) = get_u16(payload, i * 2) else {
            return false;
        };
        if (0xd800..=0xdbff).contains(&unit) {
            i += 1;
            let Some(low) = get_u16(payload, i * 2) else {
                return false;
            };
            if !(0xdc00..=0xdfff).contains(&low) {
                return false;
            }
        } else if (0xdc00..=0xdfff).contains(&unit) {
            return false;
        }
        i += 1;
    }
    true
}

struct StringHit {
    old_total: usize,
    new_total: usize,
    units_total: usize,
    start: usize,
    old_prefix: usize,
    new_prefix: usize,
}

fn matched_string(
    parsed: ParsedString,
    payload: &[u8],
    identity: &Identity,
    mode: IdentityMode,
    direction: Direction,
) -> Option<StringHit> {
    let (start, old_prefix) = identity.replacement(direction, payload, parsed.units - 1, mode)?;
    let (_, to) = identity.sides(direction);
    let new_prefix = to.len();
    let new_units_total = parsed
        .units
        .checked_sub(old_prefix)?
        .checked_add(new_prefix)?;
    if new_units_total > i32::MAX as usize {
        return None;
    }
    let new_byte_len = new_units_total.checked_mul(2)?;
    let new_total = 4usize.checked_add(align4(new_byte_len))?;
    Some(StringHit {
        old_total: parsed.total,
        new_total,
        units_total: parsed.units,
        start,
        old_prefix,
        new_prefix,
    })
}

fn inspect_string(
    data: &[u8],
    pos: usize,
    limit: usize,
    identity: &Identity,
    mode: IdentityMode,
    direction: Direction,
) -> Option<(ParsedString, Option<StringHit>)> {
    let parsed = parse_string(data, pos, limit)?;
    let payload = &data[pos + 4..pos + 4 + parsed.units * 2];
    let hit = matched_string(parsed, payload, identity, mode, direction);
    Some((parsed, hit))
}

fn object_needs_handle_change(
    objects: &Objects<'_>,
    index: usize,
    direction: Direction,
    pool: &ObjectPool,
) -> bool {
    let Some(kind) = objects.kind(index) else {
        return false;
    };
    if kind != BINDER_TYPE_HANDLE && kind != BINDER_TYPE_WEAK_HANDLE {
        return false;
    }
    let off = objects.offset(index);
    let Some(handle) = get_u32(objects.data, off + 8) else {
        return false;
    };
    if handle == 0 {
        return false;
    }
    match direction {
        Direction::Incoming => true,
        Direction::Outgoing => pool.handles.resolve_virtual(handle).is_some(),
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_scan(
    data: &[u8],
    objects: &Objects<'_>,
    skip: Option<(usize, usize)>,
    opaque: &Opaque,
    identity: &Identity,
    mode: IdentityMode,
    direction: Direction,
    pool: &ObjectPool,
) -> Result<(usize, bool), ()> {
    let mut pos = 0usize;
    let mut oi = 0usize;
    let mut new_size = 0usize;
    let mut changed = false;
    while pos < data.len() {
        if oi < objects.count && objects.offset(oi) == pos {
            let len = object_len(objects.kind(oi).ok_or(())?).ok_or(())?;
            new_size = new_size.checked_add(len).ok_or(())?;
            if object_needs_handle_change(objects, oi, direction, pool) {
                changed = true;
            }
            pos += len;
            oi += 1;
            continue;
        }
        if let Some((start, end)) = skip {
            if pos == start {
                if end <= start || end > data.len() {
                    return Err(());
                }
                new_size = new_size.checked_add(end - start).ok_or(())?;
                pos = end;
                continue;
            }
        }
        let limit = objects
            .next_offset(oi)
            .unwrap_or(data.len())
            .min(data.len());
        if limit <= pos {
            return Err(());
        }
        let opaque_end = opaque.end_at(pos).map(|end| end.min(limit));
        if opaque_end.is_none() && pos + 4 <= limit {
            if let Some((parsed, hit)) = inspect_string(data, pos, limit, identity, mode, direction)
            {
                if let Some(hit) = hit {
                    new_size = new_size.checked_add(hit.new_total).ok_or(())?;
                    pos += hit.old_total;
                    changed = true;
                } else {
                    new_size = new_size.checked_add(parsed.total).ok_or(())?;
                    pos += parsed.total;
                }
                continue;
            }
        }
        let visible = opaque_end.unwrap_or(limit);
        let chunk = if opaque_end.is_some() {
            visible.checked_sub(pos).ok_or(())?
        } else {
            4usize.min(visible - pos).min(data.len() - pos)
        };
        if chunk == 0 {
            return Err(());
        }
        new_size = new_size.checked_add(chunk).ok_or(())?;
        pos += chunk;
    }
    if oi != objects.count {
        return Err(());
    }
    Ok((new_size, changed))
}

#[allow(clippy::too_many_arguments)]
fn emit_parcel(
    data: &[u8],
    objects: &Objects<'_>,
    skip: Option<(usize, usize)>,
    opaque: &Opaque,
    out: &mut [u8],
    out_offsets: &mut [u8],
    identity: &Identity,
    mode: IdentityMode,
    direction: Direction,
    pool: &ObjectPool,
) -> Result<(u64, u64), ()> {
    let mut pos_in = 0usize;
    let mut pos_out = 0usize;
    let mut oi = 0usize;
    let mut strings = 0u64;
    let mut handles = 0u64;
    while pos_in < data.len() {
        if oi < objects.count && objects.offset(oi) == pos_in {
            let len = object_len(objects.kind(oi).ok_or(())?).ok_or(())?;
            let src = data.get(pos_in..pos_in + len).ok_or(())?;
            let dst = out.get_mut(pos_out..pos_out + len).ok_or(())?;
            dst.copy_from_slice(src);
            let off_dst = out_offsets.get_mut(oi * 8..oi * 8 + 8).ok_or(())?;
            off_dst.copy_from_slice(&(pos_out as u64).to_le_bytes());
            let kind = objects.kind(oi).ok_or(())?;
            if kind == BINDER_TYPE_HANDLE || kind == BINDER_TYPE_WEAK_HANDLE {
                let handle = get_u32(out, pos_out + 8).ok_or(())?;
                let mapped = match direction {
                    Direction::Outgoing => pool.handles.resolve_virtual(handle),
                    Direction::Incoming => pool.handles.virtualize(handle),
                };
                if let Some(mapped) = mapped {
                    if mapped != handle {
                        put_u32(out, pos_out + 8, mapped);
                        handles += 1;
                    }
                }
            }
            pos_in += len;
            pos_out += len;
            oi += 1;
            continue;
        }
        if let Some((start, end)) = skip {
            if pos_in == start {
                let len = end.checked_sub(start).ok_or(())?;
                if end > data.len() || pos_out + len > out.len() {
                    return Err(());
                }
                out[pos_out..pos_out + len].copy_from_slice(&data[pos_in..end]);
                pos_in = end;
                pos_out += len;
                continue;
            }
        }
        let limit = objects
            .next_offset(oi)
            .unwrap_or(data.len())
            .min(data.len());
        let opaque_end = opaque.end_at(pos_in).map(|end| end.min(limit));
        if opaque_end.is_none() && pos_in + 4 <= limit {
            if let Some((parsed, hit)) =
                inspect_string(data, pos_in, limit, identity, mode, direction)
            {
                let Some(hit) = hit else {
                    if pos_out + parsed.total > out.len() {
                        return Err(());
                    }
                    let src = data.get(pos_in..pos_in + parsed.total).ok_or(())?;
                    out[pos_out..pos_out + parsed.total].copy_from_slice(src);
                    pos_in += parsed.total;
                    pos_out += parsed.total;
                    continue;
                };
                let (_, to) = identity.sides(direction);
                let new_units_total = hit.units_total - hit.old_prefix + hit.new_prefix;
                let payload_src = pos_in + 4;
                let payload_dst = pos_out + 4;
                let new_byte_len = new_units_total * 2;
                if pos_out + hit.new_total > out.len() {
                    return Err(());
                }
                put_u32(out, pos_out, new_units_total as u32);
                let head_bytes = hit.start * 2;
                if head_bytes > 0 {
                    out[payload_dst..payload_dst + head_bytes]
                        .copy_from_slice(&data[payload_src..payload_src + head_bytes]);
                }
                for (index, byte) in to.iter().enumerate() {
                    let unit = u16::from(*byte).to_le_bytes();
                    let at = payload_dst + (hit.start + index) * 2;
                    out[at..at + 2].copy_from_slice(&unit);
                }
                let tail_units = hit.units_total - (hit.start + hit.old_prefix);
                let tail_src = payload_src + (hit.start + hit.old_prefix) * 2;
                let tail_dst = payload_dst + (hit.start + hit.new_prefix) * 2;
                if tail_units > 0 {
                    out[tail_dst..tail_dst + tail_units * 2]
                        .copy_from_slice(&data[tail_src..tail_src + tail_units * 2]);
                }
                let pad_start = payload_dst + new_byte_len;
                let pad_end = payload_dst + align4(new_byte_len);
                if pad_end != pos_out + hit.new_total || pad_end > out.len() {
                    return Err(());
                }
                for byte in &mut out[pad_start..pad_end] {
                    *byte = 0;
                }
                pos_in += hit.old_total;
                pos_out += hit.new_total;
                strings += 1;
                continue;
            }
        }
        let visible = opaque_end.unwrap_or(limit);
        let chunk = if opaque_end.is_some() {
            visible.checked_sub(pos_in).ok_or(())?
        } else {
            4usize.min(visible - pos_in).min(data.len() - pos_in)
        };
        if chunk == 0 || pos_out + chunk > out.len() {
            return Err(());
        }
        out[pos_out..pos_out + chunk].copy_from_slice(&data[pos_in..pos_in + chunk]);
        pos_in += chunk;
        pos_out += chunk;
    }
    if oi != objects.count || pos_out != out.len() {
        return Err(());
    }
    Ok((strings, handles))
}

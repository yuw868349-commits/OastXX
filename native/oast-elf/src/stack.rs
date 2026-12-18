//! 沿 AArch64 调用栈往回走。
//!
//! 寄存器用 `Registers` 拿着，内存访问交给 `StackMemory`。
//! 每一步查当前 pc 的 CFI 行，算 CFA、恢复寄存器和返回地址；
//! 返回地址带 PAC 就剥掉，图像声明了 BTI 就能顺手验落点。

use crate::properties::{BranchKind, ElfProperties, bti_target_ok};
use crate::unwind::{FrameRow, RegisterRule, UnwindContext, UnwindTable};
use crate::{ElfError, PersonalityRef};

pub const REG_SP: u16 = 31;
pub const REG_PC: u16 = 32;
pub const REG_LR: u16 = 30;

const DEFAULT_LIMIT: usize = 128;
#[cfg(target_arch = "aarch64")]
const HWCAP_PACA: u64 = 1 << 30;
#[cfg(target_arch = "aarch64")]
const HWCAP_PACG: u64 = 1 << 31;

/// 一帧的 AArch64 寄存器。`x[30]` 是 LR，`sp` 和 `pc` 单独放。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
}

impl Default for Registers {
    fn default() -> Self {
        Self::new()
    }
}

impl Registers {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            x: [0; 31],
            sp: 0,
            pc: 0,
        }
    }

    /// DWARF 编号：0..=30 是 x0..x30，31 是 SP，32 是 PC。
    #[must_use]
    pub fn get(&self, index: u16) -> Option<u64> {
        match index {
            0..=30 => Some(self.x[usize::from(index)]),
            REG_SP => Some(self.sp),
            REG_PC => Some(self.pc),
            _ => None,
        }
    }

    /// 写 DWARF 编号对应的寄存器，越界返回 `false`。
    pub fn set(&mut self, index: u16, value: u64) -> bool {
        match index {
            0..=30 => {
                self.x[usize::from(index)] = value;
                true
            }
            REG_SP => {
                self.sp = value;
                true
            }
            REG_PC => {
                self.pc = value;
                true
            }
            _ => false,
        }
    }

    #[must_use]
    pub fn lr(&self) -> u64 {
        self.x[usize::from(REG_LR)]
    }
}

/// 展开时读内存的口子。给调用方自己接安全读取，别直接解引用野地址。
pub trait StackMemory {
    /// 从 `address` 读满 `out`，读不到返回 `false`。
    fn read_memory(&self, address: u64, out: &mut [u8]) -> bool;
}

impl<T: UnwindContext + ?Sized> StackMemory for T {
    fn read_memory(&self, address: u64, out: &mut [u8]) -> bool {
        UnwindContext::read_memory(self, address, out)
    }
}

struct FrameView<'a> {
    registers: &'a Registers,
    memory: &'a dyn StackMemory,
}

impl UnwindContext for FrameView<'_> {
    fn register(&self, index: u16) -> Option<u64> {
        self.registers.get(index)
    }

    fn read_memory(&self, address: u64, out: &mut [u8]) -> bool {
        self.memory.read_memory(address, out)
    }
}

/// 一个已经映射好的镜像，外加装载偏移和分支保护属性。
pub struct UnwindImage<'a> {
    bias: u64,
    table: UnwindTable<'a>,
    properties: ElfProperties,
}

impl<'a> UnwindImage<'a> {
    #[must_use]
    pub fn new(bias: u64, table: UnwindTable<'a>, properties: ElfProperties) -> Self {
        Self {
            bias,
            table,
            properties,
        }
    }

    #[must_use]
    pub fn bias(&self) -> u64 {
        self.bias
    }

    #[must_use]
    pub fn table(&self) -> &UnwindTable<'a> {
        &self.table
    }

    #[must_use]
    pub fn properties(&self) -> ElfProperties {
        self.properties
    }

    /// 运行期地址落不落在这个镜像里。
    #[must_use]
    pub fn contains(&self, pc: u64) -> bool {
        let Some(vaddr) = pc.checked_sub(self.bias) else {
            return false;
        };
        self.table.contains_code(vaddr)
    }

    /// 用运行期 pc 查 CFI 行。
    pub fn row_for_pc(&self, pc: u64) -> Result<Option<FrameRow>, ElfError> {
        let Some(vaddr) = pc.checked_sub(self.bias) else {
            return Ok(None);
        };
        self.table.row_for_pc(vaddr)
    }

    /// 图像要求 BTI 时，确认 landing pad 首条指令是合法的跳转落点。
    /// 没声明 BTI 就什么都不做。
    pub fn validate_landing_pad(&self, vaddr: u64) -> Result<(), ElfError> {
        if !self.properties.aarch64_bti {
            return Ok(());
        }
        let word = self.table.first_instruction(vaddr)?;
        if bti_target_ok(word, BranchKind::Jump) {
            Ok(())
        } else {
            Err(ElfError::BadUnwind("landing pad 没有 BTI 落点"))
        }
    }

    /// 镜像里记的人格函数位置，转成运行期地址。间接引用要先读一次内存。
    pub fn personality_address(
        &self,
        row: &FrameRow,
        memory: &dyn StackMemory,
    ) -> Result<Option<u64>, ElfError> {
        let Some(reference) = row.personality else {
            return Ok(None);
        };
        resolve_personality(self.bias, row, reference, memory).map(Some)
    }
}

fn resolve_personality(
    bias: u64,
    row: &FrameRow,
    reference: PersonalityRef,
    memory: &dyn StackMemory,
) -> Result<u64, ElfError> {
    let location = if reference.func_relative {
        let func_base = bias
            .checked_add(row.initial_location)
            .ok_or(ElfError::Overflow)?;
        func_base.wrapping_add(reference.location)
    } else {
        bias.checked_add(reference.location)
            .ok_or(ElfError::Overflow)?
    };
    if location == 0 {
        return Err(ElfError::BadUnwind("人格函数地址是 0"));
    }
    if !reference.indirect {
        return Ok(location);
    }
    let mut bytes = [0u8; 8];
    if !memory.read_memory(location, &mut bytes) {
        return Err(ElfError::BadUnwind("读人格函数指针失败"));
    }
    let address = u64::from_le_bytes(bytes);
    if address == 0 {
        return Err(ElfError::BadUnwind("人格函数指针是空"));
    }
    Ok(address)
}

/// 走出来的一帧。`lookup_pc` 是查 CFI 用的 pc，回退帧会比 `pc` 小 4。
#[derive(Debug, Clone)]
pub struct Frame {
    pub registers: Registers,
    pub lookup_pc: u64,
    pub image: Option<usize>,
    pub row: Option<FrameRow>,
}

/// 栈回退器。每次 `next_frame` 吐一帧，同时把状态挪到调用者那帧。
pub struct StackWalker<'img, 'data, 'mem> {
    images: &'img [UnwindImage<'data>],
    memory: &'mem dyn StackMemory,
    registers: Registers,
    is_return: bool,
    finished: bool,
    yielded: usize,
    limit: usize,
}

impl<'img, 'data, 'mem> StackWalker<'img, 'data, 'mem> {
    #[must_use]
    pub fn new(
        images: &'img [UnwindImage<'data>],
        memory: &'mem dyn StackMemory,
        registers: Registers,
    ) -> Self {
        Self::with_limit(images, memory, registers, DEFAULT_LIMIT)
    }

    #[must_use]
    pub fn with_limit(
        images: &'img [UnwindImage<'data>],
        memory: &'mem dyn StackMemory,
        registers: Registers,
        limit: usize,
    ) -> Self {
        Self {
            images,
            memory,
            registers,
            is_return: false,
            finished: limit == 0,
            yielded: 0,
            limit,
        }
    }

    #[must_use]
    pub fn registers(&self) -> &Registers {
        &self.registers
    }

    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// 吐出当前帧，并把游标推进到调用者那帧。
    pub fn next_frame(&mut self) -> Result<Option<Frame>, ElfError> {
        if self.finished {
            return Ok(None);
        }
        let registers = self.registers;
        let lookup_pc = if self.is_return && registers.pc >= 4 {
            registers.pc - 4
        } else {
            registers.pc
        };
        let (image_index, row) = self.find_row(lookup_pc)?;
        let frame = Frame {
            registers,
            lookup_pc,
            image: image_index,
            row: row.clone(),
        };

        if let Some(row) = row {
            match self.step_frame(&row, &registers)? {
                Some(next) => {
                    self.registers = next;
                    self.is_return = true;
                }
                None => self.finished = true,
            }
        } else {
            self.finished = true;
        }

        self.yielded += 1;
        if self.yielded >= self.limit {
            self.finished = true;
        }
        Ok(Some(frame))
    }

    fn find_row(&self, pc: u64) -> Result<(Option<usize>, Option<FrameRow>), ElfError> {
        for (index, image) in self.images.iter().enumerate() {
            if !image.contains(pc) {
                continue;
            }
            let row = image.row_for_pc(pc)?;
            return Ok((Some(index), row));
        }
        Ok((None, None))
    }

    fn step_frame(
        &self,
        row: &FrameRow,
        registers: &Registers,
    ) -> Result<Option<Registers>, ElfError> {
        let view = FrameView {
            registers,
            memory: self.memory,
        };
        let Some(cfa) = row.cfa_address(&view)? else {
            return Err(ElfError::BadUnwind("当前帧没有 CFA"));
        };
        if cfa == 0 {
            return Ok(None);
        }
        if cfa & 7 != 0 {
            return Err(ElfError::BadUnwind("CFA 没对齐"));
        }

        let mut caller = *registers;
        for index in 0..=REG_LR {
            if let Some(value) = row.register_value(index, &view)? {
                caller.x[usize::from(index)] = value;
            }
        }

        let sp = match row.register_rule(REG_SP) {
            Some(RegisterRule::SameValue) | None => cfa,
            Some(_) => match row.register_value(REG_SP, &view)? {
                Some(value) => value,
                None => cfa,
            },
        };
        if sp & 7 != 0 {
            return Err(ElfError::BadUnwind("调用者 SP 没对齐"));
        }

        let return_register = row.return_register;
        if return_register > REG_LR {
            return Err(ElfError::BadUnwind("返回寄存器不是通用寄存器"));
        }
        let mut return_address = caller.x[usize::from(return_register)];
        if row.ra_signed {
            return_address = strip_pointer_auth(return_address);
            caller.x[usize::from(return_register)] = return_address;
        }
        if return_address == 0 {
            return Ok(None);
        }
        if return_address & 3 != 0 {
            return Err(ElfError::BadUnwind("返回地址没对齐"));
        }
        if return_address == registers.pc && sp == registers.sp {
            return Err(ElfError::BadUnwind("帧没有往前走"));
        }

        caller.sp = sp;
        caller.pc = return_address;
        Ok(Some(caller))
    }
}

/// 剥掉 AArch64 返回地址上的 PAC 位。没有 PAuth 的 CPU 上原样返回。
#[must_use]
pub fn strip_pointer_auth(address: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        if pauth_supported() {
            // 安全性：HWCAP 已声明支持 PAuth，xpaci 在已签名的地址上剥掉校验位。
            return unsafe { xpaci(address) };
        }
    }
    address
}

#[cfg(target_arch = "aarch64")]
fn pauth_supported() -> bool {
    use std::sync::OnceLock;

    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        // 安全性：getauxval 只读内核给的辅助向量，失败返回 0。
        let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
        hwcap & HWCAP_PACA != 0 && hwcap & HWCAP_PACG != 0
    })
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "paca", enable = "pacg")]
unsafe fn xpaci(value: u64) -> u64 {
    let mut out = value;
    // 安全性：调用者确认过 CPU 有 PAuth；不写内存，不动栈。
    unsafe {
        core::arch::asm!("xpaci {0}", inout(reg) out, options(nomem, nostack));
    }
    out
}

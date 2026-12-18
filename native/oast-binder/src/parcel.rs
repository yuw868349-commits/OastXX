//! 手写 Parcel 编解码。
//!
//! 安卓的 Parcel 是 4 字节对齐的小端流。string 用 UTF-16，长度算结尾的 0。
//! 这里不做猜测：读不进去就报错，不跳过、不截断。

use thiserror::Error;

/// 事务头里的标志位。
pub const TF_ONE_WAY: u32 = 0x01;
/// 自定义事务的起始号。
pub const FIRST_CALL_TRANSACTION: u32 = 0x0000_0001;
/// `INTERFACE_TRANSACTION`，系统拿它问接口描述符。
pub const INTERFACE_TRANSACTION: u32 = 0x00ff_ffff;

const ALIGN: usize = 4;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParcelError {
    #[error("Parcel 写爆了：长度超过 i32")]
    Overflow,

    #[error("Parcel 读超界：在 {at} 处想读 {need} 字节，只剩 {left} 字节")]
    OutOfBounds { at: usize, need: usize, left: usize },

    #[error("字符串长度不合法：{0}")]
    BadStringLength(i32),

    #[error("字符串 UTF-16 不合法")]
    BadUtf16,

    #[error("字符串结尾没有 0")]
    MissingTerminator,

    #[error("布尔值只能是 0 或 1，读到 {0}")]
    BadBool(u32),

    #[error("对齐填充不是 0")]
    DirtyPadding,

    #[error("字符串长度对不上：原来 {expected} 个 UTF-16 单元，现在 {got} 个")]
    StringLengthMismatch { expected: usize, got: usize },
}

/// 往 Parcel 里写。所有写方法都保持 4 字节对齐。
#[derive(Debug, Clone, Default)]
pub struct ParcelWriter {
    data: Vec<u8>,
}

impl ParcelWriter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            data: Vec::with_capacity(capacity),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    pub fn write_u32(&mut self, value: u32) {
        self.data.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_i32(&mut self, value: i32) {
        self.write_u32(value as u32);
    }

    pub fn write_u64(&mut self, value: u64) {
        self.data.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_i64(&mut self, value: i64) {
        self.write_u64(value as u64);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.write_u32(u32::from(value));
    }

    pub fn write_f32(&mut self, value: f32) {
        self.write_u32(value.to_bits());
    }

    pub fn write_f64(&mut self, value: f64) {
        self.write_u64(value.to_bits());
    }

    /// 写 UTF-16 字符串。长度包括结尾的 0，按 4 字节补齐。
    pub fn write_string(&mut self, value: &str) -> Result<(), ParcelError> {
        let len_utf16 = value
            .encode_utf16()
            .count()
            .checked_add(1)
            .ok_or(ParcelError::Overflow)?;
        let len_i32 = i32::try_from(len_utf16).map_err(|_| ParcelError::Overflow)?;
        self.write_i32(len_i32);
        for unit in value.encode_utf16() {
            self.data.extend_from_slice(&unit.to_le_bytes());
        }
        self.data.extend_from_slice(&[0, 0]);
        self.pad_after(len_utf16 * 2);
        Ok(())
    }

    pub fn write_bytes(&mut self, value: &[u8]) -> Result<(), ParcelError> {
        let len_i32 = i32::try_from(value.len()).map_err(|_| ParcelError::Overflow)?;
        self.write_i32(len_i32);
        self.data.extend_from_slice(value);
        self.pad_after(value.len());
        Ok(())
    }

    /// 写一个 binder 句柄。0 表示空 binder。
    pub fn write_binder(&mut self, handle: u32) {
        self.write_u32(handle);
    }

    pub fn write_null_binder(&mut self) {
        self.write_u32(0);
    }

    fn pad_after(&mut self, payload_len: usize) {
        let pad = (ALIGN - payload_len % ALIGN) % ALIGN;
        self.data.resize(self.data.len() + pad, 0);
    }
}

/// 从 Parcel 里读。每个长度都先核对，越界就停。
#[derive(Debug, Clone, Copy)]
pub struct ParcelReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ParcelReader<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[must_use]
    pub fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn read_u32(&mut self) -> Result<u32, ParcelError> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub fn read_i32(&mut self) -> Result<i32, ParcelError> {
        Ok(self.read_u32()? as i32)
    }

    pub fn read_u64(&mut self) -> Result<u64, ParcelError> {
        let raw = self.take(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(raw);
        Ok(u64::from_le_bytes(buf))
    }

    pub fn read_i64(&mut self) -> Result<i64, ParcelError> {
        Ok(self.read_u64()? as i64)
    }

    pub fn read_bool(&mut self) -> Result<bool, ParcelError> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(ParcelError::BadBool(other)),
        }
    }

    pub fn read_f32(&mut self) -> Result<f32, ParcelError> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    pub fn read_f64(&mut self) -> Result<f64, ParcelError> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    pub fn read_string(&mut self) -> Result<String, ParcelError> {
        let len = self.read_i32()?;
        if len <= 0 {
            return Err(ParcelError::BadStringLength(len));
        }
        let units = len as usize;
        let byte_len = units
            .checked_mul(2)
            .ok_or(ParcelError::BadStringLength(len))?;
        let raw = self.take(byte_len)?;
        self.skip_padding(byte_len)?;

        let last = u16::from_le_bytes([raw[byte_len - 2], raw[byte_len - 1]]);
        if last != 0 {
            return Err(ParcelError::MissingTerminator);
        }

        let mut text = String::with_capacity(byte_len / 2);
        let units = raw[..byte_len - 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c));
        for decoded in char::decode_utf16(units) {
            text.push(decoded.map_err(|_| ParcelError::BadUtf16)?);
        }
        Ok(text)
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], ParcelError> {
        let len = self.read_i32()?;
        if len < 0 {
            return Err(ParcelError::BadStringLength(len));
        }
        let len = len as usize;
        let raw = self.take(len)?;
        self.skip_padding(len)?;
        Ok(raw)
    }

    pub fn read_binder(&mut self) -> Result<u32, ParcelError> {
        self.read_u32()
    }

    fn take(&mut self, need: usize) -> Result<&'a [u8], ParcelError> {
        let left = self.remaining();
        if need > left {
            return Err(ParcelError::OutOfBounds {
                at: self.pos,
                need,
                left,
            });
        }
        let slice = &self.data[self.pos..self.pos + need];
        self.pos += need;
        Ok(slice)
    }

    fn skip_padding(&mut self, payload_len: usize) -> Result<(), ParcelError> {
        let pad = (ALIGN - payload_len % ALIGN) % ALIGN;
        if pad == 0 {
            return Ok(());
        }
        let raw = self.take(pad)?;
        if raw.iter().any(|b| *b != 0) {
            return Err(ParcelError::DirtyPadding);
        }
        Ok(())
    }
}

/// Parcel 里一个字符串占的区间。改字符串得先拿到它，别自己数偏移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringSpan {
    /// 长度字段的起始位置。
    pub offset: usize,
    /// UTF-16 单元总数，含结尾的 0。
    pub units: usize,
    /// 字符数据加补位的总字节数（不含最前面的长度字段）。
    pub payload_bytes: usize,
}

impl StringSpan {
    #[must_use]
    pub const fn total_bytes(self) -> usize {
        4 + self.payload_bytes
    }
}

/// 看 `offset` 处是不是一个合法的 String16，是的话把区间算出来。
pub fn locate_string(data: &[u8], offset: usize) -> Result<StringSpan, ParcelError> {
    let header_end = offset.checked_add(4).ok_or(ParcelError::Overflow)?;
    if header_end > data.len() {
        return Err(ParcelError::OutOfBounds {
            at: offset,
            need: 4,
            left: data.len().saturating_sub(offset),
        });
    }
    let len = i32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    if len <= 0 {
        return Err(ParcelError::BadStringLength(len));
    }
    let units = len as usize;
    let byte_len = units
        .checked_mul(2)
        .ok_or(ParcelError::BadStringLength(len))?;
    let pad = (ALIGN - byte_len % ALIGN) % ALIGN;
    let payload_bytes = byte_len
        .checked_add(pad)
        .ok_or(ParcelError::BadStringLength(len))?;
    let payload_at = header_end;
    let end = payload_at
        .checked_add(payload_bytes)
        .ok_or(ParcelError::Overflow)?;
    if end > data.len() {
        return Err(ParcelError::OutOfBounds {
            at: payload_at,
            need: payload_bytes,
            left: data.len().saturating_sub(payload_at),
        });
    }

    let raw = &data[payload_at..payload_at + byte_len];
    let last = u16::from_le_bytes([raw[byte_len - 2], raw[byte_len - 1]]);
    if last != 0 {
        return Err(ParcelError::MissingTerminator);
    }
    if pad > 0 && data[payload_at + byte_len..end].iter().any(|b| *b != 0) {
        return Err(ParcelError::DirtyPadding);
    }
    let _ = decode_utf16(&raw[..byte_len - 2])?;

    Ok(StringSpan {
        offset,
        units,
        payload_bytes,
    })
}

/// 读出 `offset` 处的字符串和它占的区间。
pub fn string_at(data: &[u8], offset: usize) -> Result<(String, StringSpan), ParcelError> {
    let span = locate_string(data, offset)?;
    let start = offset + 4;
    let raw = &data[start..start + span.units * 2];
    let text = decode_utf16(&raw[..span.units * 2 - 2])?;
    Ok((text, span))
}

/// 原地换字符串。长度必须一样，一个 UTF-16 单元都不能差。
///
/// 改完会把结尾 0 和补位都收拾干净；长度不一样就别硬塞，Parcel 会整体错位。
pub fn patch_string_in_place(
    data: &mut [u8],
    offset: usize,
    replacement: &str,
) -> Result<StringSpan, ParcelError> {
    let span = locate_string(data, offset)?;
    let wanted = replacement
        .encode_utf16()
        .count()
        .checked_add(1)
        .ok_or(ParcelError::Overflow)?;
    if wanted != span.units {
        return Err(ParcelError::StringLengthMismatch {
            expected: span.units,
            got: wanted,
        });
    }
    let payload_at = offset + 4;
    let byte_len = span.units * 2;
    let payload_end = payload_at + span.payload_bytes;
    data[payload_at..payload_end].fill(0);
    let mut at = payload_at;
    for unit in replacement.encode_utf16() {
        data[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        at += 2;
    }
    // 结尾 0 和补位已经在 fill(0) 里了。
    debug_assert_eq!(at, payload_at + byte_len - 2);
    Ok(span)
}

fn decode_utf16(raw: &[u8]) -> Result<String, ParcelError> {
    let mut text = String::with_capacity(raw.len() / 2);
    let units = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c));
    for decoded in char::decode_utf16(units) {
        text.push(decoded.map_err(|_| ParcelError::BadUtf16)?);
    }
    Ok(text)
}

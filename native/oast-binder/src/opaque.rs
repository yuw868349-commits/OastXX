//! 不透明容器：嵌套 Bundle 和带常见 AIDL 头的 Parcel 字节数组。
//!
//! 这两种容器带着自己的长度和内部偏移，外面看不出里面的字段布局。
//! 只跳字符串扫描，里面挂的 binder 句柄仍按外层 offsets 正常翻译。
//! `0x40000000` 不是 Parcel 通用魔数，只是常见 AIDL 事务数据开头的 strict-mode 位。

use crate::wire::get_u32;

const MAX_SPANS: usize = 64;
const BUNDLE_MAGIC: u32 = 0x4c44_4e42;
const AIDL_LEAD: u32 = 0x4000_0000;

pub(crate) struct Opaque {
    spans: [(usize, usize); MAX_SPANS],
    count: usize,
}

impl Opaque {
    /// 扫一遍数据。跨度太多就不改这包，调用方拿到 None 直接放行。
    pub(crate) fn scan(data: &[u8]) -> Option<Self> {
        let mut spans = [(0usize, 0usize); MAX_SPANS];
        let mut count = 0usize;
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let raw = get_u32(data, pos)? as i32;
            if raw > 0 {
                let len = raw as usize;
                let mut end = None;
                if get_u32(data, pos + 4) == Some(BUNDLE_MAGIC)
                    && len.is_multiple_of(4)
                    && let Some(stop) = pos.checked_add(8).and_then(|s| s.checked_add(len))
                    && stop <= data.len()
                {
                    end = Some(stop);
                } else {
                    let payload = pos + 4;
                    let aligned = (len + 3) & !3;
                    if get_u32(data, payload) == Some(AIDL_LEAD)
                        && len >= 4
                        && let Some(stop) = payload.checked_add(aligned)
                        && stop <= data.len()
                    {
                        end = Some(stop);
                    }
                }
                if let Some(stop) = end {
                    if count > 0 && pos <= spans[count - 1].1 {
                        if stop > spans[count - 1].1 {
                            spans[count - 1].1 = stop;
                        }
                    } else if count < MAX_SPANS {
                        spans[count] = (pos, stop);
                        count += 1;
                    } else {
                        return None;
                    }
                    pos = spans[count - 1].1;
                    continue;
                }
            }
            pos += 4;
        }
        Some(Self { spans, count })
    }

    /// pos 落在某个容器里时，返回容器末尾；否则 None。
    pub(crate) fn end_at(&self, pos: usize) -> Option<usize> {
        for &(start, end) in &self.spans[..self.count] {
            if pos >= start && pos < end {
                return Some(end);
            }
            if start > pos {
                break;
            }
        }
        None
    }
}

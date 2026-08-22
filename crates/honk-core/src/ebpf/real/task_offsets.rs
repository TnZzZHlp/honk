const BTF_HEADER_LEN: usize = 24;
const BTF_KIND_INT: u32 = 1;
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_TYPEDEF: u32 = 8;
const BTF_KIND_VOLATILE: u32 = 9;
const BTF_KIND_CONST: u32 = 10;
const BTF_KIND_RESTRICT: u32 = 11;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_TYPE_TAG: u32 = 18;
const BTF_KIND_ENUM64: u32 = 19;

#[derive(Clone, Copy)]
struct BtfType {
    name_offset: u32,
    info: u32,
    type_id: u32,
    cursor: usize,
}

pub(super) fn current_task_process_name_offsets() -> Option<(u32, u32)> {
    let btf = std::fs::read("/sys/kernel/btf/vmlinux").ok()?;
    parse_offsets(&btf)
}

fn parse_offsets(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < BTF_HEADER_LEN || read_u16(data, 0)? != 0xeb9f {
        return None;
    }

    let header_len = read_u32(data, 4)? as usize;
    let type_start = header_len.checked_add(read_u32(data, 8)? as usize)?;
    let type_end = type_start.checked_add(read_u32(data, 12)? as usize)?;
    let string_start = header_len.checked_add(read_u32(data, 16)? as usize)?;
    let string_end = string_start.checked_add(read_u32(data, 20)? as usize)?;
    if header_len < BTF_HEADER_LEN
        || type_start > type_end
        || type_end > data.len()
        || string_start > string_end
        || string_end > data.len()
    {
        return None;
    }

    let mut types = vec![None];
    let mut cursor = type_start;
    while cursor < type_end {
        let name_offset = read_u32(data, cursor)?;
        let info = read_u32(data, cursor.checked_add(4)?)?;
        let kind = info >> 24 & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let record_end = cursor
            .checked_add(12)?
            .checked_add(type_extra_len(kind, vlen)?)?;
        if record_end > type_end {
            return None;
        }
        types.push(Some(BtfType {
            name_offset,
            info,
            type_id: read_u32(data, cursor.checked_add(8)?)?,
            cursor,
        }));
        cursor = record_end;
    }

    let task_struct = find_named_type(data, string_start, string_end, &types, "task_struct")?;
    let mm_struct = find_named_type(data, string_start, string_end, &types, "mm_struct")?;
    let view = BtfView {
        data,
        string_start,
        string_end,
        types: &types,
    };
    let task_mm_offset = view.find_member_offset(task_struct, "mm", 0, 0)?;
    let mm_arg_start_offset = view.find_member_offset(mm_struct, "arg_start", 0, 0)?;
    Some((task_mm_offset, mm_arg_start_offset))
}

fn find_named_type(
    data: &[u8],
    string_start: usize,
    string_end: usize,
    types: &[Option<BtfType>],
    name: &str,
) -> Option<u32> {
    types.iter().enumerate().skip(1).find_map(|(id, ty)| {
        let ty = ty.as_ref()?;
        let kind = ty.info >> 24 & 0x1f;
        if kind == BTF_KIND_STRUCT || kind == BTF_KIND_UNION {
            let type_name = btf_string(data, string_start, string_end, ty.name_offset)?;
            if type_name == name {
                return Some(id as u32);
            }
        }
        None
    })
}

struct BtfView<'a> {
    data: &'a [u8],
    string_start: usize,
    string_end: usize,
    types: &'a [Option<BtfType>],
}

impl BtfView<'_> {
    fn find_member_offset(
        &self,
        type_id: u32,
        target: &str,
        base_offset: u32,
        depth: u8,
    ) -> Option<u32> {
        if depth >= 16 {
            return None;
        }
        let type_id = resolve_type(self.types, type_id);
        let ty = self.types.get(type_id as usize)?.as_ref()?;
        let kind = ty.info >> 24 & 0x1f;
        if kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION {
            return None;
        }

        let vlen = (ty.info & 0xffff) as usize;
        let kflag = ty.info & 0x8000_0000 != 0;
        for index in 0..vlen {
            let member = ty
                .cursor
                .checked_add(12)?
                .checked_add(index.checked_mul(12)?)?;
            let name_offset = read_u32(self.data, member)?;
            let member_type = read_u32(self.data, member.checked_add(4)?)?;
            let raw_offset = read_u32(self.data, member.checked_add(8)?)?;
            let bit_offset = if kflag {
                raw_offset & 0x00ff_ffff
            } else {
                raw_offset
            };
            if bit_offset % 8 != 0 {
                continue;
            }
            let offset = base_offset.checked_add(bit_offset / 8)?;
            let member_name =
                btf_string(self.data, self.string_start, self.string_end, name_offset)?;
            if member_name == target {
                return Some(offset);
            }
            if member_name.is_empty()
                && let Some(offset) =
                    self.find_member_offset(member_type, target, offset, depth + 1)
            {
                return Some(offset);
            }
        }
        None
    }
}

fn resolve_type(types: &[Option<BtfType>], mut type_id: u32) -> u32 {
    for _ in 0..16 {
        let Some(Some(ty)) = types.get(type_id as usize) else {
            return type_id;
        };
        let kind = ty.info >> 24 & 0x1f;
        if !matches!(
            kind,
            BTF_KIND_TYPEDEF
                | BTF_KIND_VOLATILE
                | BTF_KIND_CONST
                | BTF_KIND_RESTRICT
                | BTF_KIND_TYPE_TAG
        ) {
            return type_id;
        }
        type_id = ty.type_id;
    }
    type_id
}

fn type_extra_len(kind: u32, vlen: usize) -> Option<usize> {
    match kind {
        BTF_KIND_INT | BTF_KIND_VAR | BTF_KIND_DECL_TAG => Some(4),
        BTF_KIND_ARRAY => Some(12),
        BTF_KIND_STRUCT | BTF_KIND_UNION | BTF_KIND_DATASEC => vlen.checked_mul(12),
        BTF_KIND_ENUM | BTF_KIND_FUNC_PROTO => vlen.checked_mul(8),
        BTF_KIND_ENUM64 => vlen.checked_mul(12),
        _ => Some(0),
    }
}

fn btf_string(data: &[u8], start: usize, end: usize, offset: u32) -> Option<&str> {
    let start = start.checked_add(offset as usize)?;
    if start >= end {
        return None;
    }
    let end = data[start..end]
        .iter()
        .position(|&byte| byte == 0)
        .and_then(|length| start.checked_add(length))?;
    std::str::from_utf8(data.get(start..end)?).ok()
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::current_task_process_name_offsets;

    #[test]
    fn reads_running_kernel_process_offsets() {
        let path = std::path::Path::new("/sys/kernel/btf/vmlinux");
        if path.exists() {
            assert!(current_task_process_name_offsets().is_some());
        }
    }
}

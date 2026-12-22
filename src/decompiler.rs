use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt::Write as _,
    time::Instant,
};

use crate::{
    compiler::{CompressedPayload, TransportCodec},
    error::BerylliumError,
};

const MAX_UI_PREVIEW_CHARS: usize = 96 * 1024;
const REG_FILE_SIZE: usize = 256;

#[derive(Debug, Clone)]
pub struct DecompileArtifact {
    pub disasm_payload: CompressedPayload,
    pub source_payload: CompressedPayload,
    pub disasm_preview: String,
    pub source_preview: String,
    pub proto_count: usize,
    pub string_count: usize,
    pub instruction_count: usize,
    pub elapsed_micros: u128,
}

#[derive(Debug, Clone)]
enum Constant<'a> {
    Nil,
    Bool(bool),
    Number(f64),
    String(Cow<'a, str>),
    Import(Vec<String>),
    Table(Vec<usize>),
    TableWithValues(Vec<(usize, usize)>),
    Closure(usize),
    Vector([f32; 4]),
    VectorD([f64; 4]),
    Integer(i64),
}

#[derive(Debug, Clone)]
struct LocalDebug<'a> {
    name: Cow<'a, str>,
    start_pc: u32,
    end_pc: u32,
    reg: u8,
}

struct Proto<'a> {
    max_stack_size: u8,
    num_params: u8,
    num_upvalues: u8,
    is_vararg: u8,
    code: Vec<u32>,
    constants: Vec<Constant<'a>>,
    child_protos: Vec<usize>,
    line_defined: u32,
    debug_name: Cow<'a, str>,
    pc_lines: Vec<u32>,
    locals: Vec<LocalDebug<'a>>,
    upvalues: Vec<Cow<'a, str>>,
}

struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, BerylliumError> {
        let byte = *self
            .buf
            .get(self.pos)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "unexpected EOF reading u8".to_owned(),
            })?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u32_le(&mut self) -> Result<u32, BerylliumError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "u32 offset overflow".to_owned(),
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "unexpected EOF reading u32".to_owned(),
            })?;
        self.pos = end;
        let arr: [u8; 4] = slice
            .try_into()
            .map_err(|_| BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "failed u32 slice conversion".to_owned(),
            })?;
        Ok(u32::from_le_bytes(arr))
    }

    #[allow(clippy::cast_possible_wrap)]
    fn read_i32_le(&mut self) -> Result<i32, BerylliumError> {
        Ok(self.read_u32_le()? as i32)
    }

    fn read_i64_le(&mut self) -> Result<i64, BerylliumError> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "i64 offset overflow".to_owned(),
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "unexpected EOF reading i64".to_owned(),
            })?;
        self.pos = end;
        let arr: [u8; 8] = slice
            .try_into()
            .map_err(|_| BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "failed i64 slice conversion".to_owned(),
            })?;
        Ok(i64::from_le_bytes(arr))
    }

    fn read_f32_le(&mut self) -> Result<f32, BerylliumError> {
        Ok(f32::from_bits(self.read_u32_le()?))
    }

    fn read_f64_le(&mut self) -> Result<f64, BerylliumError> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "f64 offset overflow".to_owned(),
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "unexpected EOF reading f64".to_owned(),
            })?;
        self.pos = end;
        let arr: [u8; 8] = slice
            .try_into()
            .map_err(|_| BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "failed f64 slice conversion".to_owned(),
            })?;
        Ok(f64::from_le_bytes(arr))
    }

    fn read_varint(&mut self) -> Result<u32, BerylliumError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let b = self.read_u8()?;
            result |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 35 {
                return Err(BerylliumError::MalformedBytecode {
                    offset: self.pos,
                    reason: "varint overflow".to_owned(),
                });
            }
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], BerylliumError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "length overflow".to_owned(),
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(BerylliumError::MalformedBytecode {
                offset: self.pos,
                reason: "unexpected EOF reading slice".to_owned(),
            })?;
        self.pos = end;
        Ok(slice)
    }

    fn skip(&mut self, len: usize) -> Result<(), BerylliumError> {
        let _ = self.read_bytes(len)?;
        Ok(())
    }
}

/// Decompresses a `CompressedPayload` on demand and runs the CFG + SSA Luau decompiler.
pub fn decompile_compressed(
    bytecode_payload: &CompressedPayload,
    storage_codec: TransportCodec,
) -> Result<DecompileArtifact, BerylliumError> {
    let raw = bytecode_payload.decompress()?;
    decompile_bytecode(&raw, storage_codec)
}

/// Zero-copy disassembler & CFG/SSA structural Luau decompiler over `&[u8]` (LBC v3..=v14).
pub fn decompile_bytecode(
    bytecode: &[u8],
    storage_codec: TransportCodec,
) -> Result<DecompileArtifact, BerylliumError> {
    let start = Instant::now();
    let mut reader = ByteReader::new(bytecode);

    let version = reader.read_u8()?;
    if version == 0 {
        let msg = String::from_utf8_lossy(bytecode.get(1..).unwrap_or_default()).into_owned();
        return Err(BerylliumError::Compile(msg));
    }
    if !(3..=14).contains(&version) {
        return Err(BerylliumError::UnsupportedBytecodeVersion(version));
    }

    let types_version = if version >= 4 { reader.read_u8()? } else { 0 };
    let string_count = reader.read_varint()? as usize;
    let mut strings: Vec<Cow<'_, str>> = Vec::with_capacity(string_count);
    for _ in 0..string_count {
        let len = reader.read_varint()? as usize;
        let bytes = reader.read_bytes(len)?;
        let s = match std::str::from_utf8(bytes) {
            Ok(valid) => Cow::Borrowed(valid),
            Err(_) => Cow::Owned(String::from_utf8_lossy(bytes).into_owned()),
        };
        strings.push(s);
    }

    if types_version == 3 {
        loop {
            let idx = reader.read_u8()?;
            if idx == 0 {
                break;
            }
            let _ = reader.read_varint()?;
        }
    }

    let proto_count = reader.read_varint()? as usize;
    let mut protos = Vec::with_capacity(proto_count);
    let mut instruction_count = 0usize;
    for _ in 0..proto_count {
        let proto = read_proto(&mut reader, version, &strings)?;
        instruction_count += proto.code.len();
        protos.push(proto);
    }
    let main_idx = reader.read_varint()? as usize;

    let disassembly = format_disassembly(version, types_version, main_idx, &protos);
    let mut lifted = String::with_capacity((instruction_count * 26).max(512));
    let _ = writeln!(
        lifted,
        "-- Decompiled by Beryllium CFG/SSA Luau Decompiler (LBC v{version}, types v{types_version}, {proto_count} protos)"
    );
    if let Some(main_proto) = protos.get(main_idx) {
        decompile_proto_root(main_proto, &protos, &[], 0, &mut lifted);
    }

    let disasm_preview = truncate_preview(&disassembly);
    let source_preview = truncate_preview(&lifted);
    let disasm_payload = CompressedPayload::from_text(&disassembly, storage_codec)?;
    let source_payload = CompressedPayload::from_text(&lifted, storage_codec)?;

    Ok(DecompileArtifact {
        disasm_payload,
        source_payload,
        disasm_preview,
        source_preview,
        proto_count,
        string_count,
        instruction_count,
        elapsed_micros: start.elapsed().as_micros(),
    })
}

fn truncate_preview(full: &str) -> String {
    if full.len() <= MAX_UI_PREVIEW_CHARS {
        return full.to_owned();
    }
    let mut cut = MAX_UI_PREVIEW_CHARS;
    while cut > 0 && !full.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut s = String::with_capacity(cut + 96);
    s.push_str(&full[..cut]);
    let _ = write!(
        s,
        "\n\n-- [Preview truncated at {} KiB; full {} KiB stored compressed in RAM]",
        cut / 1024,
        full.len() / 1024
    );
    s
}

fn resolve_string<'a>(strings: &[Cow<'a, str>], one_based: u32) -> Cow<'a, str> {
    if one_based == 0 {
        return Cow::Borrowed("");
    }
    strings
        .get((one_based - 1) as usize)
        .cloned()
        .unwrap_or_else(|| Cow::Owned(format!("str_{one_based}")))
}

#[allow(clippy::cast_possible_wrap, clippy::too_many_lines)]
fn read_proto<'a>(
    r: &mut ByteReader<'a>,
    version: u8,
    strings: &[Cow<'a, str>],
) -> Result<Proto<'a>, BerylliumError> {
    let proto_end = if version >= 12 {
        let proto_size = r.read_varint()? as usize;
        let start = r.pos;
        let end = start
            .checked_add(proto_size)
            .filter(|&e| e <= r.buf.len())
            .ok_or(BerylliumError::MalformedBytecode {
                offset: start,
                reason: "v12+ proto size exceeds bytecode bounds".to_owned(),
            })?;
        Some(end)
    } else {
        None
    };

    let max_stack_size = r.read_u8()?;
    let num_params = r.read_u8()?;
    let num_upvalues = r.read_u8()?;
    let is_vararg = r.read_u8()?;

    if version >= 4 {
        let _flags = r.read_u8()?;
        let type_size = r.read_varint()? as usize;
        r.skip(type_size)?;
    }

    let size_code = r.read_varint()? as usize;
    let mut code = Vec::with_capacity(size_code);
    for _ in 0..size_code {
        code.push(r.read_u32_le()?);
    }

    let size_k = r.read_varint()? as usize;
    let mut constants = Vec::with_capacity(size_k);
    for _ in 0..size_k {
        let kt = r.read_u8()?;
        let c = match kt {
            0 => Constant::Nil,
            1 => Constant::Bool(r.read_u8()? != 0),
            2 => Constant::Number(r.read_f64_le()?),
            3 => Constant::String(resolve_string(strings, r.read_varint()?)),
            4 => {
                let iid = r.read_u32_le()?;
                constants.push(Constant::Import(decode_import_ids(iid, &constants)));
                continue;
            }
            5 => {
                let len = r.read_varint()? as usize;
                let mut keys = Vec::with_capacity(len);
                for _ in 0..len {
                    keys.push(r.read_varint()? as usize);
                }
                Constant::Table(keys)
            }
            6 => Constant::Closure(r.read_varint()? as usize),
            7 => {
                let x = r.read_f32_le()?;
                let y = r.read_f32_le()?;
                let z = r.read_f32_le()?;
                let w = r.read_f32_le()?;
                Constant::Vector([x, y, z, w])
            }
            8 => {
                let len = r.read_varint()? as usize;
                let mut keys = Vec::with_capacity(len);
                for _ in 0..len {
                    keys.push(r.read_varint()? as usize);
                }
                let mut pairs = Vec::with_capacity(len);
                for key_idx in keys {
                    let val_idx = r.read_varint()? as usize;
                    pairs.push((key_idx, val_idx));
                }
                Constant::TableWithValues(pairs)
            }
            9 => Constant::Integer(r.read_i64_le()?),
            11 => {
                let x = r.read_f64_le()?;
                let y = r.read_f64_le()?;
                let z = r.read_f64_le()?;
                let w = r.read_f64_le()?;
                Constant::VectorD([x, y, z, w])
            }
            other => {
                return Err(BerylliumError::MalformedBytecode {
                    offset: r.pos,
                    reason: format!("unknown constant tag {other}"),
                });
            }
        };
        constants.push(c);
    }

    let size_p = r.read_varint()? as usize;
    let mut child_protos = Vec::with_capacity(size_p);
    for _ in 0..size_p {
        child_protos.push(r.read_varint()? as usize);
    }

    let line_defined = r.read_varint()?;
    let debug_name = resolve_string(strings, r.read_varint()?);

    let mut pc_lines = Vec::new();
    let line_info_enabled = r.read_u8()?;
    if line_info_enabled != 0 {
        let line_gap_log2 = r.read_u8()?;
        let intervals = ((size_code.saturating_sub(1)) >> line_gap_log2) + 1;
        let line_offsets = r.read_bytes(size_code)?;
        let mut abs_lines = Vec::with_capacity(intervals);
        for _ in 0..intervals {
            abs_lines.push(r.read_i32_le()?);
        }
        pc_lines.reserve(size_code);
        for (pc, &delta) in line_offsets.iter().enumerate() {
            let interval_idx = pc >> line_gap_log2;
            let base = abs_lines.get(interval_idx).copied().unwrap_or(0);
            let line = base.saturating_add(i32::from(delta as i8));
            pc_lines.push(u32::try_from(line.max(0)).unwrap_or(0));
        }
    }

    let mut locals = Vec::new();
    let mut upvalues = Vec::new();
    let debug_info_enabled = r.read_u8()?;
    if debug_info_enabled != 0 {
        let local_count = r.read_varint()? as usize;
        locals.reserve(local_count);
        for _ in 0..local_count {
            let name = resolve_string(strings, r.read_varint()?);
            let start_pc = r.read_varint()?;
            let end_pc = r.read_varint()?;
            let reg = r.read_u8()?;
            locals.push(LocalDebug {
                name,
                start_pc,
                end_pc,
                reg,
            });
        }
        let upval_count = r.read_varint()? as usize;
        upvalues.reserve(upval_count);
        for _ in 0..upval_count {
            upvalues.push(resolve_string(strings, r.read_varint()?));
        }
    }

    if version >= 11 && proto_end.is_none_or(|end| r.pos < end) {
        let feedback_count = r.read_varint()? as usize;
        for _ in 0..feedback_count {
            let _slot_type = r.read_u8()?;
            let _insn_offset = r.read_varint()?;
        }
    }

    if let Some(end) = proto_end {
        if r.pos > end {
            return Err(BerylliumError::MalformedBytecode {
                offset: r.pos,
                reason: "proto parser overran v12+ proto_size boundary".to_owned(),
            });
        }
        r.pos = end;
    }

    Ok(Proto {
        max_stack_size,
        num_params,
        num_upvalues,
        is_vararg,
        code,
        constants,
        child_protos,
        line_defined,
        debug_name,
        pc_lines,
        locals,
        upvalues,
    })
}

fn decode_import_ids(iid: u32, constants: &[Constant<'_>]) -> Vec<String> {
    let count = ((iid >> 30) & 3) as usize;
    let ids = [
        ((iid >> 20) & 0x3FF) as usize,
        ((iid >> 10) & 0x3FF) as usize,
        (iid & 0x3FF) as usize,
    ];
    let mut parts = Vec::with_capacity(count);
    for &k_idx in ids.iter().take(count) {
        if let Some(Constant::String(s)) = constants.get(k_idx) {
            parts.push(s.as_ref().to_owned());
        } else {
            parts.push(format!("K[{k_idx}]"));
        }
    }
    parts
}

#[inline]
const fn insn_op(w: u32) -> u8 {
    (w & 0xFF) as u8
}
#[inline]
const fn insn_a(w: u32) -> u8 {
    ((w >> 8) & 0xFF) as u8
}
#[inline]
const fn insn_b(w: u32) -> u8 {
    ((w >> 16) & 0xFF) as u8
}
#[inline]
const fn insn_c(w: u32) -> u8 {
    ((w >> 24) & 0xFF) as u8
}
#[inline]
#[allow(clippy::cast_possible_wrap, clippy::cast_possible_truncation)]
const fn insn_d(w: u32) -> i16 {
    ((w as i32) >> 16) as i16
}
#[inline]
#[allow(clippy::cast_possible_wrap)]
const fn insn_e(w: u32) -> i32 {
    (w as i32) >> 8
}

const fn opcode_meta(op: u8) -> (&'static str, bool) {
    match op {
        0 => ("NOP", false),
        1 => ("BREAK", false),
        2 => ("LOADNIL", false),
        3 => ("LOADB", false),
        4 => ("LOADN", false),
        5 => ("LOADK", false),
        6 => ("MOVE", false),
        7 => ("GETGLOBAL", true),
        8 => ("SETGLOBAL", true),
        9 => ("GETUPVAL", false),
        10 => ("SETUPVAL", false),
        11 => ("CLOSEUPVALS", false),
        12 => ("GETIMPORT", true),
        13 => ("GETTABLE", false),
        14 => ("SETTABLE", false),
        15 => ("GETTABLEKS", true),
        16 => ("SETTABLEKS", true),
        17 => ("GETTABLEN", false),
        18 => ("SETTABLEN", false),
        19 => ("NEWCLOSURE", false),
        20 => ("NAMECALL", true),
        21 => ("CALL", false),
        22 => ("RETURN", false),
        23 => ("JUMP", false),
        24 => ("JUMPBACK", false),
        25 => ("JUMPIF", false),
        26 => ("JUMPIFNOT", false),
        27 => ("JUMPIFEQ", true),
        28 => ("JUMPIFLT", true),
        29 => ("JUMPIFLE", true),
        30 => ("JUMPIFNOTEQ", true),
        31 => ("JUMPIFNOTLT", true),
        32 => ("JUMPIFNOTLE", true),
        33 => ("ADD", false),
        34 => ("SUB", false),
        35 => ("MUL", false),
        36 => ("DIV", false),
        37 => ("MOD", false),
        38 => ("POW", false),
        39 => ("ADDK", false),
        40 => ("SUBK", false),
        41 => ("MULK", false),
        42 => ("DIVK", false),
        43 => ("MODK", false),
        44 => ("POWK", false),
        45 => ("AND", false),
        46 => ("OR", false),
        47 => ("ANDK", false),
        48 => ("ORK", false),
        49 => ("CONCAT", false),
        50 => ("NOT", false),
        51 => ("MINUS", false),
        52 => ("LENGTH", false),
        53 => ("NEWTABLE", true),
        54 => ("DUPTABLE", false),
        55 => ("SETLIST", true),
        56 => ("FORNPREP", false),
        57 => ("FORNLOOP", false),
        58 => ("FORGLOOP", true),
        59 => ("FORGPREP_INEXT", false),
        60 => ("FASTCALL3", true),
        61 => ("FORGPREP_NEXT", false),
        62 => ("NATIVECALL", false),
        63 => ("GETVARARGS", false),
        64 => ("DUPCLOSURE", false),
        65 => ("PREPVARARGS", false),
        66 => ("LOADKX", true),
        67 => ("JUMPX", false),
        68 => ("FASTCALL", false),
        69 => ("COVERAGE", false),
        70 => ("CAPTURE", false),
        71 => ("SUBRK", false),
        72 => ("DIVRK", false),
        73 => ("FASTCALL1", false),
        74 => ("FASTCALL2", true),
        75 => ("FASTCALL2K", true),
        76 => ("FORGPREP", false),
        77 => ("JUMPXEQKNIL", true),
        78 => ("JUMPXEQKB", true),
        79 => ("JUMPXEQKN", true),
        80 => ("JUMPXEQKS", true),
        81 => ("IDIV", false),
        82 => ("IDIVK", false),
        83 => ("GETUDATAKS", true),
        84 => ("SETUDATAKS", true),
        85 => ("NAMECALLUDATA", true),
        86 => ("NEWCLASSMEMBER", true),
        87 => ("CALLFB", true),
        88 => ("CMPPROTO", true),
        89 => ("FASTPCALL", false),
        _ => ("OP_UNK", false),
    }
}

fn format_constant(c: &Constant<'_>) -> String {
    match c {
        Constant::Nil => "nil".to_owned(),
        Constant::Bool(b) => b.to_string(),
        Constant::Number(n) =>
        {
            #[allow(clippy::cast_possible_truncation)]
            if n.fract() == 0.0 && n.abs() < 1e15 {
                format!("{}", *n as i64)
            } else {
                format!("{n}")
            }
        }
        Constant::String(s) => format!("{:?}", s.as_ref()),
        Constant::Import(parts) => parts.join("."),
        Constant::Table(keys) => format!("{{<{len} keys>}}", len = keys.len()),
        Constant::TableWithValues(pairs) => format!("{{<{len} kv>}}", len = pairs.len()),
        Constant::Closure(id) => format!("proto#{id}"),
        Constant::Vector(v) => format!("Vector3.new({}, {}, {})", v[0], v[1], v[2]),
        Constant::VectorD(v) => format!("Vector3.new({}, {}, {})", v[0], v[1], v[2]),
        Constant::Integer(i) => i.to_string(),
    }
}

fn format_table_template(proto: &Proto<'_>, k_idx: usize) -> String {
    if let Some(Constant::TableWithValues(pairs)) = proto.constants.get(k_idx) {
        let mut out = String::from("{ ");
        for (idx, &(key_k, val_k)) in pairs.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let key_str = match proto.constants.get(key_k) {
                Some(Constant::String(s)) => s.as_ref().to_owned(),
                Some(other) => format!("[{}]", format_constant(other)),
                None => format!("k{key_k}"),
            };
            let val_str = proto
                .constants
                .get(val_k)
                .map(format_constant)
                .unwrap_or_else(|| "nil".to_owned());
            let _ = write!(out, "{key_str} = {val_str}");
        }
        out.push_str(" }");
        return out;
    }
    "{}".to_owned()
}

#[allow(clippy::cast_possible_wrap)]
fn format_disassembly(
    version: u8,
    types_version: u8,
    main_idx: usize,
    protos: &[Proto<'_>],
) -> String {
    let total_insns: usize = protos.iter().map(|p| p.code.len()).sum();
    let mut out = String::with_capacity((total_insns * 52).max(1024));
    let _ = writeln!(
        out,
        "; Luau Bytecode v{version} (types v{types_version}) | protos={} | main=#{main_idx}",
        protos.len()
    );

    for (pid, proto) in protos.iter().enumerate() {
        let name = if proto.debug_name.is_empty() {
            if pid == main_idx {
                "(main)"
            } else {
                "(anonymous)"
            }
        } else {
            proto.debug_name.as_ref()
        };
        let _ = writeln!(
            out,
            "\n.proto #{pid} {name} params={} stack={} upvals={} vararg={} line={}",
            proto.num_params,
            proto.max_stack_size,
            proto.num_upvalues,
            proto.is_vararg,
            proto.line_defined
        );

        let mut pc = 0usize;
        while pc < proto.code.len() {
            let w = proto.code[pc];
            let op = insn_op(w);
            let (mnemonic, has_aux) = opcode_meta(op);
            let a = insn_a(w);
            let b = insn_b(w);
            let c = insn_c(w);
            let d = insn_d(w);
            let aux = if has_aux {
                proto.code.get(pc + 1).copied()
            } else {
                None
            };
            let line = proto.pc_lines.get(pc).copied().unwrap_or(0);

            let comment = match (op, aux) {
                (5, _) => proto
                    .constants
                    .get(d as usize)
                    .map(|k| format!("; {}", format_constant(k)))
                    .unwrap_or_default(),
                (7 | 8, Some(ax)) => proto
                    .constants
                    .get(ax as usize)
                    .map(|k| format!("; global {}", format_constant(k)))
                    .unwrap_or_default(),
                (12 | 64, _) | (66, Some(_)) => {
                    let k_idx = if op == 66 {
                        aux.unwrap_or(0) as usize
                    } else {
                        d as usize
                    };
                    proto
                        .constants
                        .get(k_idx)
                        .map(|k| format!("; {}", format_constant(k)))
                        .unwrap_or_default()
                }
                (15 | 16 | 20, Some(ax)) => proto
                    .constants
                    .get(ax as usize)
                    .map(|k| format!("; key {}", format_constant(k)))
                    .unwrap_or_default(),
                (83..=85, Some(ax)) => proto
                    .constants
                    .get((ax & 0xFFFF) as usize)
                    .map(|k| format!("; udata key {}", format_constant(k)))
                    .unwrap_or_default(),
                (23..=32 | 56..=58 | 76, _) => {
                    let target = (pc as isize) + 1 + isize::from(d);
                    format!("; -> pc {target:04}")
                }
                _ => String::new(),
            };

            if let Some(ax) = aux {
                let _ = writeln!(
                    out,
                    "  [{pc:04}] L{line:<4} {mnemonic:<15} A={a:<3} B={b:<3} C={c:<3} D={d:<6} AUX=0x{ax:08X} {comment}"
                );
                pc += 2;
            } else {
                let _ = writeln!(
                    out,
                    "  [{pc:04}] L{line:<4} {mnemonic:<15} A={a:<3} B={b:<3} C={c:<3} D={d:<6} {comment}"
                );
                pc += 1;
            }
        }
    }

    out
}

#[inline]
fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("    ");
    }
}

// ============================================================================
//  CFG + Dominator + Post-Dominator + SSA Lifting Engine
// ============================================================================

#[derive(Debug, Clone)]
struct BasicBlock {
    start_pc: usize,
    insns: Vec<usize>,
    succs: Vec<usize>,
    preds: Vec<usize>,
}

struct Cfg {
    blocks: Vec<BasicBlock>,
    pc_to_bb: HashMap<usize, usize>,
    ipdom: Vec<usize>,
    exit_id: usize,
}

#[inline]
const fn is_cond_branch_op(op: u8) -> bool {
    matches!(op, 25..=32 | 77..=80)
}

#[inline]
const fn is_uncond_jump_op(op: u8) -> bool {
    matches!(op, 23 | 24 | 67)
}

#[inline]
#[allow(clippy::cast_possible_wrap)]
fn branch_target_pc(pc: usize, w: u32) -> usize {
    let op = insn_op(w);
    let offset = if op == 67 {
        isize::try_from(insn_e(w)).unwrap_or(0)
    } else {
        isize::from(insn_d(w))
    };
    ((pc as isize) + 1 + offset).max(0) as usize
}

fn build_cfg(code: &[u32]) -> Cfg {
    let n = code.len();
    if n == 0 {
        return Cfg {
            blocks: Vec::new(),
            pc_to_bb: HashMap::new(),
            ipdom: Vec::new(),
            exit_id: 0,
        };
    }

    let mut is_leader = vec![false; n];
    is_leader[0] = true;

    let mut pc = 0usize;
    while pc < n {
        let w = code[pc];
        let op = insn_op(w);
        let (_, has_aux) = opcode_meta(op);
        let step = if has_aux { 2 } else { 1 };
        let next_pc = pc + step;

        if is_cond_branch_op(op) || is_uncond_jump_op(op) || matches!(op, 56..=59 | 61 | 76) {
            let target = branch_target_pc(pc, w);
            if target < n {
                is_leader[target] = true;
            }
            if next_pc < n {
                is_leader[next_pc] = true;
            }
        } else if op == 22 && next_pc < n {
            is_leader[next_pc] = true;
        }
        pc = next_pc;
    }

    let mut blocks = Vec::with_capacity(32);
    let mut pc_to_bb = HashMap::with_capacity(n / 3 + 4);

    pc = 0;
    while pc < n {
        let bb_id = blocks.len();
        let start_pc = pc;
        let mut insns = Vec::with_capacity(8);

        loop {
            pc_to_bb.insert(pc, bb_id);
            insns.push(pc);
            let w = code[pc];
            let op = insn_op(w);
            let (_, has_aux) = opcode_meta(op);
            let step = if has_aux { 2 } else { 1 };
            pc += step;
            if pc >= n || is_leader[pc] {
                break;
            }
        }

        blocks.push(BasicBlock {
            start_pc,
            insns,
            succs: Vec::with_capacity(2),
            preds: Vec::with_capacity(2),
        });
    }

    let num_blocks = blocks.len();
    for bb_id in 0..num_blocks {
        let last_pc = *blocks[bb_id].insns.last().unwrap_or(&0);
        let w = code[last_pc];
        let op = insn_op(w);

        if is_uncond_jump_op(op) {
            let t = branch_target_pc(last_pc, w);
            if let Some(&tbb) = pc_to_bb.get(&t) {
                blocks[bb_id].succs.push(tbb);
            }
        } else if is_cond_branch_op(op) || matches!(op, 56..=59 | 61 | 76) {
            let fall = bb_id + 1;
            if fall < num_blocks {
                blocks[bb_id].succs.push(fall);
            }
            let t = branch_target_pc(last_pc, w);
            if let Some(&tbb) = pc_to_bb.get(&t)
                && tbb != fall
            {
                blocks[bb_id].succs.push(tbb);
            }
        } else if op != 22 && bb_id + 1 < num_blocks {
            blocks[bb_id].succs.push(bb_id + 1);
        }
    }

    for bb_id in 0..num_blocks {
        let succs = blocks[bb_id].succs.clone();
        for s in succs {
            blocks[s].preds.push(bb_id);
        }
    }

    let exit_id = num_blocks;
    let ipdom = compute_post_dominators(&blocks, exit_id);

    Cfg {
        blocks,
        pc_to_bb,
        ipdom,
        exit_id,
    }
}

fn compute_post_dominators(blocks: &[BasicBlock], exit_id: usize) -> Vec<usize> {
    let total = exit_id + 1;
    let mut rev_succs: Vec<Vec<usize>> = vec![Vec::new(); total];
    let mut rev_preds: Vec<Vec<usize>> = vec![Vec::new(); total];

    for (u, bb) in blocks.iter().enumerate() {
        if bb.succs.is_empty() {
            rev_succs[exit_id].push(u);
            rev_preds[u].push(exit_id);
        } else {
            for &s in &bb.succs {
                rev_succs[s].push(u);
                rev_preds[u].push(s);
            }
        }
    }

    let mut postorder = Vec::with_capacity(total);
    let mut visited = vec![false; total];
    let mut stack: Vec<(usize, usize)> = vec![(exit_id, 0)];
    visited[exit_id] = true;

    while let Some((node, idx)) = stack.last_mut() {
        let u = *node;
        if *idx < rev_succs[u].len() {
            let v = rev_succs[u][*idx];
            *idx += 1;
            if !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            postorder.push(u);
            stack.pop();
        }
    }

    let mut rpo = postorder;
    rpo.reverse();
    let mut rpo_rank = vec![usize::MAX; total];
    for (rank, &node) in rpo.iter().enumerate() {
        rpo_rank[node] = rank;
    }

    const UNDEF: usize = usize::MAX;
    let mut ipdom = vec![UNDEF; total];
    ipdom[exit_id] = exit_id;

    let intersect = |mut b1: usize, mut b2: usize, ipdom: &[usize]| -> usize {
        while b1 != b2 {
            while rpo_rank[b1] > rpo_rank[b2] {
                let next = ipdom[b1];
                if next == UNDEF || next == b1 {
                    return exit_id;
                }
                b1 = next;
            }
            while rpo_rank[b2] > rpo_rank[b1] {
                let next = ipdom[b2];
                if next == UNDEF || next == b2 {
                    return exit_id;
                }
                b2 = next;
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in &rpo {
            if b == exit_id {
                continue;
            }
            let mut new_idom = UNDEF;
            for &p in &rev_preds[b] {
                if ipdom[p] != UNDEF {
                    if new_idom == UNDEF {
                        new_idom = p;
                    } else {
                        new_idom = intersect(p, new_idom, &ipdom);
                    }
                }
            }
            if new_idom != UNDEF && ipdom[b] != new_idom {
                ipdom[b] = new_idom;
                changed = true;
            }
        }
    }

    ipdom
}

fn compute_reg_read_counts(code: &[u32]) -> [u32; REG_FILE_SIZE] {
    let mut counts = [0_u32; REG_FILE_SIZE];
    let mut pc = 0usize;
    while pc < code.len() {
        let w = code[pc];
        let op = insn_op(w);
        let (_, has_aux) = opcode_meta(op);
        let a = usize::from(insn_a(w));
        let b = usize::from(insn_b(w));
        let c = usize::from(insn_c(w));
        let aux = if has_aux {
            code.get(pc + 1).copied()
        } else {
            None
        };

        match op {
            6 | 9 | 50 | 51 | 52 => counts[b] = counts[b].saturating_add(1),
            8 | 10 => counts[a] = counts[a].saturating_add(1),
            13 | 33..=38 | 45 | 46 | 81 => {
                counts[b] = counts[b].saturating_add(1);
                counts[c] = counts[c].saturating_add(1);
            }
            14 => {
                counts[a] = counts[a].saturating_add(1);
                counts[b] = counts[b].saturating_add(1);
                counts[c] = counts[c].saturating_add(1);
            }
            15 | 17 | 20 | 39..=44 | 47 | 48 | 82 | 83 | 85 => {
                counts[b] = counts[b].saturating_add(1);
            }
            16 | 18 | 84 => {
                counts[a] = counts[a].saturating_add(1);
                counts[b] = counts[b].saturating_add(1);
            }
            21 | 87 => {
                counts[a] = counts[a].saturating_add(1);
                if b > 1 {
                    let end = (a + b).min(REG_FILE_SIZE);
                    for cnt in &mut counts[a + 1..end] {
                        *cnt = cnt.saturating_add(1);
                    }
                }
            }
            22 => {
                if b > 1 {
                    let end = (a + b - 1).min(REG_FILE_SIZE);
                    for cnt in &mut counts[a..end] {
                        *cnt = cnt.saturating_add(1);
                    }
                }
            }
            25 | 26 | 77..=80 => counts[a] = counts[a].saturating_add(1),
            27..=32 => {
                counts[a] = counts[a].saturating_add(1);
                if let Some(ax) = aux {
                    let rhs = (ax & 0xFF) as usize;
                    counts[rhs] = counts[rhs].saturating_add(1);
                }
            }
            49 => {
                let end = c.min(REG_FILE_SIZE - 1);
                for cnt in &mut counts[b..=end] {
                    *cnt = cnt.saturating_add(1);
                }
            }
            55 => {
                let end = (b + c.saturating_sub(1)).min(REG_FILE_SIZE);
                for cnt in &mut counts[b..end] {
                    *cnt = cnt.saturating_add(1);
                }
            }
            70 => {
                counts[b] = counts[b].saturating_add(2);
            }
            71 | 72 => counts[c] = counts[c].saturating_add(1),
            _ => {}
        }

        pc += if has_aux { 2 } else { 1 };
    }
    counts
}

#[derive(Clone)]
struct RegState {
    expr: String,
    is_pure: bool,
    local_name: Option<String>,
}

impl Default for RegState {
    fn default() -> Self {
        Self {
            expr: "nil".to_owned(),
            is_pure: true,
            local_name: None,
        }
    }
}

struct LiftCtx<'a> {
    proto: &'a Proto<'a>,
    all_protos: &'a [Proto<'a>],
    cfg: Cfg,
    read_counts: [u32; REG_FILE_SIZE],
    regs: Vec<RegState>,
    declared_locals: HashSet<(u8, u32)>,
    declared_names: HashSet<String>,
    auto_var_counter: usize,
    namecall_method: Option<String>,
    call_buf: String,
    scratch_buf: String,
    loop_exits: Vec<usize>,
    visited_bbs: Vec<bool>,
}

impl<'a> LiftCtx<'a> {
    fn new(proto: &'a Proto<'a>, all_protos: &'a [Proto<'a>]) -> Self {
        let cfg = build_cfg(&proto.code);
        let read_counts = compute_reg_read_counts(&proto.code);
        let mut regs = vec![RegState::default(); REG_FILE_SIZE];
        let mut declared_locals = HashSet::with_capacity(32);
        let mut declared_names = HashSet::with_capacity(32);

        for i in 0..usize::from(proto.num_params) {
            let param_dbg = proto
                .locals
                .iter()
                .find(|l| usize::from(l.reg) == i && l.start_pc <= 1);
            let pname = param_dbg.map_or_else(
                || format!("arg{}", i + 1),
                |l| {
                    declared_locals.insert((l.reg, l.start_pc));
                    l.name.as_ref().to_owned()
                },
            );
            declared_names.insert(pname.clone());
            regs[i] = RegState {
                expr: pname.clone(),
                is_pure: true,
                local_name: Some(pname),
            };
        }

        let num_bbs = cfg.blocks.len();
        Self {
            proto,
            all_protos,
            cfg,
            read_counts,
            regs,
            declared_locals,
            declared_names,
            auto_var_counter: 0,
            namecall_method: None,
            call_buf: String::with_capacity(128),
            scratch_buf: String::with_capacity(128),
            loop_exits: Vec::with_capacity(8),
            visited_bbs: vec![false; num_bbs],
        }
    }

    fn debug_local_at(&self, reg: u8, pc: usize) -> Option<(u32, &'a str)> {
        let step = self
            .proto
            .code
            .get(pc)
            .map_or(1, |&w| if opcode_meta(insn_op(w)).1 { 2 } else { 1 });
        let init_pc = (pc + step) as u32;

        // First match a local variable initialized by the instruction at `pc`
        if let Some(l) = self
            .proto
            .locals
            .iter()
            .find(|l| l.reg == reg && l.start_pc == init_pc)
        {
            return Some((l.start_pc, l.name.as_ref()));
        }

        // Otherwise match an already-in-scope local being reassigned at `pc`
        self.proto
            .locals
            .iter()
            .find(|l| l.reg == reg && pc as u32 >= l.start_pc && pc as u32 <= l.end_pc)
            .map(|l| (l.start_pc, l.name.as_ref()))
    }

    fn declare_debug_local(&mut self, reg: u8, pc: usize) -> Option<String> {
        let (spc, name) = self.debug_local_at(reg, pc)?;
        self.declared_locals.insert((reg, spc));
        Some(name.to_owned())
    }

    fn alloc_stripped_name(&mut self, hint_expr: &str) -> String {
        let candidate_base = if let Some(rest) = hint_expr.strip_prefix("game:GetService(\"")
            && let Some(svc) = rest.strip_suffix("\")")
            && svc.chars().all(|c| c.is_ascii_alphanumeric())
        {
            svc.to_owned()
        } else if let Some(rest) = hint_expr.strip_prefix("Instance.new(\"")
            && let Some(cls) = rest.strip_suffix("\")")
            && cls.chars().all(|c| c.is_ascii_alphanumeric())
        {
            cls.to_ascii_lowercase()
        } else {
            self.auto_var_counter += 1;
            format!("v{}", self.auto_var_counter)
        };

        if !self.declared_names.contains(&candidate_base) {
            self.declared_names.insert(candidate_base.clone());
            return candidate_base;
        }
        let mut suffix = 2usize;
        loop {
            let next = format!("{candidate_base}_{suffix}");
            if !self.declared_names.contains(&next) {
                self.declared_names.insert(next.clone());
                return next;
            }
            suffix += 1;
        }
    }

    fn ensure_table_materialized(
        &mut self,
        reg: usize,
        pc: usize,
        indent: usize,
        out: &mut String,
    ) {
        if self.regs[reg].local_name.is_none() && self.regs[reg].expr == "{}" {
            self.assign_reg(reg, pc, "{}".to_owned(), false, indent, out);
        }
    }

    fn assign_reg(
        &mut self,
        ra: usize,
        pc: usize,
        expr: String,
        is_pure: bool,
        indent: usize,
        out: &mut String,
    ) {
        let debug_info = self
            .debug_local_at(ra as u8, pc)
            .map(|(start_pc, name)| (start_pc, name.to_owned()));
        let multi_use = self.read_counts[ra] > 1;

        if let Some((start_pc, name)) = debug_info {
            let key = (ra as u8, start_pc);
            if !self.declared_locals.contains(&key) {
                self.declared_locals.insert(key);
                self.declared_names.insert(name.clone());
                push_indent(out, indent);
                let _ = writeln!(out, "local {name} = {expr}");
            } else if let Some(compound) = try_compound_assign(&name, &expr) {
                push_indent(out, indent);
                let _ = writeln!(out, "{compound}");
            } else if name != expr {
                push_indent(out, indent);
                let _ = writeln!(out, "{name} = {expr}");
            }
            self.regs[ra] = RegState {
                expr: name.clone(),
                is_pure: true,
                local_name: Some(name),
            };
        } else if !is_pure || multi_use {
            if let Some(existing) = self.regs[ra].local_name.clone() {
                if let Some(compound) = try_compound_assign(&existing, &expr) {
                    push_indent(out, indent);
                    let _ = writeln!(out, "{compound}");
                } else {
                    push_indent(out, indent);
                    let _ = writeln!(out, "{existing} = {expr}");
                }
                self.regs[ra] = RegState {
                    expr: existing.clone(),
                    is_pure: true,
                    local_name: Some(existing),
                };
            } else {
                let name = self.alloc_stripped_name(&expr);
                push_indent(out, indent);
                let _ = writeln!(out, "local {name} = {expr}");
                self.regs[ra] = RegState {
                    expr: name.clone(),
                    is_pure: true,
                    local_name: Some(name),
                };
            }
        } else {
            self.regs[ra] = RegState {
                expr,
                is_pure: true,
                local_name: None,
            };
        }
    }

    fn upvalue_name(&self, idx: usize, inherited: &[String]) -> String {
        if let Some(name) = self.proto.upvalues.get(idx)
            && !name.is_empty()
        {
            return name.as_ref().to_owned();
        }
        if let Some(name) = inherited.get(idx) {
            return name.clone();
        }
        format!("upval_{idx}")
    }
}

fn try_compound_assign(lhs: &str, rhs_expr: &str) -> Option<String> {
    let inner = rhs_expr.strip_prefix('(')?.strip_suffix(')')?;
    let after_lhs = inner.strip_prefix(lhs)?;
    let trimmed = after_lhs.trim_start();
    for op in ["+", "-", "*", "/", "//", "%", "^", ".."] {
        if let Some(rest) = trimmed.strip_prefix(op)
            && rest.starts_with(' ')
        {
            return Some(format!("{lhs} {op}={rest}"));
        }
    }
    None
}

fn decompile_proto_root(
    proto: &Proto<'_>,
    all_protos: &[Proto<'_>],
    inherited_upvals: &[String],
    base_indent: usize,
    out: &mut String,
) {
    if proto.code.is_empty() {
        return;
    }
    let mut ctx = LiftCtx::new(proto, all_protos);
    let total_bbs = ctx.cfg.blocks.len();
    emit_region(&mut ctx, inherited_upvals, 0, total_bbs, base_indent, out);
}

#[allow(clippy::too_many_lines)]
fn emit_region(
    ctx: &mut LiftCtx<'_>,
    inherited_upvals: &[String],
    start_bb: usize,
    stop_bb: usize,
    indent: usize,
    out: &mut String,
) {
    let mut bb = start_bb;
    while bb < stop_bb && bb < ctx.cfg.blocks.len() {
        if ctx.visited_bbs[bb] {
            break;
        }
        ctx.visited_bbs[bb] = true;

        if let Some(loop_kind) = detect_loop_at_header(ctx, bb, stop_bb) {
            match loop_kind {
                LoopHeader::WhileCond {
                    cond_expr,
                    body_bb,
                    exit_bb,
                } => {
                    push_indent(out, indent);
                    let _ = writeln!(out, "while {cond_expr} do");
                    ctx.loop_exits.push(exit_bb);
                    emit_region(ctx, inherited_upvals, body_bb, exit_bb, indent + 1, out);
                    ctx.loop_exits.pop();
                    push_indent(out, indent);
                    out.push_str("end\n");
                    bb = exit_bb;
                    continue;
                }
                LoopHeader::WhileTrue { exit_bb } => {
                    push_indent(out, indent);
                    out.push_str("while true do\n");
                    emit_block_body(ctx, inherited_upvals, bb, indent + 1, out, true);
                    ctx.loop_exits.push(exit_bb);
                    if bb + 1 < exit_bb {
                        emit_region(ctx, inherited_upvals, bb + 1, exit_bb, indent + 1, out);
                    }
                    ctx.loop_exits.pop();
                    push_indent(out, indent);
                    out.push_str("end\n");
                    bb = exit_bb;
                    continue;
                }
                LoopHeader::RepeatUntil { cond_pc, exit_bb } => {
                    push_indent(out, indent);
                    out.push_str("repeat\n");
                    ctx.loop_exits.push(exit_bb);
                    emit_region_repeat_body(ctx, inherited_upvals, bb, exit_bb, indent + 1, out);
                    ctx.loop_exits.pop();
                    let w = ctx.proto.code[cond_pc];
                    let aux = ctx.proto.code.get(cond_pc + 1).copied();
                    let cond = format_branch_condition(
                        insn_op(w),
                        insn_a(w),
                        insn_c(w),
                        aux,
                        ctx.proto,
                        &ctx.regs,
                    );
                    push_indent(out, indent);
                    let _ = writeln!(out, "until {cond}");
                    bb = exit_bb;
                    continue;
                }
            }
        }

        emit_block_body(ctx, inherited_upvals, bb, indent, out, false);

        let last_pc = *ctx.cfg.blocks[bb].insns.last().unwrap_or(&0);
        let w = ctx.proto.code[last_pc];
        let op = insn_op(w);
        let a = insn_a(w);
        let c = insn_c(w);
        let aux = ctx.proto.code.get(last_pc + 1).copied();

        match op {
            22 | 24 => break,
            23 | 67 => {
                let target_pc = branch_target_pc(last_pc, w);
                let target_bb = ctx.cfg.pc_to_bb.get(&target_pc).copied().unwrap_or(stop_bb);
                if ctx.loop_exits.last().copied() == Some(target_bb) {
                    push_indent(out, indent);
                    out.push_str("break\n");
                    break;
                }
                if target_bb >= stop_bb || target_bb <= bb {
                    break;
                }
                bb = target_bb;
            }
            56 => {
                let target_pc = branch_target_pc(last_pc, w);
                let forloop_bb = ctx.cfg.pc_to_bb.get(&target_pc).copied().unwrap_or(stop_bb);
                let exit_bb = (forloop_bb + 1).min(stop_bb);
                let ra = usize::from(a);
                let var = ctx
                    .declare_debug_local(a + 2, last_pc + 1)
                    .unwrap_or_else(|| format!("i_{a}"));
                let start_e = ctx.regs[ra + 2].expr.clone();
                let limit_e = ctx.regs[ra].expr.clone();
                let step_e = ctx.regs[ra + 1].expr.clone();
                ctx.declared_names.insert(var.clone());
                ctx.regs[ra + 2] = RegState {
                    expr: var.clone(),
                    is_pure: true,
                    local_name: Some(var.clone()),
                };

                push_indent(out, indent);
                if step_e == "1" {
                    let _ = writeln!(out, "for {var} = {start_e}, {limit_e} do");
                } else {
                    let _ = writeln!(out, "for {var} = {start_e}, {limit_e}, {step_e} do");
                }

                ctx.loop_exits.push(exit_bb);
                emit_region(ctx, inherited_upvals, bb + 1, exit_bb, indent + 1, out);
                ctx.loop_exits.pop();

                push_indent(out, indent);
                out.push_str("end\n");
                bb = exit_bb;
            }
            59 | 61 | 76 => {
                let target_pc = branch_target_pc(last_pc, w);
                let forgloop_bb = ctx.cfg.pc_to_bb.get(&target_pc).copied().unwrap_or(stop_bb);
                let exit_bb = (forgloop_bb + 1).min(stop_bb);
                let ra = usize::from(a);
                let var_count = ctx
                    .proto
                    .code
                    .get(target_pc + 1)
                    .map_or(2, |ax| (ax & 0xFF) as usize)
                    .clamp(1, 8);

                let iter_e = match op {
                    59 if !ctx.regs[ra].expr.contains("ipairs") => {
                        format!("ipairs({})", ctx.regs[ra + 1].expr)
                    }
                    61 if !ctx.regs[ra].expr.contains("pairs") => {
                        format!("pairs({})", ctx.regs[ra + 1].expr)
                    }
                    _ => ctx.regs[ra].expr.clone(),
                };

                let mut vars_buf = String::with_capacity(32);
                for v_idx in 0..var_count {
                    let reg = a + 3 + (v_idx as u8);
                    let vname = ctx.declare_debug_local(reg, target_pc).unwrap_or_else(|| {
                        if var_count == 2 && v_idx == 0 {
                            "k".to_owned()
                        } else if var_count == 2 && v_idx == 1 {
                            "v".to_owned()
                        } else {
                            format!("v{v_idx}")
                        }
                    });
                    if v_idx > 0 {
                        vars_buf.push_str(", ");
                    }
                    vars_buf.push_str(&vname);
                    ctx.declared_names.insert(vname.clone());
                    let r_slot = usize::from(reg);
                    if r_slot < REG_FILE_SIZE {
                        ctx.regs[r_slot] = RegState {
                            expr: vname.clone(),
                            is_pure: true,
                            local_name: Some(vname),
                        };
                    }
                }

                push_indent(out, indent);
                let _ = writeln!(out, "for {vars_buf} in {iter_e} do");

                ctx.loop_exits.push(exit_bb);
                emit_region(ctx, inherited_upvals, bb + 1, exit_bb, indent + 1, out);
                ctx.loop_exits.pop();

                push_indent(out, indent);
                out.push_str("end\n");
                bb = exit_bb;
            }
            op if is_cond_branch_op(op) => {
                let skip_pc = branch_target_pc(last_pc, w);
                let then_bb = bb + 1;
                let else_bb = ctx.cfg.pc_to_bb.get(&skip_pc).copied().unwrap_or(stop_bb);

                if ctx.loop_exits.last().copied() == Some(else_bb) && then_bb < stop_bb {
                    let cond = format_branch_condition(op, a, c, aux, ctx.proto, &ctx.regs);
                    push_indent(out, indent);
                    let _ = writeln!(out, "if not ({cond}) then break end");
                    bb = then_bb;
                    continue;
                }

                let merge_bb = find_if_merge(ctx, then_bb, else_bb, stop_bb);

                if else_bb < merge_bb
                    && let Some(next_bb) = try_fold_boolean_diamond(
                        ctx, op, a, c, aux, then_bb, else_bb, merge_bb, indent, out,
                    )
                {
                    bb = next_bb;
                    continue;
                }

                let cond = format_branch_condition(op, a, c, aux, ctx.proto, &ctx.regs);
                push_indent(out, indent);
                let _ = writeln!(out, "if {cond} then");
                emit_region(
                    ctx,
                    inherited_upvals,
                    then_bb,
                    else_bb.min(merge_bb),
                    indent + 1,
                    out,
                );

                let mut cur_else = else_bb;
                while cur_else < merge_bb && cur_else < ctx.cfg.blocks.len() {
                    if let Some((elseif_cond, ei_then, ei_else)) =
                        match_pure_elseif(ctx, cur_else, merge_bb)
                    {
                        ctx.visited_bbs[cur_else] = true;
                        push_indent(out, indent);
                        let _ = writeln!(out, "elseif {elseif_cond} then");
                        emit_region(
                            ctx,
                            inherited_upvals,
                            ei_then,
                            ei_else.min(merge_bb),
                            indent + 1,
                            out,
                        );
                        cur_else = ei_else;
                    } else {
                        push_indent(out, indent);
                        out.push_str("else\n");
                        emit_region(ctx, inherited_upvals, cur_else, merge_bb, indent + 1, out);
                        break;
                    }
                }

                push_indent(out, indent);
                out.push_str("end\n");
                bb = merge_bb;
            }
            _ => {
                bb += 1;
            }
        }
    }
}

fn emit_region_repeat_body(
    ctx: &mut LiftCtx<'_>,
    inherited_upvals: &[String],
    bb: usize,
    exit_bb: usize,
    indent: usize,
    out: &mut String,
) {
    emit_block_body(ctx, inherited_upvals, bb, indent, out, true);
    if bb + 1 < exit_bb {
        emit_region(ctx, inherited_upvals, bb + 1, exit_bb, indent, out);
        // Ensure the trailing condition block of a multi-block `repeat` also evaluates its setup insns
        let cond_bb = exit_bb - 1;
        if !ctx.visited_bbs[cond_bb] {
            ctx.visited_bbs[cond_bb] = true;
            emit_block_body(ctx, inherited_upvals, cond_bb, indent, out, true);
        }
    }
}

enum LoopHeader {
    WhileCond {
        cond_expr: String,
        body_bb: usize,
        exit_bb: usize,
    },
    WhileTrue {
        exit_bb: usize,
    },
    RepeatUntil {
        cond_pc: usize,
        exit_bb: usize,
    },
}

fn detect_loop_at_header(ctx: &mut LiftCtx<'_>, bb: usize, stop_bb: usize) -> Option<LoopHeader> {
    let start_pc = ctx.cfg.blocks[bb].start_pc;
    for &pred in &ctx.cfg.blocks[bb].preds {
        let p_last = *ctx.cfg.blocks[pred].insns.last()?;
        if matches!(insn_op(ctx.proto.code[p_last]), 57 | 58) {
            return None;
        }
    }

    let mut back_src_bb = None;
    let mut repeat_cond_pc = None;

    for check_bb in bb..stop_bb.min(ctx.cfg.blocks.len()) {
        let last_pc = *ctx.cfg.blocks[check_bb].insns.last()?;
        let w = ctx.proto.code[last_pc];
        let op = insn_op(w);
        if op == 24 && branch_target_pc(last_pc, w) == start_pc {
            back_src_bb = Some(check_bb);
            break;
        }
        if is_cond_branch_op(op) && branch_target_pc(last_pc, w) == start_pc {
            back_src_bb = Some(check_bb);
            repeat_cond_pc = Some(last_pc);
            break;
        }
    }

    let back_bb = back_src_bb?;
    let exit_bb = (back_bb + 1).min(stop_bb);

    if let Some(cond_pc) = repeat_cond_pc {
        return Some(LoopHeader::RepeatUntil { cond_pc, exit_bb });
    }

    let hdr_last_pc = *ctx.cfg.blocks[bb].insns.last()?;
    let hw = ctx.proto.code[hdr_last_pc];
    let hop = insn_op(hw);
    if is_cond_branch_op(hop) && ctx.cfg.blocks[bb].insns.len() <= 4 {
        let skip_pc = branch_target_pc(hdr_last_pc, hw);
        if ctx.cfg.pc_to_bb.get(&skip_pc).copied() == Some(exit_bb) {
            let mut probe_out = String::new();
            let saved_regs = ctx.regs.clone();
            emit_block_body(ctx, &[], bb, 0, &mut probe_out, false);
            if probe_out.is_empty() {
                let haux = ctx.proto.code.get(hdr_last_pc + 1).copied();
                let cond_expr = format_branch_condition(
                    hop,
                    insn_a(hw),
                    insn_c(hw),
                    haux,
                    ctx.proto,
                    &ctx.regs,
                );
                return Some(LoopHeader::WhileCond {
                    cond_expr,
                    body_bb: bb + 1,
                    exit_bb,
                });
            }
            ctx.regs = saved_regs;
        }
    }

    Some(LoopHeader::WhileTrue { exit_bb })
}

fn find_if_merge(ctx: &LiftCtx<'_>, then_bb: usize, else_bb: usize, stop_bb: usize) -> usize {
    if else_bb <= then_bb || else_bb >= stop_bb {
        return else_bb.min(stop_bb);
    }

    let prev_bb = else_bb - 1;
    let prev_last_pc = *ctx.cfg.blocks[prev_bb].insns.last().unwrap_or(&0);
    let pw = ctx.proto.code[prev_last_pc];
    if matches!(insn_op(pw), 23 | 67) {
        let jump_target_pc = branch_target_pc(prev_last_pc, pw);
        if let Some(&merge_bb) = ctx.cfg.pc_to_bb.get(&jump_target_pc)
            && merge_bb > else_bb
        {
            return merge_bb.min(stop_bb);
        }
    }

    let pdom = ctx
        .cfg
        .ipdom
        .get(then_bb)
        .copied()
        .unwrap_or(ctx.cfg.exit_id);
    if pdom != ctx.cfg.exit_id && pdom == else_bb {
        return else_bb;
    }
    else_bb.min(stop_bb)
}

fn match_pure_elseif(
    ctx: &mut LiftCtx<'_>,
    bb: usize,
    merge_bb: usize,
) -> Option<(String, usize, usize)> {
    let block = ctx.cfg.blocks.get(bb)?;
    if block.insns.len() > 4 {
        return None;
    }
    let last_pc = *block.insns.last()?;
    let w = ctx.proto.code[last_pc];
    let op = insn_op(w);
    if !is_cond_branch_op(op) {
        return None;
    }
    let skip_pc = branch_target_pc(last_pc, w);
    let next_else = ctx.cfg.pc_to_bb.get(&skip_pc).copied()?;
    if next_else <= bb + 1 || next_else > merge_bb {
        return None;
    }

    let saved_regs = ctx.regs.clone();
    let mut temp_out = String::new();
    emit_block_body(ctx, &[], bb, 0, &mut temp_out, false);
    if !temp_out.is_empty() {
        ctx.regs = saved_regs;
        return None;
    }

    let aux = ctx.proto.code.get(last_pc + 1).copied();
    let cond = format_branch_condition(op, insn_a(w), insn_c(w), aux, ctx.proto, &ctx.regs);
    Some((cond, bb + 1, next_else))
}

#[allow(clippy::too_many_arguments)]
fn try_fold_boolean_diamond(
    ctx: &mut LiftCtx<'_>,
    op: u8,
    a: u8,
    c: u8,
    aux: Option<u32>,
    then_bb: usize,
    else_bb: usize,
    merge_bb: usize,
    indent: usize,
    out: &mut String,
) -> Option<usize> {
    if then_bb + 1 != else_bb || else_bb + 1 != merge_bb {
        return None;
    }
    let t_insns = &ctx.cfg.blocks[then_bb].insns;
    let e_insns = &ctx.cfg.blocks[else_bb].insns;
    if t_insns.len() > 2 || e_insns.len() > 2 {
        return None;
    }

    let tw = ctx.proto.code[t_insns[0]];
    let ew = ctx.proto.code[e_insns[0]];
    if !matches!(insn_op(tw), 2..=6) || !matches!(insn_op(ew), 2..=6) {
        return None;
    }

    let dst = insn_a(tw);
    if dst != insn_a(ew) {
        return None;
    }
    if t_insns.len() == 2 && insn_op(ctx.proto.code[t_insns[1]]) != 23 {
        return None;
    }

    let cond = format_branch_condition(op, a, c, aux, ctx.proto, &ctx.regs);
    let t_val = eval_simple_value(ctx, tw);
    let e_val = eval_simple_value(ctx, ew);

    let expr = if t_val == "true" && e_val == "false" {
        cond
    } else if t_val == "false" && e_val == "true" {
        format!("(not {cond})")
    } else {
        format!("({cond} and {t_val} or {e_val})")
    };

    ctx.visited_bbs[then_bb] = true;
    ctx.visited_bbs[else_bb] = true;
    ctx.assign_reg(usize::from(dst), t_insns[0], expr, true, indent, out);
    Some(merge_bb)
}

fn eval_simple_value(ctx: &LiftCtx<'_>, w: u32) -> String {
    match insn_op(w) {
        2 => "nil".to_owned(),
        3 => if insn_b(w) != 0 { "true" } else { "false" }.to_owned(),
        4 => insn_d(w).to_string(),
        5 => ctx
            .proto
            .constants
            .get(insn_d(w) as usize)
            .map(format_constant)
            .unwrap_or_else(|| "nil".to_owned()),
        6 => ctx.regs[usize::from(insn_b(w))].expr.clone(),
        _ => "nil".to_owned(),
    }
}

#[allow(clippy::too_many_lines)]
fn emit_block_body(
    ctx: &mut LiftCtx<'_>,
    inherited_upvals: &[String],
    bb: usize,
    indent: usize,
    out: &mut String,
    skip_trailing_jump: bool,
) {
    let insns = ctx.cfg.blocks[bb].insns.clone();
    let mut idx = 0usize;

    while idx < insns.len() {
        let pc = insns[idx];
        let w = ctx.proto.code[pc];
        let op = insn_op(w);
        let (_, has_aux) = opcode_meta(op);

        if idx + 1 == insns.len()
            && (is_cond_branch_op(op) || is_uncond_jump_op(op) || matches!(op, 56..=59 | 61 | 76))
        {
            let _ = skip_trailing_jump;
            break;
        }

        let a = insn_a(w);
        let b = insn_b(w);
        let c = insn_c(w);
        let d = insn_d(w);
        let aux = if has_aux {
            ctx.proto.code.get(pc + 1).copied()
        } else {
            None
        };
        let ra = usize::from(a);
        let rb = usize::from(b);
        let rc = usize::from(c);

        match op {
            0 | 1 | 11 | 57 | 58 | 65 | 68 | 69 | 70 | 73 | 74 | 75 | 88 | 89 => {}
            2 => ctx.assign_reg(ra, pc, "nil".to_owned(), true, indent, out),
            3 => {
                let s = if b != 0 { "true" } else { "false" }.to_owned();
                ctx.assign_reg(ra, pc, s, true, indent, out);
            }
            4 => ctx.assign_reg(ra, pc, d.to_string(), true, indent, out),
            5 => {
                let expr = ctx
                    .proto
                    .constants
                    .get(d as usize)
                    .map(format_constant)
                    .unwrap_or_else(|| "nil".to_owned());
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            6 => {
                let expr = ctx.regs[rb].expr.clone();
                let pure = ctx.regs[rb].is_pure;
                ctx.assign_reg(ra, pc, expr, pure, indent, out);
            }
            7 => {
                if let Some(ax) = aux
                    && let Some(Constant::String(g)) = ctx.proto.constants.get(ax as usize)
                {
                    ctx.assign_reg(ra, pc, g.as_ref().to_owned(), true, indent, out);
                }
            }
            8 => {
                if let Some(ax) = aux
                    && let Some(Constant::String(g)) = ctx.proto.constants.get(ax as usize)
                {
                    let val = &ctx.regs[ra].expr;
                    push_indent(out, indent);
                    if let Some(comp) = try_compound_assign(g.as_ref(), val) {
                        let _ = writeln!(out, "{comp}");
                    } else {
                        let _ = writeln!(out, "{g} = {val}");
                    }
                }
            }
            9 => {
                let up = ctx.upvalue_name(rb, inherited_upvals);
                ctx.assign_reg(ra, pc, up, true, indent, out);
            }
            10 => {
                let up = ctx.upvalue_name(rb, inherited_upvals);
                let val = &ctx.regs[ra].expr;
                push_indent(out, indent);
                if let Some(comp) = try_compound_assign(&up, val) {
                    let _ = writeln!(out, "{comp}");
                } else {
                    let _ = writeln!(out, "{up} = {val}");
                }
            }
            12 => {
                if let Some(Constant::Import(parts)) = ctx.proto.constants.get(d as usize) {
                    ctx.assign_reg(ra, pc, parts.join("."), true, indent, out);
                }
            }
            13 => {
                let expr = format!("{}[{}]", ctx.regs[rb].expr, ctx.regs[rc].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            14 => {
                ctx.ensure_table_materialized(rb, pc, indent, out);
                push_indent(out, indent);
                let _ = writeln!(
                    out,
                    "{}[{}] = {}",
                    ctx.regs[rb].expr, ctx.regs[rc].expr, ctx.regs[ra].expr
                );
            }
            15 | 83 => {
                if let Some(ax) = aux {
                    let k_idx = if op == 83 { ax & 0xFFFF } else { ax } as usize;
                    if let Some(Constant::String(k)) = ctx.proto.constants.get(k_idx) {
                        let expr = format!("{}.{k}", ctx.regs[rb].expr);
                        ctx.assign_reg(ra, pc, expr, true, indent, out);
                    }
                }
            }
            16 | 84 => {
                if let Some(ax) = aux {
                    let k_idx = if op == 84 { ax & 0xFFFF } else { ax } as usize;
                    if let Some(Constant::String(k)) = ctx.proto.constants.get(k_idx) {
                        ctx.ensure_table_materialized(rb, pc, indent, out);
                        let lhs = format!("{}.{k}", ctx.regs[rb].expr);
                        let rhs = &ctx.regs[ra].expr;
                        push_indent(out, indent);
                        if let Some(comp) = try_compound_assign(&lhs, rhs) {
                            let _ = writeln!(out, "{comp}");
                        } else {
                            let _ = writeln!(out, "{lhs} = {rhs}");
                        }
                    }
                }
            }
            17 => {
                let expr = format!("{}[{}]", ctx.regs[rb].expr, rc + 1);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            18 => {
                ctx.ensure_table_materialized(rb, pc, indent, out);
                push_indent(out, indent);
                let _ = writeln!(
                    out,
                    "{}[{}] = {}",
                    ctx.regs[rb].expr,
                    rc + 1,
                    ctx.regs[ra].expr
                );
            }
            19 | 64 => {
                let child_idx = if op == 19 {
                    ctx.proto.child_protos.get(d as usize).copied()
                } else if let Some(Constant::Closure(pid)) = ctx.proto.constants.get(d as usize) {
                    Some(*pid)
                } else {
                    None
                };

                if let Some(pid) = child_idx
                    && let Some(child) = ctx.all_protos.get(pid)
                {
                    let mut child_upvals = Vec::with_capacity(usize::from(child.num_upvalues));
                    let mut cap_skip = 0usize;
                    while idx + 1 + cap_skip < insns.len() {
                        let next_pc = insns[idx + 1 + cap_skip];
                        let cw = ctx.proto.code[next_pc];
                        if insn_op(cw) != 70 {
                            break;
                        }
                        let cap_mode = insn_a(cw);
                        let cap_src = usize::from(insn_b(cw));
                        let name = match cap_mode {
                            0 | 1 => ctx.regs[cap_src]
                                .local_name
                                .clone()
                                .unwrap_or_else(|| ctx.regs[cap_src].expr.clone()),
                            2 => ctx.upvalue_name(cap_src, inherited_upvals),
                            _ => format!("upval_{}", child_upvals.len()),
                        };
                        child_upvals.push(name);
                        cap_skip += 1;
                    }

                    ctx.scratch_buf.clear();
                    for p_i in 0..usize::from(child.num_params) {
                        if p_i > 0 {
                            ctx.scratch_buf.push_str(", ");
                        }
                        if let Some(l) = child.locals.iter().find(|l| usize::from(l.reg) == p_i) {
                            ctx.scratch_buf.push_str(l.name.as_ref());
                        } else {
                            let _ = write!(ctx.scratch_buf, "arg{}", p_i + 1);
                        }
                    }
                    if child.is_vararg != 0 {
                        if child.num_params > 0 {
                            ctx.scratch_buf.push_str(", ");
                        }
                        ctx.scratch_buf.push_str("...");
                    }
                    let params_str = ctx.scratch_buf.clone();

                    let local_opt = ctx
                        .debug_local_at(a, pc + cap_skip)
                        .map(|(spc, name)| (spc, name.to_owned()));

                    if let Some((spc, local)) = local_opt {
                        let key = (a, spc);
                        push_indent(out, indent);
                        if !ctx.declared_locals.contains(&key) {
                            ctx.declared_locals.insert(key);
                            ctx.declared_names.insert(local.clone());
                            let _ = writeln!(out, "local function {local}({params_str})");
                        } else {
                            let _ = writeln!(out, "{local} = function({params_str})");
                        }
                        decompile_proto_root(child, ctx.all_protos, &child_upvals, indent + 1, out);
                        push_indent(out, indent);
                        out.push_str("end\n");
                        ctx.regs[ra] = RegState {
                            expr: local.clone(),
                            is_pure: true,
                            local_name: Some(local),
                        };
                    } else {
                        let mut fn_buf = String::with_capacity(192);
                        let _ = writeln!(fn_buf, "function({params_str})");
                        decompile_proto_root(
                            child,
                            ctx.all_protos,
                            &child_upvals,
                            indent + 1,
                            &mut fn_buf,
                        );
                        push_indent(&mut fn_buf, indent);
                        fn_buf.push_str("end");
                        ctx.regs[ra] = RegState {
                            expr: fn_buf,
                            is_pure: false,
                            local_name: None,
                        };
                    }

                    idx += 1 + cap_skip;
                    continue;
                }
            }
            20 | 85 => {
                if let Some(ax) = aux {
                    let k_idx = if op == 85 { ax & 0xFFFF } else { ax } as usize;
                    if let Some(Constant::String(method)) = ctx.proto.constants.get(k_idx) {
                        ctx.regs[ra] = ctx.regs[rb].clone();
                        ctx.namecall_method = Some(method.as_ref().to_owned());
                    }
                }
            }
            21 | 87 => {
                ctx.call_buf.clear();
                ctx.call_buf.push_str(&ctx.regs[ra].expr);
                if let Some(method) = ctx.namecall_method.take() {
                    ctx.call_buf.push(':');
                    ctx.call_buf.push_str(&method);
                    ctx.call_buf.push('(');
                    if b > 2 {
                        let end = ra.saturating_add(rb).min(REG_FILE_SIZE);
                        for (arg_i, r_idx) in (ra + 2..end).enumerate() {
                            if arg_i > 0 {
                                ctx.call_buf.push_str(", ");
                            }
                            ctx.call_buf.push_str(&ctx.regs[r_idx].expr);
                        }
                    }
                    ctx.call_buf.push(')');
                } else {
                    ctx.call_buf.push('(');
                    if b > 1 {
                        let end = ra.saturating_add(rb).min(REG_FILE_SIZE);
                        for (arg_i, r_idx) in (ra + 1..end).enumerate() {
                            if arg_i > 0 {
                                ctx.call_buf.push_str(", ");
                            }
                            ctx.call_buf.push_str(&ctx.regs[r_idx].expr);
                        }
                    }
                    ctx.call_buf.push(')');
                }
                let call_expr = ctx.call_buf.clone();

                if c == 1 {
                    push_indent(out, indent);
                    out.push_str(&call_expr);
                    out.push('\n');
                } else if c > 2 {
                    let ret_count = (rc - 1).min(REG_FILE_SIZE - ra);
                    let mut lhs_buf = String::with_capacity(ret_count * 8);
                    for r_off in 0..ret_count {
                        let r_reg = ra + r_off;
                        let name = ctx
                            .declare_debug_local(r_reg as u8, pc)
                            .unwrap_or_else(|| ctx.alloc_stripped_name("ret"));
                        if r_off > 0 {
                            lhs_buf.push_str(", ");
                        }
                        lhs_buf.push_str(&name);
                        ctx.declared_names.insert(name.clone());
                        ctx.regs[r_reg] = RegState {
                            expr: name.clone(),
                            is_pure: true,
                            local_name: Some(name),
                        };
                    }
                    push_indent(out, indent);
                    let _ = writeln!(out, "local {lhs_buf} = {call_expr}");
                } else {
                    ctx.assign_reg(ra, pc, call_expr, false, indent, out);
                }
            }
            22 => {
                ctx.scratch_buf.clear();
                if b > 1 {
                    let end = ra.saturating_add(rb - 1).min(REG_FILE_SIZE);
                    for (ri, r_idx) in (ra..end).enumerate() {
                        if ri > 0 {
                            ctx.scratch_buf.push_str(", ");
                        }
                        ctx.scratch_buf.push_str(&ctx.regs[r_idx].expr);
                    }
                }
                let is_trailing_empty =
                    ctx.scratch_buf.is_empty() && bb + 1 == ctx.cfg.blocks.len();
                if !is_trailing_empty {
                    push_indent(out, indent);
                    if ctx.scratch_buf.is_empty() {
                        out.push_str("return\n");
                    } else {
                        let _ = writeln!(out, "return {}", ctx.scratch_buf);
                    }
                }
            }
            33..=38 | 81 => {
                let sym = match op {
                    33 => "+",
                    34 => "-",
                    35 => "*",
                    36 => "/",
                    37 => "%",
                    38 => "^",
                    81 => "//",
                    _ => "?",
                };
                let expr = format!("({} {sym} {})", ctx.regs[rb].expr, ctx.regs[rc].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            39..=44 | 82 => {
                let sym = match op {
                    39 => "+",
                    40 => "-",
                    41 => "*",
                    42 => "/",
                    43 => "%",
                    44 => "^",
                    82 => "//",
                    _ => "?",
                };
                let rhs = ctx
                    .proto
                    .constants
                    .get(rc)
                    .map(format_constant)
                    .unwrap_or_else(|| "0".to_owned());
                let expr = format!("({} {sym} {rhs})", ctx.regs[rb].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            45 | 46 => {
                let kw = if op == 45 { "and" } else { "or" };
                let expr = format!("({} {kw} {})", ctx.regs[rb].expr, ctx.regs[rc].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            47 | 48 => {
                let kw = if op == 47 { "and" } else { "or" };
                let rhs = ctx
                    .proto
                    .constants
                    .get(rc)
                    .map(format_constant)
                    .unwrap_or_else(|| "nil".to_owned());
                let expr = format!("({} {kw} {rhs})", ctx.regs[rb].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            49 => {
                ctx.scratch_buf.clear();
                ctx.scratch_buf.push('(');
                for (ci, r_idx) in (rb..=rc.min(REG_FILE_SIZE - 1)).enumerate() {
                    if ci > 0 {
                        ctx.scratch_buf.push_str(" .. ");
                    }
                    ctx.scratch_buf.push_str(&ctx.regs[r_idx].expr);
                }
                ctx.scratch_buf.push(')');
                let expr = ctx.scratch_buf.clone();
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            50 => {
                let expr = format!("(not {})", ctx.regs[rb].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            51 => {
                let expr = format!("(-{})", ctx.regs[rb].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            52 => {
                let expr = format!("#{}", ctx.regs[rb].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            53 => {
                ctx.regs[ra] = RegState {
                    expr: "{}".to_owned(),
                    is_pure: true,
                    local_name: None,
                };
            }
            54 => {
                let tpl = format_table_template(ctx.proto, d as usize);
                ctx.assign_reg(ra, pc, tpl, true, indent, out);
            }
            55 => {
                let count = rc.saturating_sub(1);
                ctx.scratch_buf.clear();
                ctx.scratch_buf.push('{');
                for t_idx in 0..count {
                    let src_reg = rb + t_idx;
                    if src_reg >= REG_FILE_SIZE {
                        break;
                    }
                    if t_idx > 0 {
                        ctx.scratch_buf.push_str(", ");
                    }
                    ctx.scratch_buf.push_str(&ctx.regs[src_reg].expr);
                }
                ctx.scratch_buf.push('}');
                let tbl_expr = ctx.scratch_buf.clone();
                ctx.assign_reg(ra, pc, tbl_expr, true, indent, out);
            }
            63 => ctx.assign_reg(ra, pc, "...".to_owned(), true, indent, out),
            66 => {
                if let Some(ax) = aux
                    && let Some(k) = ctx.proto.constants.get(ax as usize)
                {
                    ctx.assign_reg(ra, pc, format_constant(k), true, indent, out);
                }
            }
            71 | 72 => {
                let sym = if op == 71 { "-" } else { "/" };
                let lhs = ctx
                    .proto
                    .constants
                    .get(rb)
                    .map(format_constant)
                    .unwrap_or_else(|| "0".to_owned());
                let expr = format!("({lhs} {sym} {})", ctx.regs[rc].expr);
                ctx.assign_reg(ra, pc, expr, true, indent, out);
            }
            _ => {
                let _ = insn_e(w);
            }
        }

        idx += 1;
    }
}

fn format_branch_condition(
    op: u8,
    a: u8,
    c: u8,
    aux: Option<u32>,
    proto: &Proto<'_>,
    regs: &[RegState],
) -> String {
    let lhs = &regs[usize::from(a)].expr;
    let rhs = aux
        .and_then(|ax| regs.get((ax & 0xFF) as usize))
        .map_or("nil", |r| r.expr.as_str());
    match op {
        25 => format!("not {lhs}"),
        26 => lhs.clone(),
        27 => format!("{lhs} ~= {rhs}"),
        28 => format!("{lhs} >= {rhs}"),
        29 => format!("{lhs} > {rhs}"),
        30 => format!("{lhs} == {rhs}"),
        31 => format!("{lhs} < {rhs}"),
        32 => format!("{lhs} <= {rhs}"),
        77 => {
            let not_flag = (aux.unwrap_or(0) >> 31) != 0;
            if not_flag {
                format!("{lhs} == nil")
            } else {
                format!("{lhs} ~= nil")
            }
        }
        78 => {
            let ax = aux.unwrap_or(0);
            let b_val = (ax & 1) != 0;
            let not_flag = (ax >> 31) != 0;
            if not_flag {
                format!("{lhs} == {b_val}")
            } else {
                format!("{lhs} ~= {b_val}")
            }
        }
        79 | 80 => {
            let ax = aux.unwrap_or(0);
            let k_idx = (ax & 0x00FF_FFFF) as usize;
            let not_flag = (ax >> 31) != 0;
            let kval = proto
                .constants
                .get(k_idx)
                .map(format_constant)
                .unwrap_or_else(|| "nil".to_owned());
            if not_flag {
                format!("{lhs} == {kval}")
            } else {
                format!("{lhs} ~= {kval}")
            }
        }
        _ => {
            let _ = c;
            lhs.clone()
        }
    }
}

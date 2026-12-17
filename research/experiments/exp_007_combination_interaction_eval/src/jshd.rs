#![allow(dead_code, unused_imports)]
//! Self-contained native Rust (`rustc -O --crate-type cdylib`) prototype for `exp_003`.
//! Unified Shape-Collapsed & Map-Key Wildcard Reversible JSON Tree Shredder (`JSHD`).
//!
//! Ablation modes (`features: u32`):
//!   - 0 (`v0_fmt_only`):   Reversible predictive formatting/whitespace separation only (minified JSON payload)
//!   - 1 (`v1_shape_col`):  Formatting + Unified Object-Shape + Suffix-Key Columnar Shredding (Const/RLE/Num/RawDelim/RawSplit)
//!   - 2 (`v2_shape_dict`): v1 + low-cardinality 1-byte Dict (`uniq <= 255 && uniq*4 <= rows`)
//!   - 3 (`v3_full`):       v2 + LCP-gated FrontCode (const-len & split-delim) + refined HexBinary + homogeneous scalar array ops

use std::collections::HashMap;
use std::io::Write;
use std::slice;

const MODE_FMT_ONLY: u32 = 0;
const _MODE_SHAPE_COL: u32 = 1;
const MODE_SHAPE_DICT: u32 = 2;
const MODE_FULL: u32 = 3;

const ENVELOPE_RAW: u8 = 0;
const ENVELOPE_FMT_ONLY: u8 = 1;
const ENVELOPE_JSHD: u8 = 2;

const MAX_DEPTH: usize = 256;
const MAX_KEY_DEPTH: usize = 7; // depths 0..=7 -> 8 buckets
const MAX_SHAPE_FIELDS: usize = 64;
const MIN_SHAPE_COUNT: usize = 4;
const MAX_SHAPES: usize = 4096;
const MIN_COL_COUNT: usize = 8;
const MAX_DEDICATED_COLS: usize = 1024;

// Shape field child tags
const CTAG_NULL: u8 = 0;
const CTAG_FALSE: u8 = 1;
const CTAG_TRUE: u8 = 2;
const CTAG_NUM: u8 = 3;
const CTAG_STR: u8 = 4;
const CTAG_ARR: u8 = 5;
const CTAG_OBJ: u8 = 6;

// Tree opcodes
const OP_NULL: u8 = 0;
const OP_FALSE: u8 = 1;
const OP_TRUE: u8 = 2;
const OP_NUM: u8 = 3;
const OP_STR: u8 = 4;
const OP_EMPTY_ARR: u8 = 5;
const OP_ARR_MIXED: u8 = 6;
const OP_ARR_STR: u8 = 7;
const OP_ARR_NUM: u8 = 8;
const OP_EMPTY_OBJ: u8 = 9;
const OP_DYN_OBJ: u8 = 10;
const OP_SHAPE_EXT: u8 = 11;
const OP_SHAPE_BASE: u8 = 16; // 16..=255 => shape_id 0..=239

// Column encoder tags
const COL_EMPTY: u8 = 0;
const COL_RAW_SPLIT: u8 = 1;
const COL_RAW_DELIM: u8 = 2;
const COL_CONST: u8 = 3;
const COL_RLE: u8 = 4;
const COL_INT_DELTA: u8 = 5;
const COL_INT_RAW: u8 = 6;
const COL_FIXED_DEC_DELTA: u8 = 7;
const COL_FIXED_DEC_RAW: u8 = 8;
const COL_DICT: u8 = 9;
const COL_FRONT_CODE: u8 = 10;
const COL_HEX_BINARY: u8 = 11;

// ---------- FFI ABI ----------

#[repr(C)]
pub struct BufOut {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub ok: i32,
}

// #[no_mangle]
pub unsafe extern "C" fn exp003_encode(data: *const u8, len: usize, mode: u32) -> BufOut {
    let input = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(data, len)
    };
    let mut out = encode_bytes(input, mode);
    let ptr = out.as_mut_ptr();
    let out_len = out.len();
    let cap = out.capacity();
    std::mem::forget(out);
    BufOut {
        ptr,
        len: out_len,
        cap,
        ok: 1,
    }
}

// #[no_mangle]
pub unsafe extern "C" fn exp003_decode(data: *const u8, len: usize) -> BufOut {
    let input = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(data, len)
    };
    match decode_bytes(input) {
        Ok(mut out) => {
            let ptr = out.as_mut_ptr();
            let out_len = out.len();
            let cap = out.capacity();
            std::mem::forget(out);
            BufOut {
                ptr,
                len: out_len,
                cap,
                ok: 1,
            }
        }
        Err(_) => BufOut {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
            ok: 0,
        },
    }
}

// #[no_mangle]
pub unsafe extern "C" fn exp003_free(ptr: *mut u8, len: usize, cap: usize) {
    if !ptr.is_null() {
        let _ = Vec::from_raw_parts(ptr, len, cap);
    }
}

// ---------- Low-level Binary Primitives ----------

#[inline]
fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err("truncated varint");
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow");
        }
    }
}

#[inline]
fn write_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[inline]
fn read_bytes_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], &'static str> {
    let n = read_varint(buf, pos)? as usize;
    let end = pos.checked_add(n).ok_or("overflow")?;
    if end > buf.len() {
        return Err("truncated bytes");
    }
    let s = &buf[*pos..end];
    *pos = end;
    Ok(s)
}

#[inline]
fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[inline]
fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

// ---------- Formatting Style & Predictive Whitespace Engine ----------

#[derive(Clone, Debug)]
struct FormatStyle {
    is_pretty: bool,
    eol: Vec<u8>,         // e.g. "\n" or "\r\n"
    indent_unit: Vec<u8>, // e.g. "  " or "\t"
    colon_ws: Vec<u8>,    // e.g. " " or ""
    trailing_ws: Vec<u8>, // e.g. "" or "\n"
}

#[derive(Clone, Copy, Debug)]
enum WsSlot {
    Empty,         // LeadingWS, InsideEmptyObj/Arr, BeforeColon, BeforeComma
    AfterColon,    // colon_ws
    Indent(usize), // AfterOpen, AfterComma, BeforeClose with exact indent depth
    Trailing,      // TrailingWS
}

impl FormatStyle {
    fn write_header(&self, out: &mut Vec<u8>) {
        out.push(if self.is_pretty { 1 } else { 0 });
        if self.is_pretty {
            write_bytes_lp(&self.eol, out);
            write_bytes_lp(&self.indent_unit, out);
            write_bytes_lp(&self.colon_ws, out);
        }
        write_bytes_lp(&self.trailing_ws, out);
    }

    fn read_header(buf: &[u8], pos: &mut usize) -> Result<Self, &'static str> {
        if *pos >= buf.len() {
            return Err("truncated format header");
        }
        let is_pretty = buf[*pos] != 0;
        *pos += 1;
        let (eol, indent_unit, colon_ws) = if is_pretty {
            let e = read_bytes_lp(buf, pos)?.to_vec();
            let iu = read_bytes_lp(buf, pos)?.to_vec();
            let cw = read_bytes_lp(buf, pos)?.to_vec();
            (e, iu, cw)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let trailing_ws = read_bytes_lp(buf, pos)?.to_vec();
        Ok(Self {
            is_pretty,
            eol,
            indent_unit,
            colon_ws,
            trailing_ws,
        })
    }

    #[inline]
    fn matches(&self, actual: &[u8], slot: WsSlot) -> bool {
        match slot {
            WsSlot::Empty => actual.is_empty(),
            WsSlot::AfterColon => {
                if self.is_pretty {
                    actual == self.colon_ws.as_slice()
                } else {
                    actual.is_empty()
                }
            }
            WsSlot::Indent(rep) => {
                if !self.is_pretty {
                    return actual.is_empty();
                }
                let eol = self.eol.as_slice();
                let unit = self.indent_unit.as_slice();
                if actual.len() != eol.len() + unit.len() * rep {
                    return false;
                }
                if !actual.starts_with(eol) {
                    return false;
                }
                let mut rest = &actual[eol.len()..];
                for _ in 0..rep {
                    if !rest.starts_with(unit) {
                        return false;
                    }
                    rest = &rest[unit.len()..];
                }
                true
            }
            WsSlot::Trailing => actual == self.trailing_ws.as_slice(),
        }
    }

    #[inline]
    fn emit_predicted(&self, slot: WsSlot, out: &mut Vec<u8>) {
        match slot {
            WsSlot::Empty => {}
            WsSlot::AfterColon => {
                if self.is_pretty {
                    out.extend_from_slice(&self.colon_ws);
                }
            }
            WsSlot::Indent(rep) => {
                if self.is_pretty {
                    out.extend_from_slice(&self.eol);
                    for _ in 0..rep {
                        out.extend_from_slice(&self.indent_unit);
                    }
                }
            }
            WsSlot::Trailing => {
                out.extend_from_slice(&self.trailing_ws);
            }
        }
    }
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn detect_format_style(input: &[u8]) -> FormatStyle {
    // Detect trailing whitespace (capped at 8 bytes)
    let mut end = input.len();
    while end > 0 && is_json_ws(input[end - 1]) {
        end -= 1;
    }
    let trailing_ws = if input.len() - end <= 8 {
        input[end..].to_vec()
    } else {
        Vec::new()
    };

    // Skip leading ws + opening '{' or '['
    let mut i = 0;
    while i < input.len() && is_json_ws(input[i]) {
        i += 1;
    }
    if i >= input.len() || (input[i] != b'{' && input[i] != b'[') {
        return FormatStyle {
            is_pretty: false,
            eol: Vec::new(),
            indent_unit: Vec::new(),
            colon_ws: Vec::new(),
            trailing_ws,
        };
    }
    i += 1;
    let ws_start = i;
    while i < input.len() && is_json_ws(input[i]) {
        i += 1;
    }
    let first_ws = &input[ws_start..i];
    let (eol, rest) = if first_ws.starts_with(b"\r\n") {
        (b"\r\n".as_slice(), &first_ws[2..])
    } else if first_ws.starts_with(b"\n") {
        (b"\n".as_slice(), &first_ws[1..])
    } else {
        return FormatStyle {
            is_pretty: false,
            eol: Vec::new(),
            indent_unit: Vec::new(),
            colon_ws: Vec::new(),
            trailing_ws,
        };
    };

    // Require indent_unit to be spaces or tabs only and <= 16 bytes
    if rest.len() > 16 || !rest.iter().all(|&b| b == b' ' || b == b'\t') {
        return FormatStyle {
            is_pretty: false,
            eol: Vec::new(),
            indent_unit: Vec::new(),
            colon_ws: Vec::new(),
            trailing_ws,
        };
    }
    let indent_unit = rest.to_vec();

    // Detect colon_ws from first ':' outside string within first 4 KB
    let mut colon_ws = b" ".to_vec();
    let probe_end = input.len().min(4096);
    let mut j = i;
    let mut in_str = false;
    while j < probe_end {
        let b = input[j];
        if in_str {
            if b == b'\\' {
                j += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            j += 1;
        } else if b == b'"' {
            in_str = true;
            j += 1;
        } else if b == b':' {
            j += 1;
            let cstart = j;
            while j < probe_end && is_json_ws(input[j]) {
                j += 1;
            }
            if j - cstart <= 4 {
                colon_ws = input[cstart..j].to_vec();
            }
            break;
        } else {
            j += 1;
        }
    }

    FormatStyle {
        is_pretty: true,
        eol: eol.to_vec(),
        indent_unit,
        colon_ws,
        trailing_ws,
    }
}

struct WsRecorder<'a> {
    style: FormatStyle,
    slot_idx: u64,
    last_exc_slot: u64,
    dict: Vec<&'a [u8]>,
    dict_map: HashMap<&'a [u8], u32>,
    exc_deltas: Vec<u64>,
    exc_ids: Vec<u32>,
}

impl<'a> WsRecorder<'a> {
    fn new(style: FormatStyle) -> Self {
        Self {
            style,
            slot_idx: 0,
            last_exc_slot: 0,
            dict: Vec::new(),
            dict_map: HashMap::new(),
            exc_deltas: Vec::new(),
            exc_ids: Vec::new(),
        }
    }

    #[inline]
    fn record(&mut self, actual: &'a [u8], slot: WsSlot) {
        if !self.style.matches(actual, slot) {
            let id = if let Some(&id) = self.dict_map.get(actual) {
                id
            } else {
                let id = self.dict.len() as u32;
                self.dict.push(actual);
                self.dict_map.insert(actual, id);
                id
            };
            self.exc_deltas.push(self.slot_idx - self.last_exc_slot);
            self.exc_ids.push(id);
            self.last_exc_slot = self.slot_idx;
        }
        self.slot_idx += 1;
    }

    fn serialize(&self, out: &mut Vec<u8>) {
        self.style.write_header(out);
        write_varint(self.exc_deltas.len() as u64, out);
        if !self.exc_deltas.is_empty() {
            write_varint(self.dict.len() as u64, out);
            for s in &self.dict {
                write_bytes_lp(s, out);
            }
            for &d in &self.exc_deltas {
                write_varint(d, out);
            }
            if self.dict.len() <= 256 {
                for &id in &self.exc_ids {
                    out.push(id as u8);
                }
            } else {
                for &id in &self.exc_ids {
                    write_varint(id as u64, out);
                }
            }
        }
    }
}

struct WsEmitter<'a> {
    style: FormatStyle,
    dict: Vec<&'a [u8]>,
    exc_slots: Vec<u64>,
    exc_ids: Vec<u32>,
    slot_idx: u64,
    cursor: usize,
}

impl<'a> WsEmitter<'a> {
    fn deserialize(buf: &'a [u8], pos: &mut usize) -> Result<Self, &'static str> {
        let style = FormatStyle::read_header(buf, pos)?;
        let n_exc = read_varint(buf, pos)? as usize;
        if n_exc > 50_000_000 {
            return Err("excessive ws exceptions");
        }
        let mut dict = Vec::new();
        let mut exc_slots = Vec::with_capacity(n_exc);
        let mut exc_ids = Vec::with_capacity(n_exc);
        if n_exc > 0 {
            let n_dict = read_varint(buf, pos)? as usize;
            if n_dict == 0 || n_dict > 1_000_000 {
                return Err("invalid ws dict");
            }
            dict.reserve(n_dict);
            for _ in 0..n_dict {
                dict.push(read_bytes_lp(buf, pos)?);
            }
            let mut acc = 0u64;
            for _ in 0..n_exc {
                let d = read_varint(buf, pos)?;
                acc = acc.checked_add(d).ok_or("ws slot overflow")?;
                exc_slots.push(acc);
            }
            if n_dict <= 256 {
                if *pos + n_exc > buf.len() {
                    return Err("truncated ws exc ids");
                }
                for &b in &buf[*pos..*pos + n_exc] {
                    if (b as usize) >= n_dict {
                        return Err("ws exc id oob");
                    }
                    exc_ids.push(b as u32);
                }
                *pos += n_exc;
            } else {
                for _ in 0..n_exc {
                    let id = read_varint(buf, pos)? as usize;
                    if id >= n_dict {
                        return Err("ws exc id oob");
                    }
                    exc_ids.push(id as u32);
                }
            }
        }
        Ok(Self {
            style,
            dict,
            exc_slots,
            exc_ids,
            slot_idx: 0,
            cursor: 0,
        })
    }

    #[inline]
    fn emit(&mut self, slot: WsSlot, out: &mut Vec<u8>) {
        if self.cursor < self.exc_slots.len() && self.slot_idx == self.exc_slots[self.cursor] {
            out.extend_from_slice(self.dict[self.exc_ids[self.cursor] as usize]);
            self.cursor += 1;
        } else {
            self.style.emit_predicted(slot, out);
        }
        self.slot_idx += 1;
    }
}

// ---------- Strict RFC 8259 Verbatim Arena Parser ----------

#[derive(Clone, Copy)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    #[inline]
    fn slice<'a>(&self, src: &'a [u8]) -> &'a [u8] {
        &src[self.start as usize..self.end as usize]
    }
}

#[derive(Clone, Copy)]
enum Node {
    Null,
    False,
    True,
    Num(Span),
    Str(Span),
    Arr { start: u32, len: u32 },
    Obj { start: u32, len: u32 },
}

impl Node {
    #[inline]
    fn child_tag(&self) -> u8 {
        match self {
            Node::Null => CTAG_NULL,
            Node::False => CTAG_FALSE,
            Node::True => CTAG_TRUE,
            Node::Num(_) => CTAG_NUM,
            Node::Str(_) => CTAG_STR,
            Node::Arr { .. } => CTAG_ARR,
            Node::Obj { .. } => CTAG_OBJ,
        }
    }
}

struct ParsedJson<'a> {
    src: &'a [u8],
    root: u32,
    nodes: Vec<Node>,
    arr_items: Vec<u32>,
    obj_pairs: Vec<(Span, u32)>,
    ws: WsRecorder<'a>,
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: Vec<Node>,
    arr_items: Vec<u32>,
    obj_pairs: Vec<(Span, u32)>,
    ws: WsRecorder<'a>,
}

impl<'a> Parser<'a> {
    #[inline]
    fn take_ws(&mut self, slot: WsSlot) {
        let start = self.pos;
        let bytes = self.src;
        let mut p = start;
        while p < bytes.len() && is_json_ws(bytes[p]) {
            p += 1;
        }
        self.pos = p;
        self.ws.record(&bytes[start..p], slot);
    }

    fn parse_string_span(&mut self) -> Result<Span, ()> {
        let bytes = self.src;
        if self.pos >= bytes.len() || bytes[self.pos] != b'"' {
            return Err(());
        }
        self.pos += 1;
        let start = self.pos;
        let mut p = start;
        while p < bytes.len() {
            let b = bytes[p];
            if b == b'"' {
                self.pos = p + 1;
                return Ok(Span {
                    start: start as u32,
                    end: p as u32,
                });
            }
            if b == b'\\' {
                p += 1;
                if p >= bytes.len() {
                    return Err(());
                }
                match bytes[p] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        p += 1;
                    }
                    b'u' => {
                        if p + 4 >= bytes.len() {
                            return Err(());
                        }
                        for k in 1..=4 {
                            if !bytes[p + k].is_ascii_hexdigit() {
                                return Err(());
                            }
                        }
                        p += 5;
                    }
                    _ => return Err(()),
                }
            } else if b < 0x20 {
                return Err(());
            } else {
                p += 1;
            }
        }
        Err(())
    }

    fn parse_number_span(&mut self) -> Result<Span, ()> {
        let bytes = self.src;
        let start = self.pos;
        let mut p = start;
        if p < bytes.len() && bytes[p] == b'-' {
            p += 1;
        }
        if p >= bytes.len() {
            return Err(());
        }
        if bytes[p] == b'0' {
            p += 1;
        } else if matches!(bytes[p], b'1'..=b'9') {
            p += 1;
            while p < bytes.len() && bytes[p].is_ascii_digit() {
                p += 1;
            }
        } else {
            return Err(());
        }
        if p < bytes.len() && bytes[p] == b'.' {
            p += 1;
            if p >= bytes.len() || !bytes[p].is_ascii_digit() {
                return Err(());
            }
            while p < bytes.len() && bytes[p].is_ascii_digit() {
                p += 1;
            }
        }
        if p < bytes.len() && (bytes[p] == b'e' || bytes[p] == b'E') {
            p += 1;
            if p < bytes.len() && (bytes[p] == b'+' || bytes[p] == b'-') {
                p += 1;
            }
            if p >= bytes.len() || !bytes[p].is_ascii_digit() {
                return Err(());
            }
            while p < bytes.len() && bytes[p].is_ascii_digit() {
                p += 1;
            }
        }
        self.pos = p;
        Ok(Span {
            start: start as u32,
            end: p as u32,
        })
    }

    fn parse_value(&mut self, depth: usize) -> Result<u32, ()> {
        if depth > MAX_DEPTH || self.pos >= self.src.len() {
            return Err(());
        }
        match self.src[self.pos] {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => {
                let sp = self.parse_string_span()?;
                let id = self.nodes.len() as u32;
                self.nodes.push(Node::Str(sp));
                Ok(id)
            }
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    let id = self.nodes.len() as u32;
                    self.nodes.push(Node::True);
                    Ok(id)
                } else {
                    Err(())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    let id = self.nodes.len() as u32;
                    self.nodes.push(Node::False);
                    Ok(id)
                } else {
                    Err(())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    let id = self.nodes.len() as u32;
                    self.nodes.push(Node::Null);
                    Ok(id)
                } else {
                    Err(())
                }
            }
            b'-' | b'0'..=b'9' => {
                let sp = self.parse_number_span()?;
                let id = self.nodes.len() as u32;
                self.nodes.push(Node::Num(sp));
                Ok(id)
            }
            _ => Err(()),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<u32, ()> {
        self.pos += 1; // skip '{'
        // Peek past whitespace to see if empty object
        let ws_start = self.pos;
        let mut p = ws_start;
        while p < self.src.len() && is_json_ws(self.src[p]) {
            p += 1;
        }
        if p >= self.src.len() {
            return Err(());
        }
        if self.src[p] == b'}' {
            self.ws.record(&self.src[ws_start..p], WsSlot::Empty);
            self.pos = p + 1;
            let id = self.nodes.len() as u32;
            self.nodes.push(Node::Obj { start: 0, len: 0 });
            return Ok(id);
        }
        // Non-empty object
        self.ws.record(&self.src[ws_start..p], WsSlot::Indent(depth + 1));
        self.pos = p;

        let mut pairs: Vec<(Span, u32)> = Vec::new();
        loop {
            let ksp = self.parse_string_span()?;
            self.take_ws(WsSlot::Empty); // BeforeColon
            if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                return Err(());
            }
            self.pos += 1;
            self.take_ws(WsSlot::AfterColon);
            let val_id = self.parse_value(depth + 1)?;
            pairs.push((ksp, val_id));

            // Peek ws before ',' or '}'
            let ws2_start = self.pos;
            let mut q = ws2_start;
            while q < self.src.len() && is_json_ws(self.src[q]) {
                q += 1;
            }
            if q >= self.src.len() {
                return Err(());
            }
            if self.src[q] == b',' {
                self.ws.record(&self.src[ws2_start..q], WsSlot::Empty); // BeforeComma
                self.pos = q + 1;
                self.take_ws(WsSlot::Indent(depth + 1)); // AfterComma
            } else if self.src[q] == b'}' {
                self.ws.record(&self.src[ws2_start..q], WsSlot::Indent(depth)); // BeforeClose
                self.pos = q + 1;
                break;
            } else {
                return Err(());
            }
        }
        let start = self.obj_pairs.len() as u32;
        let len = pairs.len() as u32;
        self.obj_pairs.extend_from_slice(&pairs);
        let id = self.nodes.len() as u32;
        self.nodes.push(Node::Obj { start, len });
        Ok(id)
    }

    fn parse_array(&mut self, depth: usize) -> Result<u32, ()> {
        self.pos += 1; // skip '['
        let ws_start = self.pos;
        let mut p = ws_start;
        while p < self.src.len() && is_json_ws(self.src[p]) {
            p += 1;
        }
        if p >= self.src.len() {
            return Err(());
        }
        if self.src[p] == b']' {
            self.ws.record(&self.src[ws_start..p], WsSlot::Empty);
            self.pos = p + 1;
            let id = self.nodes.len() as u32;
            self.nodes.push(Node::Arr { start: 0, len: 0 });
            return Ok(id);
        }
        self.ws.record(&self.src[ws_start..p], WsSlot::Indent(depth + 1));
        self.pos = p;

        let mut items: Vec<u32> = Vec::new();
        loop {
            let val_id = self.parse_value(depth + 1)?;
            items.push(val_id);

            let ws2_start = self.pos;
            let mut q = ws2_start;
            while q < self.src.len() && is_json_ws(self.src[q]) {
                q += 1;
            }
            if q >= self.src.len() {
                return Err(());
            }
            if self.src[q] == b',' {
                self.ws.record(&self.src[ws2_start..q], WsSlot::Empty);
                self.pos = q + 1;
                self.take_ws(WsSlot::Indent(depth + 1));
            } else if self.src[q] == b']' {
                self.ws.record(&self.src[ws2_start..q], WsSlot::Indent(depth));
                self.pos = q + 1;
                break;
            } else {
                return Err(());
            }
        }
        let start = self.arr_items.len() as u32;
        let len = items.len() as u32;
        self.arr_items.extend_from_slice(&items);
        let id = self.nodes.len() as u32;
        self.nodes.push(Node::Arr { start, len });
        Ok(id)
    }
}

fn parse_json<'a>(input: &'a [u8]) -> Option<ParsedJson<'a>> {
    if input.len() < 256 || input.len() > (u32::MAX as usize - 16) {
        return None;
    }
    // Fast-path first non-whitespace check
    let mut i = 0;
    while i < input.len() && is_json_ws(input[i]) {
        i += 1;
    }
    if i >= input.len() || (input[i] != b'{' && input[i] != b'[') {
        return None;
    }
    let style = detect_format_style(input);
    let est_nodes = (input.len() / 16).max(64);
    let mut parser = Parser {
        src: input,
        pos: 0,
        nodes: Vec::with_capacity(est_nodes),
        arr_items: Vec::with_capacity(est_nodes / 4),
        obj_pairs: Vec::with_capacity(est_nodes / 2),
        ws: WsRecorder::new(style),
    };
    parser.take_ws(WsSlot::Empty); // LeadingWS
    let root = parser.parse_value(0).ok()?;
    parser.take_ws(WsSlot::Trailing); // TrailingWS
    if parser.pos != input.len() {
        return None; // e.g. JSONL (multiple documents) or trailing garbage
    }
    Some(ParsedJson {
        src: input,
        root,
        nodes: parser.nodes,
        arr_items: parser.arr_items,
        obj_pairs: parser.obj_pairs,
        ws: parser.ws,
    })
}

// ---------- Mode 0 (`v0_fmt_only`): Minified Emit & Re-Format Decode ----------

fn emit_minified(doc: &ParsedJson, node_id: u32, out: &mut Vec<u8>) {
    match doc.nodes[node_id as usize] {
        Node::Null => out.extend_from_slice(b"null"),
        Node::False => out.extend_from_slice(b"false"),
        Node::True => out.extend_from_slice(b"true"),
        Node::Num(sp) => out.extend_from_slice(sp.slice(doc.src)),
        Node::Str(sp) => {
            out.push(b'"');
            out.extend_from_slice(sp.slice(doc.src));
            out.push(b'"');
        }
        Node::Arr { start, len } => {
            out.push(b'[');
            let s = start as usize;
            let l = len as usize;
            for i in 0..l {
                if i > 0 {
                    out.push(b',');
                }
                emit_minified(doc, doc.arr_items[s + i], out);
            }
            out.push(b']');
        }
        Node::Obj { start, len } => {
            out.push(b'{');
            let s = start as usize;
            let l = len as usize;
            for i in 0..l {
                if i > 0 {
                    out.push(b',');
                }
                let (ksp, vid) = doc.obj_pairs[s + i];
                out.push(b'"');
                out.extend_from_slice(ksp.slice(doc.src));
                out.push(b'"');
                out.push(b':');
                emit_minified(doc, vid, out);
            }
            out.push(b'}');
        }
    }
}

fn decode_fmt_only(buf: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut pos = 1;
    let mut ws = WsEmitter::deserialize(buf, &mut pos)?;
    let mini = &buf[pos..];
    let mut out = Vec::with_capacity(mini.len() * 3 / 2);

    // Walk minified JSON stream and re-attach whitespace at every exact slot
    fn copy_str(mini: &[u8], mp: &mut usize, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if *mp >= mini.len() || mini[*mp] != b'"' {
            return Err("expected quote in mini");
        }
        let start = *mp;
        *mp += 1;
        while *mp < mini.len() {
            let b = mini[*mp];
            if b == b'"' {
                *mp += 1;
                out.extend_from_slice(&mini[start..*mp]);
                return Ok(());
            }
            if b == b'\\' {
                *mp += 2;
            } else {
                *mp += 1;
            }
        }
        Err("unterminated mini str")
    }

    fn walk_val(
        mini: &[u8],
        mp: &mut usize,
        depth: usize,
        ws: &mut WsEmitter,
        out: &mut Vec<u8>,
    ) -> Result<(), &'static str> {
        if *mp >= mini.len() || depth > MAX_DEPTH {
            return Err("mini eof/depth");
        }
        match mini[*mp] {
            b'{' => {
                *mp += 1;
                out.push(b'{');
                if *mp < mini.len() && mini[*mp] == b'}' {
                    ws.emit(WsSlot::Empty, out);
                    *mp += 1;
                    out.push(b'}');
                    return Ok(());
                }
                ws.emit(WsSlot::Indent(depth + 1), out);
                loop {
                    copy_str(mini, mp, out)?;
                    ws.emit(WsSlot::Empty, out); // BeforeColon
                    if *mp >= mini.len() || mini[*mp] != b':' {
                        return Err("expected colon");
                    }
                    *mp += 1;
                    out.push(b':');
                    ws.emit(WsSlot::AfterColon, out);
                    walk_val(mini, mp, depth + 1, ws, out)?;
                    if *mp >= mini.len() {
                        return Err("mini obj eof");
                    }
                    if mini[*mp] == b',' {
                        ws.emit(WsSlot::Empty, out);
                        *mp += 1;
                        out.push(b',');
                        ws.emit(WsSlot::Indent(depth + 1), out);
                    } else if mini[*mp] == b'}' {
                        ws.emit(WsSlot::Indent(depth), out);
                        *mp += 1;
                        out.push(b'}');
                        break;
                    } else {
                        return Err("expected , or }");
                    }
                }
                Ok(())
            }
            b'[' => {
                *mp += 1;
                out.push(b'[');
                if *mp < mini.len() && mini[*mp] == b']' {
                    ws.emit(WsSlot::Empty, out);
                    *mp += 1;
                    out.push(b']');
                    return Ok(());
                }
                ws.emit(WsSlot::Indent(depth + 1), out);
                loop {
                    walk_val(mini, mp, depth + 1, ws, out)?;
                    if *mp >= mini.len() {
                        return Err("mini arr eof");
                    }
                    if mini[*mp] == b',' {
                        ws.emit(WsSlot::Empty, out);
                        *mp += 1;
                        out.push(b',');
                        ws.emit(WsSlot::Indent(depth + 1), out);
                    } else if mini[*mp] == b']' {
                        ws.emit(WsSlot::Indent(depth), out);
                        *mp += 1;
                        out.push(b']');
                        break;
                    } else {
                        return Err("expected , or ]");
                    }
                }
                Ok(())
            }
            b'"' => copy_str(mini, mp, out),
            b't' => {
                out.extend_from_slice(b"true");
                *mp += 4;
                Ok(())
            }
            b'f' => {
                out.extend_from_slice(b"false");
                *mp += 5;
                Ok(())
            }
            b'n' => {
                out.extend_from_slice(b"null");
                *mp += 4;
                Ok(())
            }
            _ => {
                let start = *mp;
                while *mp < mini.len() && !matches!(mini[*mp], b',' | b'}' | b']') {
                    *mp += 1;
                }
                out.extend_from_slice(&mini[start..*mp]);
                Ok(())
            }
        }
    }

    let mut mp = 0usize;
    ws.emit(WsSlot::Empty, &mut out);
    walk_val(mini, &mut mp, 0, &mut ws, &mut out)?;
    ws.emit(WsSlot::Trailing, &mut out);
    Ok(out)
}

// ---------- Column Encoders (Strict Byte-Exact, Incorporating exp_002 Lessons) ----------

#[inline]
fn parse_canonical_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    if s == b"0" {
        return Some(0);
    }
    let digits = if s[0] == b'-' {
        if s.len() < 2 || s[1] == b'0' {
            return None;
        }
        &s[1..]
    } else {
        if s[0] == b'0' || s[0] == b'+' {
            return None;
        }
        s
    };
    if digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse::<i64>().ok()
}

#[inline]
fn parse_canonical_fixed_dec(s: &[u8], expected_scale: u8) -> Option<i64> {
    if expected_scale == 0 || expected_scale > 9 || s.len() < (expected_scale as usize) + 2 {
        return None;
    }
    let dot_pos = s.len() - (expected_scale as usize) - 1;
    if s[dot_pos] != b'.' {
        return None;
    }
    let int_part = &s[..dot_pos];
    let frac_part = &s[dot_pos + 1..];
    if frac_part.len() != expected_scale as usize || !frac_part.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let neg = int_part.first() == Some(&b'-');
    let int_digits = if neg { &int_part[1..] } else { int_part };
    if int_digits.is_empty() || (int_digits.len() > 1 && int_digits[0] == b'0') {
        return None;
    }
    if !int_digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mult = 10i64.checked_pow(expected_scale as u32)?;
    let int_val: i64 = std::str::from_utf8(int_digits).ok()?.parse().ok()?;
    let frac_val: i64 = std::str::from_utf8(frac_part).ok()?.parse().ok()?;
    let mag = int_val.checked_mul(mult)?.checked_add(frac_val)?;
    if neg {
        if mag == 0 {
            return None;
        }
        mag.checked_neg()
    } else {
        Some(mag)
    }
}

#[inline]
fn format_canonical_fixed_dec(v: i64, scale: u8, out: &mut Vec<u8>) {
    if scale == 0 {
        let _ = write!(out, "{v}");
        return;
    }
    let mult = 10u64.pow(scale as u32);
    let abs_u: u64 = if v < 0 {
        out.push(b'-');
        v.unsigned_abs()
    } else {
        v as u64
    };
    let int_part = abs_u / mult;
    let frac_part = abs_u % mult;
    let _ = write!(
        out,
        "{int_part}.{:0width$}",
        frac_part,
        width = scale as usize
    );
}

fn detect_fixed_scale(s: &[u8]) -> Option<u8> {
    let dot = s.iter().position(|&b| b == b'.')?;
    let frac_len = s.len().checked_sub(dot + 1)?;
    if frac_len == 0 || frac_len > 9 {
        return None;
    }
    let scale = frac_len as u8;
    parse_canonical_fixed_dec(s, scale)?;
    Some(scale)
}

#[inline]
fn hex_nibble(b: u8, uppercase: bool) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' if !uppercase => Some(b - b'a' + 10),
        b'A'..=b'F' if uppercase => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn nibble_to_hex(n: u8, uppercase: bool) -> u8 {
    let tbl: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    tbl[(n & 0x0f) as usize]
}

fn find_unused_sentinel(values: &[&[u8]]) -> Option<u8> {
    const CANDS: [u8; 4] = [b'\n', 0x00, 0x1f, 0x1e];
    let mut used = [false; 4];
    let mut rem = 4usize;
    for &v in values {
        for &b in v {
            for (idx, &c) in CANDS.iter().enumerate() {
                if !used[idx] && b == c {
                    used[idx] = true;
                    rem -= 1;
                    if rem == 0 {
                        return None;
                    }
                }
            }
        }
    }
    for (idx, &u) in used.iter().enumerate() {
        if !u {
            return Some(CANDS[idx]);
        }
    }
    None
}

fn try_parse_hex_row(s: &[u8], hex_len: usize, is_uuid: bool, uppercase: bool, out_bytes: &mut [u8]) -> bool {
    if is_uuid {
        if s.len() != 36
            || s[8] != b'-'
            || s[13] != b'-'
            || s[18] != b'-'
            || s[23] != b'-'
        {
            return false;
        }
        let mut bi = 0usize;
        let mut hi: Option<u8> = None;
        for (i, &b) in s.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                continue;
            }
            let Some(n) = hex_nibble(b, uppercase) else {
                return false;
            };
            if let Some(h) = hi {
                out_bytes[bi] = (h << 4) | n;
                bi += 1;
                hi = None;
            } else {
                hi = Some(n);
            }
        }
        bi == 16
    } else {
        if s.len() != hex_len {
            return false;
        }
        for i in 0..(hex_len / 2) {
            let Some(h) = hex_nibble(s[2 * i], uppercase) else {
                return false;
            };
            let Some(l) = hex_nibble(s[2 * i + 1], uppercase) else {
                return false;
            };
            out_bytes[i] = (h << 4) | l;
        }
        true
    }
}

fn try_encode_hex_col(values: &[&[u8]], out: &mut Vec<u8>) -> bool {
    let n = values.len();
    if n < 16 {
        return false;
    }
    // Check first non-empty sample for even-length hex (>= 8 chars) or 36-char UUID
    // (Strict exp_002 Held-Out lesson: even-length only, >= 8 chars so 4-char/odd-char codes don't widen FSE!)
    let first = values[0];
    let (is_uuid, hex_len) = if first.len() == 36
        && first[8] == b'-'
        && first[13] == b'-'
        && first[18] == b'-'
        && first[23] == b'-'
    {
        (true, 32usize)
    } else if first.len() >= 8 && first.len() <= 64 && first.len() % 2 == 0 {
        (false, first.len())
    } else {
        return false;
    };

    // Determine case: require at least one alpha hex letter across sample so plain decimal digits aren't treated as hex!
    let mut saw_lower = false;
    let mut saw_upper = false;
    for &v in values.iter().take(64) {
        for &b in v {
            if matches!(b, b'a'..=b'f') {
                saw_lower = true;
            } else if matches!(b, b'A'..=b'F') {
                saw_upper = true;
            }
        }
    }
    if (!saw_lower && !saw_upper) || (saw_lower && saw_upper) {
        return false;
    }
    let uppercase = saw_upper;
    let byte_len = hex_len / 2;

    // Quick sample check (>= 95% valid)
    let sample_n = n.min(128);
    let step = (n / sample_n).max(1);
    let mut tmp = vec![0u8; byte_len];
    let mut ok_sample = 0usize;
    let mut checked = 0usize;
    for i in (0..n).step_by(step).take(sample_n) {
        checked += 1;
        if try_parse_hex_row(values[i], hex_len, is_uuid, uppercase, &mut tmp) {
            ok_sample += 1;
        }
    }
    if ok_sample * 20 < checked * 19 {
        return false;
    }

    // Full encode
    let mut raw_bin = Vec::with_capacity(n * byte_len);
    let mut outliers: Vec<(usize, &[u8])> = Vec::new();
    for (i, &v) in values.iter().enumerate() {
        if try_parse_hex_row(v, hex_len, is_uuid, uppercase, &mut tmp) {
            raw_bin.extend_from_slice(&tmp);
        } else {
            outliers.push((i, v));
        }
    }
    if outliers.len() * 20 > n {
        return false;
    }

    out.push(COL_HEX_BINARY);
    let flags = (if is_uuid { 1 } else { 0 }) | (if uppercase { 2 } else { 0 });
    out.push(flags);
    out.push(byte_len as u8);
    write_varint(n as u64, out);
    write_varint(outliers.len() as u64, out);
    let mut prev_idx = 0usize;
    for (idx, val) in &outliers {
        write_varint((idx - prev_idx) as u64, out);
        prev_idx = *idx;
        write_bytes_lp(val, out);
    }
    out.extend_from_slice(&raw_bin);
    true
}

fn encode_column(values: &[&[u8]], mode: u32, out: &mut Vec<u8>) {
    let n = values.len();
    if n == 0 {
        out.push(COL_EMPTY);
        return;
    }

    // 1. Constant check
    let first = values[0];
    if values.iter().all(|&v| v == first) {
        out.push(COL_CONST);
        write_varint(n as u64, out);
        write_bytes_lp(first, out);
        return;
    }

    // 2. Numeric check (strict canonical i64 or fixed-decimal)
    if n >= 4 {
        let sample_n = n.min(256);
        let step = (n / sample_n).max(1);
        if (0..n)
            .step_by(step)
            .take(sample_n)
            .all(|i| parse_canonical_i64(values[i]).is_some())
        {
            let mut ints = Vec::with_capacity(n);
            let mut all_ok = true;
            for &v in values {
                if let Some(x) = parse_canonical_i64(v) {
                    ints.push(x);
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                let mut raw_cost = 0usize;
                let mut delta_cost = varint_len(zigzag_encode(ints[0]));
                for i in 0..n {
                    raw_cost += varint_len(zigzag_encode(ints[i]));
                    if i > 0 {
                        delta_cost += varint_len(zigzag_encode(ints[i].wrapping_sub(ints[i - 1])));
                    }
                }
                if delta_cost <= raw_cost {
                    out.push(COL_INT_DELTA);
                    write_varint(n as u64, out);
                    let mut prev = 0i64;
                    for (i, &v) in ints.iter().enumerate() {
                        let d = if i == 0 { v } else { v.wrapping_sub(prev) };
                        write_varint(zigzag_encode(d), out);
                        prev = v;
                    }
                } else {
                    out.push(COL_INT_RAW);
                    write_varint(n as u64, out);
                    for &v in &ints {
                        write_varint(zigzag_encode(v), out);
                    }
                }
                return;
            }
        } else if let Some(scale) = detect_fixed_scale(first) {
            if (0..n)
                .step_by(step)
                .take(sample_n)
                .all(|i| parse_canonical_fixed_dec(values[i], scale).is_some())
            {
                let mut ints = Vec::with_capacity(n);
                let mut all_ok = true;
                for &v in values {
                    if let Some(x) = parse_canonical_fixed_dec(v, scale) {
                        ints.push(x);
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok {
                    let mut raw_cost = 0usize;
                    let mut delta_cost = varint_len(zigzag_encode(ints[0]));
                    for i in 0..n {
                        raw_cost += varint_len(zigzag_encode(ints[i]));
                        if i > 0 {
                            delta_cost +=
                                varint_len(zigzag_encode(ints[i].wrapping_sub(ints[i - 1])));
                        }
                    }
                    if delta_cost <= raw_cost {
                        out.push(COL_FIXED_DEC_DELTA);
                        out.push(scale);
                        write_varint(n as u64, out);
                        let mut prev = 0i64;
                        for (i, &v) in ints.iter().enumerate() {
                            let d = if i == 0 { v } else { v.wrapping_sub(prev) };
                            write_varint(zigzag_encode(d), out);
                            prev = v;
                        }
                    } else {
                        out.push(COL_FIXED_DEC_RAW);
                        out.push(scale);
                        write_varint(n as u64, out);
                        for &v in &ints {
                            write_varint(zigzag_encode(v), out);
                        }
                    }
                    return;
                }
            }
        }
    }

    // 3. Measure runs and low-cardinality Dict stats in one quick scan
    let mut runs = 1usize;
    for i in 1..n {
        if values[i] != values[i - 1] {
            runs += 1;
        }
    }
    let rle_eligible = n >= 8 && runs * 3 <= n;

    let mut dict_vals: Vec<&[u8]> = Vec::new();
    let mut dict_ok = false;
    if mode >= MODE_SHAPE_DICT && n >= 8 {
        let mut seen: HashMap<&[u8], u8> = HashMap::new();
        let mut exceeded = false;
        for &v in values {
            if !seen.contains_key(v) {
                if dict_vals.len() >= 255 {
                    exceeded = true;
                    break;
                }
                let id = dict_vals.len() as u8;
                dict_vals.push(v);
                seen.insert(v, id);
            }
        }
        if !exceeded && dict_vals.len() >= 2 && dict_vals.len() * 4 <= n {
            dict_ok = true;
        }
    }

    // If BOTH RLE and Dict are eligible, compare approximate encoded raw sizes
    if rle_eligible && dict_ok {
        let dict_tbl_bytes: usize = dict_vals.iter().map(|v| v.len() + 2).sum();
        let dict_est = dict_tbl_bytes + n;
        // RLE stores unique run values + run lengths
        let mut rle_est = 0usize;
        rle_est += values[0].len() + 3;
        for i in 1..n {
            if values[i] != values[i - 1] {
                rle_est += values[i].len() + 3;
            }
        }
        if rle_est < dict_est {
            encode_rle(values, out);
            return;
        } else {
            encode_dict(values, &dict_vals, out);
            return;
        }
    } else if dict_ok {
        encode_dict(values, &dict_vals, out);
        return;
    } else if rle_eligible {
        encode_rle(values, out);
        return;
    }

    // 4. LCP-gated FrontCode (mode >= MODE_FULL) — BEFORE HexBinary (exp_002 Held-Out lesson!)
    if mode >= MODE_FULL && n >= 16 {
        let mut total_lcp = 0usize;
        let mut total_bytes = values[0].len();
        let first_len = values[0].len();
        let mut all_same_len = true;
        for i in 1..n {
            let a = values[i - 1];
            let b = values[i];
            total_bytes += b.len();
            if b.len() != first_len {
                all_same_len = false;
            }
            let max_l = a.len().min(b.len()).min(255);
            let mut lcp = 0usize;
            while lcp < max_l && a[lcp] == b[lcp] {
                lcp += 1;
            }
            total_lcp += lcp;
        }
        // Strict net savings gate: >= 25% total prefix redundancy AND > 1.25 bytes/row saved
        // (prevents FrontCode from firing on long English prose with incidental "The "/"Whether " prefixes)
        if total_lcp * 4 >= total_bytes && total_lcp > n + n / 4 {
            encode_front_code(values, all_same_len, first_len, out);
            return;
        }
    }

    // 5. Refined HexBinary (mode >= MODE_FULL, even-length >= 8 or UUID, after FrontCode)
    if mode >= MODE_FULL && try_encode_hex_col(values, out) {
        return;
    }

    // 6. Length-variance-gated RawDelim vs RawSplit (exp_002 validated rule)
    let total_len: usize = values.iter().map(|v| v.len()).sum();
    let avg_len = total_len / n;
    let use_delim = if avg_len >= 8 {
        let sample_n = n.min(256);
        let step = (n / sample_n).max(1);
        let mut len_counts: HashMap<usize, usize> = HashMap::new();
        let mut checked = 0usize;
        for i in (0..n).step_by(step).take(sample_n) {
            *len_counts.entry(values[i].len()).or_insert(0) += 1;
            checked += 1;
        }
        let max_cnt = len_counts.values().copied().max().unwrap_or(0);
        max_cnt * 10 < checked * 7 // dominant_len_freq < 0.70
    } else {
        false
    };

    if use_delim {
        if let Some(sentinel) = find_unused_sentinel(values) {
            out.push(COL_RAW_DELIM);
            out.push(sentinel);
            write_varint(n as u64, out);
            for &v in values {
                out.extend_from_slice(v);
                out.push(sentinel);
            }
            return;
        }
    }

    // Fallback: RawSplit
    out.push(COL_RAW_SPLIT);
    write_varint(n as u64, out);
    for &v in values {
        write_varint(v.len() as u64, out);
    }
    for &v in values {
        out.extend_from_slice(v);
    }
}

fn encode_rle(values: &[&[u8]], out: &mut Vec<u8>) {
    let n = values.len();
    out.push(COL_RLE);
    let mut run_vals: Vec<&[u8]> = Vec::new();
    let mut run_lens: Vec<u64> = Vec::new();
    let mut cur = values[0];
    let mut cnt = 1u64;
    for &v in &values[1..] {
        if v == cur {
            cnt += 1;
        } else {
            run_vals.push(cur);
            run_lens.push(cnt);
            cur = v;
            cnt = 1;
        }
    }
    run_vals.push(cur);
    run_lens.push(cnt);
    write_varint(run_vals.len() as u64, out);
    for &rl in &run_lens {
        write_varint(rl, out);
    }
    for &rv in &run_vals {
        write_bytes_lp(rv, out);
    }
    let _ = n;
}

fn encode_dict(values: &[&[u8]], dict_vals: &[&[u8]], out: &mut Vec<u8>) {
    let mut map: HashMap<&[u8], u8> = HashMap::with_capacity(dict_vals.len() * 2);
    for (i, &v) in dict_vals.iter().enumerate() {
        map.insert(v, i as u8);
    }
    out.push(COL_DICT);
    out.push(dict_vals.len() as u8);
    for &v in dict_vals {
        write_bytes_lp(v, out);
    }
    write_varint(values.len() as u64, out);
    for &v in values {
        out.push(map[v]);
    }
}

fn encode_front_code(values: &[&[u8]], all_same_len: bool, const_len: usize, out: &mut Vec<u8>) {
    let n = values.len();
    let mut lcps: Vec<u8> = Vec::with_capacity(n);
    let mut suffixes: Vec<&[u8]> = Vec::with_capacity(n);
    lcps.push(0);
    suffixes.push(values[0]);
    for i in 1..n {
        let a = values[i - 1];
        let b = values[i];
        let max_l = a.len().min(b.len()).min(255);
        let mut lcp = 0usize;
        while lcp < max_l && a[lcp] == b[lcp] {
            lcp += 1;
        }
        lcps.push(lcp as u8);
        suffixes.push(&b[lcp..]);
    }

    out.push(COL_FRONT_CODE);
    write_varint(n as u64, out);
    if all_same_len {
        out.push(1); // submode 1: const_len -> zero delimiters and zero suffix lengths!
        write_varint(const_len as u64, out);
        out.extend_from_slice(&lcps);
        for &s in &suffixes {
            out.extend_from_slice(s);
        }
    } else if let Some(sentinel) = find_unused_sentinel(&suffixes) {
        out.push(2); // submode 2: sentinel-delimited suffixes
        out.push(sentinel);
        out.extend_from_slice(&lcps);
        for &s in &suffixes {
            out.extend_from_slice(s);
            out.push(sentinel);
        }
    } else {
        out.push(0); // submode 0: explicit suffix lengths
        out.extend_from_slice(&lcps);
        for &s in &suffixes {
            write_varint(s.len() as u64, out);
        }
        for &s in &suffixes {
            out.extend_from_slice(s);
        }
    }
}

struct DecodedCol {
    /// Flattened backing buffer + (start, end) slices per row
    buf: Vec<u8>,
    ranges: Vec<(u32, u32)>,
    cursor: usize,
}

impl DecodedCol {
    #[inline]
    fn next_val(&mut self) -> Result<&[u8], &'static str> {
        if self.cursor >= self.ranges.len() {
            return Err("column cursor underflow");
        }
        let (s, e) = self.ranges[self.cursor];
        self.cursor += 1;
        Ok(&self.buf[s as usize..e as usize])
    }
}

fn decode_column(buf: &[u8], pos: &mut usize) -> Result<DecodedCol, &'static str> {
    if *pos >= buf.len() {
        return Err("truncated col tag");
    }
    let tag = buf[*pos];
    *pos += 1;
    let mut out_buf = Vec::new();
    let mut ranges = Vec::new();

    match tag {
        COL_EMPTY => {}
        COL_CONST => {
            let n = read_varint(buf, pos)? as usize;
            let val = read_bytes_lp(buf, pos)?;
            out_buf.extend_from_slice(val);
            let r = (0u32, val.len() as u32);
            ranges.resize(n, r);
        }
        COL_RAW_SPLIT => {
            let n = read_varint(buf, pos)? as usize;
            let mut lens = Vec::with_capacity(n);
            let mut total = 0usize;
            for _ in 0..n {
                let l = read_varint(buf, pos)? as usize;
                total = total.checked_add(l).ok_or("len overflow")?;
                lens.push(l);
            }
            if *pos + total > buf.len() {
                return Err("truncated raw_split payload");
            }
            out_buf.extend_from_slice(&buf[*pos..*pos + total]);
            *pos += total;
            ranges.reserve(n);
            let mut cur = 0u32;
            for l in lens {
                let end = cur + l as u32;
                ranges.push((cur, end));
                cur = end;
            }
        }
        COL_RAW_DELIM => {
            if *pos >= buf.len() {
                return Err("truncated raw_delim sentinel");
            }
            let sentinel = buf[*pos];
            *pos += 1;
            let n = read_varint(buf, pos)? as usize;
            ranges.reserve(n);
            let start_pos = *pos;
            // Scan n occurrences of sentinel
            let mut p = start_pos;
            for _ in 0..n {
                let item_start = p - start_pos;
                while p < buf.len() && buf[p] != sentinel {
                    p += 1;
                }
                if p >= buf.len() {
                    return Err("truncated raw_delim items");
                }
                let item_end = p - start_pos;
                ranges.push((item_start as u32, item_end as u32));
                p += 1;
            }
            out_buf.extend_from_slice(&buf[start_pos..p]);
            *pos = p;
        }
        COL_RLE => {
            let n_runs = read_varint(buf, pos)? as usize;
            let mut run_lens = Vec::with_capacity(n_runs);
            let mut total_rows = 0usize;
            for _ in 0..n_runs {
                let rl = read_varint(buf, pos)? as usize;
                total_rows = total_rows.checked_add(rl).ok_or("rle overflow")?;
                run_lens.push(rl);
            }
            ranges.reserve(total_rows);
            for rl in run_lens {
                let v = read_bytes_lp(buf, pos)?;
                let s = out_buf.len() as u32;
                out_buf.extend_from_slice(v);
                let e = out_buf.len() as u32;
                for _ in 0..rl {
                    ranges.push((s, e));
                }
            }
        }
        COL_INT_DELTA | COL_INT_RAW => {
            let is_delta = tag == COL_INT_DELTA;
            let n = read_varint(buf, pos)? as usize;
            ranges.reserve(n);
            out_buf.reserve(n * 8);
            let mut prev = 0i64;
            for i in 0..n {
                let raw = zigzag_decode(read_varint(buf, pos)?);
                let v = if is_delta && i > 0 {
                    prev.wrapping_add(raw)
                } else {
                    raw
                };
                prev = v;
                let s = out_buf.len() as u32;
                let _ = write!(&mut out_buf, "{v}");
                let e = out_buf.len() as u32;
                ranges.push((s, e));
            }
        }
        COL_FIXED_DEC_DELTA | COL_FIXED_DEC_RAW => {
            let is_delta = tag == COL_FIXED_DEC_DELTA;
            if *pos >= buf.len() {
                return Err("truncated scale");
            }
            let scale = buf[*pos];
            *pos += 1;
            let n = read_varint(buf, pos)? as usize;
            ranges.reserve(n);
            out_buf.reserve(n * 10);
            let mut prev = 0i64;
            for i in 0..n {
                let raw = zigzag_decode(read_varint(buf, pos)?);
                let v = if is_delta && i > 0 {
                    prev.wrapping_add(raw)
                } else {
                    raw
                };
                prev = v;
                let s = out_buf.len() as u32;
                format_canonical_fixed_dec(v, scale, &mut out_buf);
                let e = out_buf.len() as u32;
                ranges.push((s, e));
            }
        }
        COL_DICT => {
            if *pos >= buf.len() {
                return Err("truncated dict len");
            }
            let dlen = buf[*pos] as usize;
            *pos += 1;
            let mut dict_ranges = Vec::with_capacity(dlen);
            for _ in 0..dlen {
                let v = read_bytes_lp(buf, pos)?;
                let s = out_buf.len() as u32;
                out_buf.extend_from_slice(v);
                let e = out_buf.len() as u32;
                dict_ranges.push((s, e));
            }
            let n = read_varint(buf, pos)? as usize;
            if *pos + n > buf.len() {
                return Err("truncated dict ids");
            }
            ranges.reserve(n);
            for &id in &buf[*pos..*pos + n] {
                if (id as usize) >= dlen {
                    return Err("dict id oob");
                }
                ranges.push(dict_ranges[id as usize]);
            }
            *pos += n;
        }
        COL_FRONT_CODE => {
            let n = read_varint(buf, pos)? as usize;
            if *pos >= buf.len() {
                return Err("truncated fc submode");
            }
            let submode = buf[*pos];
            *pos += 1;
            let (const_len, sentinel) = match submode {
                1 => (read_varint(buf, pos)? as usize, 0u8),
                2 => {
                    if *pos >= buf.len() {
                        return Err("truncated fc sentinel");
                    }
                    let s = buf[*pos];
                    *pos += 1;
                    (0usize, s)
                }
                0 => (0usize, 0u8),
                _ => return Err("unknown fc submode"),
            };
            if *pos + n > buf.len() {
                return Err("truncated fc lcps");
            }
            let lcps = &buf[*pos..*pos + n];
            *pos += n;

            let mut suf_lens: Vec<usize> = Vec::new();
            if submode == 0 {
                suf_lens.reserve(n);
                for _ in 0..n {
                    suf_lens.push(read_varint(buf, pos)? as usize);
                }
            }

            ranges.reserve(n);
            let mut prev_range: (u32, u32) = (0, 0);
            for i in 0..n {
                let lcp = lcps[i] as usize;
                let suf: &[u8] = match submode {
                    1 => {
                        if lcp > const_len {
                            return Err("fc lcp > const_len");
                        }
                        let sl = const_len - lcp;
                        if *pos + sl > buf.len() {
                            return Err("truncated fc const suf");
                        }
                        let s = &buf[*pos..*pos + sl];
                        *pos += sl;
                        s
                    }
                    2 => {
                        let start = *pos;
                        let mut p = start;
                        while p < buf.len() && buf[p] != sentinel {
                            p += 1;
                        }
                        if p >= buf.len() {
                            return Err("truncated fc delim suf");
                        }
                        *pos = p + 1;
                        &buf[start..p]
                    }
                    _ => {
                        let sl = suf_lens[i];
                        if *pos + sl > buf.len() {
                            return Err("truncated fc split suf");
                        }
                        let s = &buf[*pos..*pos + sl];
                        *pos += sl;
                        s
                    }
                };
                let s_start = out_buf.len() as u32;
                if lcp > 0 {
                    let ps = prev_range.0 as usize;
                    let pe = prev_range.1 as usize;
                    if lcp > pe - ps {
                        return Err("fc lcp > prev");
                    }
                    out_buf.extend_from_within(ps..ps + lcp);
                }
                out_buf.extend_from_slice(suf);
                let s_end = out_buf.len() as u32;
                prev_range = (s_start, s_end);
                ranges.push(prev_range);
            }
        }
        COL_HEX_BINARY => {
            if *pos + 2 > buf.len() {
                return Err("truncated hex hdr");
            }
            let flags = buf[*pos];
            let byte_len = buf[*pos + 1] as usize;
            *pos += 2;
            let is_uuid = (flags & 1) != 0;
            let uppercase = (flags & 2) != 0;
            let n = read_varint(buf, pos)? as usize;
            let n_out = read_varint(buf, pos)? as usize;
            let mut out_map: Vec<(usize, &[u8])> = Vec::with_capacity(n_out);
            let mut acc = 0usize;
            for _ in 0..n_out {
                acc = acc
                    .checked_add(read_varint(buf, pos)? as usize)
                    .ok_or("hex outlier idx overflow")?;
                let v = read_bytes_lp(buf, pos)?;
                out_map.push((acc, v));
            }
            let normal_rows = n.checked_sub(n_out).ok_or("hex count mismatch")?;
            let bin_bytes = normal_rows.checked_mul(byte_len).ok_or("hex bin overflow")?;
            if *pos + bin_bytes > buf.len() {
                return Err("truncated hex bin");
            }
            let bin = &buf[*pos..*pos + bin_bytes];
            *pos += bin_bytes;

            ranges.reserve(n);
            out_buf.reserve(n * (byte_len * 2 + 4));
            let mut oc = 0usize;
            let mut bc = 0usize;
            for i in 0..n {
                let s = out_buf.len() as u32;
                if oc < out_map.len() && out_map[oc].0 == i {
                    out_buf.extend_from_slice(out_map[oc].1);
                    oc += 1;
                } else {
                    let slice_b = &bin[bc..bc + byte_len];
                    bc += byte_len;
                    if is_uuid {
                        let mut char_i = 0usize;
                        for &b in slice_b {
                            if matches!(char_i, 8 | 13 | 18 | 23) {
                                out_buf.push(b'-');
                                char_i += 1;
                            }
                            out_buf.push(nibble_to_hex(b >> 4, uppercase));
                            char_i += 1;
                            if matches!(char_i, 8 | 13 | 18 | 23) {
                                out_buf.push(b'-');
                                char_i += 1;
                            }
                            out_buf.push(nibble_to_hex(b & 0x0f, uppercase));
                            char_i += 1;
                        }
                    } else {
                        for &b in slice_b {
                            out_buf.push(nibble_to_hex(b >> 4, uppercase));
                            out_buf.push(nibble_to_hex(b & 0x0f, uppercase));
                        }
                    }
                }
                let e = out_buf.len() as u32;
                ranges.push((s, e));
            }
        }
        _ => return Err("unknown col tag"),
    }

    Ok(DecodedCol {
        buf: out_buf,
        ranges,
        cursor: 0,
    })
}

// ---------- Unified Shape-Collapsed & Suffix-Key Tree Encoder (`ENVELOPE_JSHD`) ----------

type ShapeSig<'a> = Vec<(&'a [u8], u8)>;

fn encode_jshd(doc: &ParsedJson, mode: u32, out: &mut Vec<u8>) {
    out.push(ENVELOPE_JSHD);

    // 1. Formatting section
    doc.ws.serialize(out);

    // 2. Discover Object Shapes (count >= MIN_SHAPE_COUNT, len in 1..=MAX_SHAPE_FIELDS)
    let mut shape_counts: HashMap<ShapeSig<'_>, usize> = HashMap::new();
    for node in &doc.nodes {
        if let Node::Obj { start, len } = *node {
            let l = len as usize;
            if l >= 1 && l <= MAX_SHAPE_FIELDS {
                let s = start as usize;
                let mut sig = Vec::with_capacity(l);
                for i in 0..l {
                    let (ksp, vid) = doc.obj_pairs[s + i];
                    sig.push((ksp.slice(doc.src), doc.nodes[vid as usize].child_tag()));
                }
                *shape_counts.entry(sig).or_insert(0) += 1;
            }
        }
    }

    let mut hot_shapes_vec: Vec<(ShapeSig<'_>, usize)> = shape_counts
        .into_iter()
        .filter(|(_, c)| *c >= MIN_SHAPE_COUNT)
        .collect();
    // Sort by descending frequency (deterministic tie-break by signature)
    hot_shapes_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hot_shapes_vec.truncate(MAX_SHAPES);

    let mut shape_map: HashMap<ShapeSig<'_>, usize> =
        HashMap::with_capacity(hot_shapes_vec.len() * 2);
    for (sid, (sig, _)) in hot_shapes_vec.iter().enumerate() {
        shape_map.insert(sig.clone(), sid);
    }

    // Build deduplicated shape key string pool
    let mut shape_keys: Vec<&[u8]> = Vec::new();
    let mut shape_key_map: HashMap<&[u8], u32> = HashMap::new();
    for (sig, _) in &hot_shapes_vec {
        for &(k, _) in sig {
            if !shape_key_map.contains_key(k) {
                let kid = shape_keys.len() as u32;
                shape_keys.push(k);
                shape_key_map.insert(k, kid);
            }
        }
    }

    // 3. Count scalar leaf occurrences by (ctx_key, flags) where flags = (in_arr as u8) | ((is_num as u8) << 1)
    let mut col_counts: HashMap<(&[u8], u8), usize> = HashMap::new();
    fn count_scalars<'a>(
        doc: &ParsedJson<'a>,
        node_id: u32,
        ctx_key: &'a [u8],
        in_arr: bool,
        col_counts: &mut HashMap<(&'a [u8], u8), usize>,
    ) {
        match doc.nodes[node_id as usize] {
            Node::Str(_) => {
                let fl = in_arr as u8;
                *col_counts.entry((ctx_key, fl)).or_insert(0) += 1;
            }
            Node::Num(_) => {
                let fl = (in_arr as u8) | 2;
                *col_counts.entry((ctx_key, fl)).or_insert(0) += 1;
            }
            Node::Arr { start, len } => {
                let s = start as usize;
                for i in 0..len as usize {
                    count_scalars(doc, doc.arr_items[s + i], ctx_key, true, col_counts);
                }
            }
            Node::Obj { start, len } => {
                let s = start as usize;
                for i in 0..len as usize {
                    let (ksp, vid) = doc.obj_pairs[s + i];
                    count_scalars(doc, vid, ksp.slice(doc.src), false, col_counts);
                }
            }
            _ => {}
        }
    }
    count_scalars(doc, doc.root, b"", false, &mut col_counts);

    let mut dedicated_cols: Vec<((&[u8], u8), usize)> = col_counts
        .into_iter()
        .filter(|(_, c)| *c >= MIN_COL_COUNT)
        .collect();
    dedicated_cols.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    dedicated_cols.truncate(MAX_DEDICATED_COLS);

    // Col 0 = FALLBACK_STR, Col 1 = FALLBACK_NUM, Col 2.. = dedicated_cols
    let mut col_lookup: HashMap<(&[u8], u8), usize> =
        HashMap::with_capacity(dedicated_cols.len() * 2);
    for (idx, (ck, _)) in dedicated_cols.iter().enumerate() {
        col_lookup.insert(*ck, 2 + idx);
    }
    let total_scalar_cols = 2 + dedicated_cols.len();

    // 4. Walk AST in preorder, populating all typed streams
    let mut op_stream: Vec<u8> = Vec::with_capacity(doc.nodes.len() / 2);
    let mut ext_shape_ids: Vec<u64> = Vec::new();
    let mut arr_lens: Vec<u64> = Vec::new();
    let mut dyn_obj_lens: Vec<u64> = Vec::new();
    let mut dyn_keys: Vec<Vec<&[u8]>> = vec![Vec::new(); MAX_KEY_DEPTH + 1];
    let mut scalar_cols: Vec<Vec<&[u8]>> = vec![Vec::new(); total_scalar_cols];

    let use_typed_arr_ops = mode >= MODE_FULL;

    struct EmitCtx<'a, 'b> {
        doc: &'b ParsedJson<'a>,
        shape_map: &'b HashMap<ShapeSig<'a>, usize>,
        col_lookup: &'b HashMap<(&'a [u8], u8), usize>,
        use_typed_arr_ops: bool,
        op_stream: &'b mut Vec<u8>,
        ext_shape_ids: &'b mut Vec<u64>,
        arr_lens: &'b mut Vec<u64>,
        dyn_obj_lens: &'b mut Vec<u64>,
        dyn_keys: &'b mut Vec<Vec<&'a [u8]>>,
        scalar_cols: &'b mut Vec<Vec<&'a [u8]>>,
    }

    impl<'a, 'b> EmitCtx<'a, 'b> {
        #[inline]
        fn push_scalar(&mut self, ctx_key: &'a [u8], in_arr: bool, is_num: bool, val: &'a [u8]) {
            let fl = (in_arr as u8) | ((is_num as u8) << 1);
            let cid = self
                .col_lookup
                .get(&(ctx_key, fl))
                .copied()
                .unwrap_or(if is_num { 1 } else { 0 });
            self.scalar_cols[cid].push(val);
        }

        fn emit_node(&mut self, node_id: u32, depth: usize, ctx_key: &'a [u8], in_arr: bool) {
            match self.doc.nodes[node_id as usize] {
                Node::Null => self.op_stream.push(OP_NULL),
                Node::False => self.op_stream.push(OP_FALSE),
                Node::True => self.op_stream.push(OP_TRUE),
                Node::Num(sp) => {
                    self.op_stream.push(OP_NUM);
                    self.push_scalar(ctx_key, in_arr, true, sp.slice(self.doc.src));
                }
                Node::Str(sp) => {
                    self.op_stream.push(OP_STR);
                    self.push_scalar(ctx_key, in_arr, false, sp.slice(self.doc.src));
                }
                Node::Arr { start, len } => {
                    if len == 0 {
                        self.op_stream.push(OP_EMPTY_ARR);
                        return;
                    }
                    let s = start as usize;
                    let l = len as usize;
                    let items = &self.doc.arr_items[s..s + l];
                    if self.use_typed_arr_ops {
                        let first_tag = self.doc.nodes[items[0] as usize].child_tag();
                        if first_tag == CTAG_STR
                            && items
                                .iter()
                                .all(|&cid| matches!(self.doc.nodes[cid as usize], Node::Str(_)))
                        {
                            self.op_stream.push(OP_ARR_STR);
                            self.arr_lens.push(l as u64);
                            for &cid in items {
                                if let Node::Str(sp) = self.doc.nodes[cid as usize] {
                                    self.push_scalar(ctx_key, true, false, sp.slice(self.doc.src));
                                }
                            }
                            return;
                        }
                        if first_tag == CTAG_NUM
                            && items
                                .iter()
                                .all(|&cid| matches!(self.doc.nodes[cid as usize], Node::Num(_)))
                        {
                            self.op_stream.push(OP_ARR_NUM);
                            self.arr_lens.push(l as u64);
                            for &cid in items {
                                if let Node::Num(sp) = self.doc.nodes[cid as usize] {
                                    self.push_scalar(ctx_key, true, true, sp.slice(self.doc.src));
                                }
                            }
                            return;
                        }
                    }
                    self.op_stream.push(OP_ARR_MIXED);
                    self.arr_lens.push(l as u64);
                    for i in 0..l {
                        let cid = self.doc.arr_items[s + i];
                        self.emit_node(cid, depth + 1, ctx_key, true);
                    }
                }
                Node::Obj { start, len } => {
                    if len == 0 {
                        self.op_stream.push(OP_EMPTY_OBJ);
                        return;
                    }
                    let s = start as usize;
                    let l = len as usize;
                    if l <= MAX_SHAPE_FIELDS {
                        let mut sig = Vec::with_capacity(l);
                        for i in 0..l {
                            let (ksp, vid) = self.doc.obj_pairs[s + i];
                            sig.push((
                                ksp.slice(self.doc.src),
                                self.doc.nodes[vid as usize].child_tag(),
                            ));
                        }
                        if let Some(&sid) = self.shape_map.get(&sig) {
                            if sid < (256 - OP_SHAPE_BASE as usize) {
                                self.op_stream.push(OP_SHAPE_BASE + sid as u8);
                            } else {
                                self.op_stream.push(OP_SHAPE_EXT);
                                self.ext_shape_ids.push(sid as u64);
                            }
                            for i in 0..l {
                                let (ksp, vid) = self.doc.obj_pairs[s + i];
                                let k = ksp.slice(self.doc.src);
                                match self.doc.nodes[vid as usize] {
                                    Node::Null | Node::False | Node::True => {}
                                    Node::Num(sp) => {
                                        self.push_scalar(k, false, true, sp.slice(self.doc.src));
                                    }
                                    Node::Str(sp) => {
                                        self.push_scalar(k, false, false, sp.slice(self.doc.src));
                                    }
                                    Node::Arr { .. } | Node::Obj { .. } => {
                                        self.emit_node(vid, depth + 1, k, false);
                                    }
                                }
                            }
                            return;
                        }
                    }
                    // Dynamic object
                    self.op_stream.push(OP_DYN_OBJ);
                    self.dyn_obj_lens.push(l as u64);
                    let kb = depth.min(MAX_KEY_DEPTH);
                    for i in 0..l {
                        let (ksp, vid) = self.doc.obj_pairs[s + i];
                        let k = ksp.slice(self.doc.src);
                        self.dyn_keys[kb].push(k);
                        self.emit_node(vid, depth + 1, k, false);
                    }
                }
            }
        }
    }

    {
        let mut ectx = EmitCtx {
            doc,
            shape_map: &shape_map,
            col_lookup: &col_lookup,
            use_typed_arr_ops,
            op_stream: &mut op_stream,
            ext_shape_ids: &mut ext_shape_ids,
            arr_lens: &mut arr_lens,
            dyn_obj_lens: &mut dyn_obj_lens,
            dyn_keys: &mut dyn_keys,
            scalar_cols: &mut scalar_cols,
        };
        ectx.emit_node(doc.root, 0, b"", false);
    }

    // 5. Serialize Schema Header
    // 5a. shape_keys
    write_varint(shape_keys.len() as u64, out);
    for &k in &shape_keys {
        write_bytes_lp(k, out);
    }
    // 5b. shapes
    write_varint(hot_shapes_vec.len() as u64, out);
    for (sig, _) in &hot_shapes_vec {
        write_varint(sig.len() as u64, out);
        for &(k, tag) in sig {
            write_varint(shape_key_map[k] as u64, out);
            out.push(tag);
        }
    }
    // 5c. dedicated column definitions
    write_varint(dedicated_cols.len() as u64, out);
    for &((k, fl), _) in &dedicated_cols {
        write_bytes_lp(k, out);
        out.push(fl);
    }

    // 6. Serialize Structural Streams
    write_bytes_lp(&op_stream, out);
    write_varint(ext_shape_ids.len() as u64, out);
    for &sid in &ext_shape_ids {
        write_varint(sid, out);
    }
    write_varint(arr_lens.len() as u64, out);
    for &al in &arr_lens {
        write_varint(al, out);
    }
    write_varint(dyn_obj_lens.len() as u64, out);
    for &dl in &dyn_obj_lens {
        write_varint(dl, out);
    }

    // 7. Serialize Dynamic-Key Columns (grouped together for LZ77 prefix/vocab locality)
    let active_key_depths = dyn_keys
        .iter()
        .rposition(|v| !v.is_empty())
        .map(|i| i + 1)
        .unwrap_or(0);
    write_varint(active_key_depths as u64, out);
    for d in 0..active_key_depths {
        encode_column(&dyn_keys[d], mode, out);
    }

    // 8. Serialize Scalar Columns (FALLBACK_STR, FALLBACK_NUM, dedicated_cols...)
    for col in &scalar_cols {
        encode_column(col, mode, out);
    }
}

fn decode_jshd(buf: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut pos = 1;
    let ws = WsEmitter::deserialize(buf, &mut pos)?;

    // 1. Read Schema Header
    let n_skeys = read_varint(buf, &mut pos)? as usize;
    let mut shape_keys: Vec<&[u8]> = Vec::with_capacity(n_skeys);
    for _ in 0..n_skeys {
        shape_keys.push(read_bytes_lp(buf, &mut pos)?);
    }
    let n_shapes = read_varint(buf, &mut pos)? as usize;
    let mut shapes: Vec<Vec<(&[u8], u8)>> = Vec::with_capacity(n_shapes);
    for _ in 0..n_shapes {
        let flen = read_varint(buf, &mut pos)? as usize;
        let mut fields = Vec::with_capacity(flen);
        for _ in 0..flen {
            let kid = read_varint(buf, &mut pos)? as usize;
            if kid >= n_skeys || pos >= buf.len() {
                return Err("shape key oob");
            }
            let tag = buf[pos];
            pos += 1;
            fields.push((shape_keys[kid], tag));
        }
        shapes.push(fields);
    }
    let n_dcols = read_varint(buf, &mut pos)? as usize;
    let mut col_lookup: HashMap<(&[u8], u8), usize> = HashMap::with_capacity(n_dcols * 2);
    for idx in 0..n_dcols {
        let k = read_bytes_lp(buf, &mut pos)?;
        if pos >= buf.len() {
            return Err("truncated col flag");
        }
        let fl = buf[pos];
        pos += 1;
        col_lookup.insert((k, fl), 2 + idx);
    }

    // 2. Read Structural Streams
    let op_stream = read_bytes_lp(buf, &mut pos)?;
    let n_ext = read_varint(buf, &mut pos)? as usize;
    let mut ext_shape_ids = Vec::with_capacity(n_ext);
    for _ in 0..n_ext {
        ext_shape_ids.push(read_varint(buf, &mut pos)? as usize);
    }
    let n_al = read_varint(buf, &mut pos)? as usize;
    let mut arr_lens = Vec::with_capacity(n_al);
    for _ in 0..n_al {
        arr_lens.push(read_varint(buf, &mut pos)? as usize);
    }
    let n_dl = read_varint(buf, &mut pos)? as usize;
    let mut dyn_obj_lens = Vec::with_capacity(n_dl);
    for _ in 0..n_dl {
        dyn_obj_lens.push(read_varint(buf, &mut pos)? as usize);
    }

    // 3. Decode Dynamic-Key Columns
    let active_key_depths = read_varint(buf, &mut pos)? as usize;
    if active_key_depths > MAX_KEY_DEPTH + 1 {
        return Err("invalid key depths");
    }
    let mut dyn_keys: Vec<DecodedCol> = Vec::with_capacity(active_key_depths);
    for _ in 0..active_key_depths {
        dyn_keys.push(decode_column(buf, &mut pos)?);
    }

    // 4. Decode Scalar Columns
    let total_scalar_cols = 2 + n_dcols;
    let mut scalar_cols: Vec<DecodedCol> = Vec::with_capacity(total_scalar_cols);
    for _ in 0..total_scalar_cols {
        scalar_cols.push(decode_column(buf, &mut pos)?);
    }

    // 5. Reconstruct exact JSON bytes in preorder
    struct DecCtx<'a> {
        ws: WsEmitter<'a>,
        shapes: Vec<Vec<(&'a [u8], u8)>>,
        col_lookup: HashMap<(&'a [u8], u8), usize>,
        op_stream: &'a [u8],
        op_pos: usize,
        ext_shape_ids: Vec<usize>,
        ext_pos: usize,
        arr_lens: Vec<usize>,
        al_pos: usize,
        dyn_obj_lens: Vec<usize>,
        dl_pos: usize,
        dyn_keys: Vec<DecodedCol>,
        scalar_cols: Vec<DecodedCol>,
        out: Vec<u8>,
    }

    impl<'a> DecCtx<'a> {
        #[inline]
        fn emit_scalar(&mut self, ctx_key: &[u8], in_arr: bool, is_num: bool) -> Result<(), &'static str> {
            let fl = (in_arr as u8) | ((is_num as u8) << 1);
            let cid = self
                .col_lookup
                .get(&(ctx_key, fl))
                .copied()
                .unwrap_or(if is_num { 1 } else { 0 });
            let val = self.scalar_cols[cid].next_val()?;
            if !is_num {
                self.out.push(b'"');
                self.out.extend_from_slice(val);
                self.out.push(b'"');
            } else {
                self.out.extend_from_slice(val);
            }
            Ok(())
        }

        fn decode_node(&mut self, depth: usize, ctx_key: &[u8], in_arr: bool) -> Result<(), &'static str> {
            if depth > MAX_DEPTH || self.op_pos >= self.op_stream.len() {
                return Err("op underflow or depth");
            }
            let op = self.op_stream[self.op_pos];
            self.op_pos += 1;
            match op {
                OP_NULL => self.out.extend_from_slice(b"null"),
                OP_FALSE => self.out.extend_from_slice(b"false"),
                OP_TRUE => self.out.extend_from_slice(b"true"),
                OP_NUM => self.emit_scalar(ctx_key, in_arr, true)?,
                OP_STR => self.emit_scalar(ctx_key, in_arr, false)?,
                OP_EMPTY_ARR => {
                    self.out.push(b'[');
                    self.ws.emit(WsSlot::Empty, &mut self.out);
                    self.out.push(b']');
                }
                OP_ARR_STR | OP_ARR_NUM => {
                    let is_num = op == OP_ARR_NUM;
                    if self.al_pos >= self.arr_lens.len() {
                        return Err("arr_lens underflow");
                    }
                    let len = self.arr_lens[self.al_pos];
                    self.al_pos += 1;
                    self.out.push(b'[');
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                    for i in 0..len {
                        self.emit_scalar(ctx_key, true, is_num)?;
                        if i + 1 < len {
                            self.ws.emit(WsSlot::Empty, &mut self.out);
                            self.out.push(b',');
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out);
                    self.out.push(b']');
                }
                OP_ARR_MIXED => {
                    if self.al_pos >= self.arr_lens.len() {
                        return Err("arr_lens underflow");
                    }
                    let len = self.arr_lens[self.al_pos];
                    self.al_pos += 1;
                    self.out.push(b'[');
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                    for i in 0..len {
                        self.decode_node(depth + 1, ctx_key, true)?;
                        if i + 1 < len {
                            self.ws.emit(WsSlot::Empty, &mut self.out);
                            self.out.push(b',');
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out);
                    self.out.push(b']');
                }
                OP_EMPTY_OBJ => {
                    self.out.push(b'{');
                    self.ws.emit(WsSlot::Empty, &mut self.out);
                    self.out.push(b'}');
                }
                OP_DYN_OBJ => {
                    if self.dl_pos >= self.dyn_obj_lens.len() {
                        return Err("dyn_obj_lens underflow");
                    }
                    let len = self.dyn_obj_lens[self.dl_pos];
                    self.dl_pos += 1;
                    let kb = depth.min(MAX_KEY_DEPTH);
                    if kb >= self.dyn_keys.len() {
                        return Err("dyn_keys depth oob");
                    }
                    self.out.push(b'{');
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                    for i in 0..len {
                        // Copy key bytes out briefly so we can borrow &mut self freely
                        let k_range = {
                            let col = &mut self.dyn_keys[kb];
                            if col.cursor >= col.ranges.len() {
                                return Err("dyn_keys cursor underflow");
                            }
                            let r = col.ranges[col.cursor];
                            col.cursor += 1;
                            r
                        };
                        let k_slice = &self.dyn_keys[kb].buf[k_range.0 as usize..k_range.1 as usize];
                        self.out.push(b'"');
                        self.out.extend_from_slice(k_slice);
                        self.out.push(b'"');
                        self.ws.emit(WsSlot::Empty, &mut self.out);
                        self.out.push(b':');
                        self.ws.emit(WsSlot::AfterColon, &mut self.out);

                        // Pass key into recursive decode without aliasing self.dyn_keys
                        let k_owned = k_slice.to_vec();
                        self.decode_node(depth + 1, &k_owned, false)?;
                        if i + 1 < len {
                            self.ws.emit(WsSlot::Empty, &mut self.out);
                            self.out.push(b',');
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out);
                    self.out.push(b'}');
                }
                OP_SHAPE_EXT | OP_SHAPE_BASE..=255 => {
                    let sid = if op == OP_SHAPE_EXT {
                        if self.ext_pos >= self.ext_shape_ids.len() {
                            return Err("ext_shape underflow");
                        }
                        let s = self.ext_shape_ids[self.ext_pos];
                        self.ext_pos += 1;
                        s
                    } else {
                        (op - OP_SHAPE_BASE) as usize
                    };
                    if sid >= self.shapes.len() {
                        return Err("shape id oob");
                    }
                    let flen = self.shapes[sid].len();
                    self.out.push(b'{');
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                    for i in 0..flen {
                        let (k, ctag) = self.shapes[sid][i];
                        self.out.push(b'"');
                        self.out.extend_from_slice(k);
                        self.out.push(b'"');
                        self.ws.emit(WsSlot::Empty, &mut self.out);
                        self.out.push(b':');
                        self.ws.emit(WsSlot::AfterColon, &mut self.out);
                        match ctag {
                            CTAG_NULL => self.out.extend_from_slice(b"null"),
                            CTAG_FALSE => self.out.extend_from_slice(b"false"),
                            CTAG_TRUE => self.out.extend_from_slice(b"true"),
                            CTAG_NUM => self.emit_scalar(k, false, true)?,
                            CTAG_STR => self.emit_scalar(k, false, false)?,
                            CTAG_ARR | CTAG_OBJ => self.decode_node(depth + 1, k, false)?,
                            _ => return Err("unknown ctag"),
                        }
                        if i + 1 < flen {
                            self.ws.emit(WsSlot::Empty, &mut self.out);
                            self.out.push(b',');
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out);
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out);
                    self.out.push(b'}');
                }
                _ => return Err("unknown op"),
            }
            Ok(())
        }
    }

    let mut dctx = DecCtx {
        ws,
        shapes,
        col_lookup,
        op_stream,
        op_pos: 0,
        ext_shape_ids,
        ext_pos: 0,
        arr_lens,
        al_pos: 0,
        dyn_obj_lens,
        dl_pos: 0,
        dyn_keys,
        scalar_cols,
        out: Vec::with_capacity(buf.len() * 3),
    };
    dctx.ws.emit(WsSlot::Empty, &mut dctx.out);
    dctx.decode_node(0, b"", false)?;
    dctx.ws.emit(WsSlot::Trailing, &mut dctx.out);
    Ok(dctx.out)
}

// ---------- Top-Level Encode / Decode ----------

fn encode_bytes(input: &[u8], mode: u32) -> Vec<u8> {
    if let Some(doc) = parse_json(input) {
        if mode == MODE_FMT_ONLY {
            let mut out = Vec::with_capacity(input.len());
            out.push(ENVELOPE_FMT_ONLY);
            doc.ws.serialize(&mut out);
            emit_minified(&doc, doc.root, &mut out);
            return out;
        }
        let mut out = Vec::with_capacity(input.len() / 2);
        encode_jshd(&doc, mode, &mut out);
        return out;
    }
    let mut out = Vec::with_capacity(input.len() + 1);
    out.push(ENVELOPE_RAW);
    out.extend_from_slice(input);
    out
}

fn decode_bytes(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Err("empty input");
    }
    match input[0] {
        ENVELOPE_RAW => Ok(input[1..].to_vec()),
        ENVELOPE_FMT_ONLY => decode_fmt_only(input),
        ENVELOPE_JSHD => decode_jshd(input),
        _ => Err("unknown envelope"),
    }
}

pub fn try_encode_jshd(input: &[u8]) -> Option<Vec<u8>> {
    let out = encode_bytes(input, MODE_FULL);
    if out.first() == Some(&ENVELOPE_JSHD) {
        Some(out)
    } else {
        None
    }
}

pub fn decode_jshd_bytes(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    decode_bytes(input)
}

//! Unified Shape-Collapsed & Map-Key Wildcard Reversible JSON Tree Shredder (`JSHD`, `exp_003`).
//!
//! Strictly byte-exact on arbitrary RFC 8259 single-document JSON (both pretty-printed arrays
//! and minified dynamic-key maps), with zero string unescaping and full bounds/amplification guards.

use std::collections::HashMap;
use std::io::Write;

use crate::container::{RoundtripMode, TransformKind};
use crate::error::{Result, TfsError};
use crate::transform::col_enc::{
    format_canonical_fixed_dec, parse_canonical_fixed_dec, parse_canonical_i64, read_varint,
    write_varint, zigzag_decode, zigzag_encode, MAX_COL_DATA_BYTES, MAX_COL_ROWS,
};
use crate::transform::EncodedTransform;

const ENVELOPE_JSHD: u8 = 2;

const MAX_DEPTH: usize = 256;
const MAX_KEY_DEPTH: usize = 7; // depths 0..=7 -> 8 buckets
const MAX_SHAPE_FIELDS: usize = 64;
const MIN_SHAPE_COUNT: usize = 4;
const MAX_SHAPES: usize = 4096;
const MIN_COL_COUNT: usize = 8;
const MAX_DEDICATED_COLS: usize = 1024;
const MAX_WS_EXCEPTIONS: usize = 16 * 1024 * 1024;
const MAX_WS_DICT: usize = 1_000_000;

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

// Internal JSHD column encoder tags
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

#[inline]
fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

#[inline]
fn write_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[inline]
fn read_varint_usize(buf: &[u8], pos: &mut usize) -> Result<usize> {
    let v = read_varint(buf, pos)?;
    usize::try_from(v).map_err(|_| TfsError::InvalidFormat("jshd varint exceeds usize".into()))
}

fn checked_slice<'a>(buf: &'a [u8], pos: usize, len: usize, msg: &str) -> Result<(&'a [u8], usize)> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| TfsError::InvalidFormat(format!("{msg} (range overflow)")))?;
    let sl = buf
        .get(pos..end)
        .ok_or_else(|| TfsError::InvalidFormat(msg.into()))?;
    Ok((sl, end))
}

#[inline]
fn read_bytes_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let n = read_varint_usize(buf, pos)?;
    let (s, end) = checked_slice(buf, *pos, n, "truncated jshd bytes_lp")?;
    *pos = end;
    Ok(s)
}

fn try_alloc_vec<T>(cap: usize, what: &str) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap)
        .map_err(|_| TfsError::InvalidFormat(format!("jshd allocation failed for {what}")))?;
    Ok(v)
}

fn check_out_cap(cur_len: usize, add: usize, max_out_bytes: usize) -> Result<()> {
    let next = cur_len
        .checked_add(add)
        .ok_or_else(|| TfsError::InvalidFormat("jshd output length overflow".into()))?;
    if next > max_out_bytes {
        return Err(TfsError::InvalidFormat(format!(
            "jshd decoded output exceeds safety limit {max_out_bytes}"
        )));
    }
    Ok(())
}

// ============================================================================
// Formatting Style & Predictive Whitespace Engine
// ============================================================================

#[derive(Clone, Debug)]
struct FormatStyle {
    is_pretty: bool,
    eol: Vec<u8>,
    indent_unit: Vec<u8>,
    colon_ws: Vec<u8>,
    trailing_ws: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
enum WsSlot {
    Empty,
    AfterColon,
    Indent(usize),
    Trailing,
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

    fn read_header(buf: &[u8], pos: &mut usize) -> Result<Self> {
        let &flag = buf
            .get(*pos)
            .ok_or_else(|| TfsError::InvalidFormat("truncated jshd format header".into()))?;
        *pos += 1;
        let is_pretty = flag != 0;
        let (eol, indent_unit, colon_ws) = if is_pretty {
            let e = read_bytes_lp(buf, pos)?;
            let iu = read_bytes_lp(buf, pos)?;
            let cw = read_bytes_lp(buf, pos)?;
            if e.len() > 8 || iu.len() > 32 || cw.len() > 16 {
                return Err(TfsError::InvalidFormat("oversized jshd format style field".into()));
            }
            (e.to_vec(), iu.to_vec(), cw.to_vec())
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let trailing_ws = read_bytes_lp(buf, pos)?;
        if trailing_ws.len() > 64 {
            return Err(TfsError::InvalidFormat("oversized jshd trailing_ws".into()));
        }
        Ok(Self {
            is_pretty,
            eol,
            indent_unit,
            colon_ws,
            trailing_ws: trailing_ws.to_vec(),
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
                let Some(expected_len) = unit.len().checked_mul(rep).and_then(|v| v.checked_add(eol.len())) else {
                    return false;
                };
                if actual.len() != expected_len || !actual.starts_with(eol) {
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
    fn emit_predicted(&self, slot: WsSlot, out: &mut Vec<u8>, max_out: usize) -> Result<()> {
        match slot {
            WsSlot::Empty => Ok(()),
            WsSlot::AfterColon => {
                if self.is_pretty {
                    check_out_cap(out.len(), self.colon_ws.len(), max_out)?;
                    out.extend_from_slice(&self.colon_ws);
                }
                Ok(())
            }
            WsSlot::Indent(rep) => {
                if self.is_pretty {
                    let add = self
                        .indent_unit
                        .len()
                        .checked_mul(rep)
                        .and_then(|v| v.checked_add(self.eol.len()))
                        .ok_or_else(|| TfsError::InvalidFormat("jshd indent overflow".into()))?;
                    check_out_cap(out.len(), add, max_out)?;
                    out.extend_from_slice(&self.eol);
                    for _ in 0..rep {
                        out.extend_from_slice(&self.indent_unit);
                    }
                }
                Ok(())
            }
            WsSlot::Trailing => {
                check_out_cap(out.len(), self.trailing_ws.len(), max_out)?;
                out.extend_from_slice(&self.trailing_ws);
                Ok(())
            }
        }
    }
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn detect_format_style(input: &[u8]) -> FormatStyle {
    let mut end = input.len();
    while end > 0 && is_json_ws(input[end - 1]) {
        end -= 1;
    }
    let trailing_ws = if input.len() - end <= 8 {
        input[end..].to_vec()
    } else {
        Vec::new()
    };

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
    fn deserialize(buf: &'a [u8], pos: &mut usize) -> Result<Self> {
        let style = FormatStyle::read_header(buf, pos)?;
        let n_exc = read_varint_usize(buf, pos)?;
        if n_exc > MAX_WS_EXCEPTIONS || n_exc > buf.len().saturating_sub(*pos) {
            return Err(TfsError::InvalidFormat("excessive or truncated jshd ws exceptions".into()));
        }
        let mut dict = Vec::new();
        let mut exc_slots = try_alloc_vec(n_exc, "jshd ws exc_slots")?;
        let mut exc_ids = try_alloc_vec(n_exc, "jshd ws exc_ids")?;
        if n_exc > 0 {
            let n_dict = read_varint_usize(buf, pos)?;
            if n_dict == 0 || n_dict > MAX_WS_DICT || n_dict > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("invalid jshd ws dict count".into()));
            }
            dict = try_alloc_vec(n_dict, "jshd ws dict")?;
            for _ in 0..n_dict {
                dict.push(read_bytes_lp(buf, pos)?);
            }
            let mut acc = 0u64;
            for _ in 0..n_exc {
                let d = read_varint(buf, pos)?;
                acc = acc
                    .checked_add(d)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd ws slot overflow".into()))?;
                exc_slots.push(acc);
            }
            if n_dict <= 256 {
                let (id_sl, next) = checked_slice(buf, *pos, n_exc, "truncated jshd ws exc ids")?;
                for &b in id_sl {
                    if (b as usize) >= n_dict {
                        return Err(TfsError::InvalidFormat("jshd ws exc id out of bounds".into()));
                    }
                    exc_ids.push(b as u32);
                }
                *pos = next;
            } else {
                for _ in 0..n_exc {
                    let id = read_varint_usize(buf, pos)?;
                    if id >= n_dict {
                        return Err(TfsError::InvalidFormat("jshd ws exc id out of bounds".into()));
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
    fn emit(&mut self, slot: WsSlot, out: &mut Vec<u8>, max_out: usize) -> Result<()> {
        if self.cursor < self.exc_slots.len() && self.slot_idx == self.exc_slots[self.cursor] {
            let s = self.dict[self.exc_ids[self.cursor] as usize];
            check_out_cap(out.len(), s.len(), max_out)?;
            out.extend_from_slice(s);
            self.cursor += 1;
        } else {
            self.style.emit_predicted(slot, out, max_out)?;
        }
        self.slot_idx += 1;
        Ok(())
    }
}

// ============================================================================
// Strict RFC 8259 Verbatim Arena Parser
// ============================================================================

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

    fn parse_string_span(&mut self) -> std::result::Result<Span, ()> {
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

    fn parse_number_span(&mut self) -> std::result::Result<Span, ()> {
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

    fn parse_value(&mut self, depth: usize) -> std::result::Result<u32, ()> {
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

    fn parse_object(&mut self, depth: usize) -> std::result::Result<u32, ()> {
        self.pos += 1;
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
        self.ws.record(&self.src[ws_start..p], WsSlot::Indent(depth + 1));
        self.pos = p;

        let mut pairs: Vec<(Span, u32)> = Vec::new();
        loop {
            let ksp = self.parse_string_span()?;
            self.take_ws(WsSlot::Empty);
            if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                return Err(());
            }
            self.pos += 1;
            self.take_ws(WsSlot::AfterColon);
            let val_id = self.parse_value(depth + 1)?;
            pairs.push((ksp, val_id));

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
            } else if self.src[q] == b'}' {
                self.ws.record(&self.src[ws2_start..q], WsSlot::Indent(depth));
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

    fn parse_array(&mut self, depth: usize) -> std::result::Result<u32, ()> {
        self.pos += 1;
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
    if input.len() < 2 || input.len() > (u32::MAX as usize - 16) {
        return None;
    }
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
    parser.take_ws(WsSlot::Empty);
    let root = parser.parse_value(0).ok()?;
    parser.take_ws(WsSlot::Trailing);
    if parser.pos != input.len() {
        return None;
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

// ============================================================================
// Internal JSHD Column Encoders (Strict Byte-Exact, Incorporating exp_002/003 Lessons)
// ============================================================================

fn detect_fixed_scale(s: &[u8]) -> Option<u8> {
    let dot = memchr::memchr(b'.', s)?;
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
        for (idx, &c) in CANDS.iter().enumerate() {
            if !used[idx] && memchr::memchr(c, v).is_some() {
                used[idx] = true;
                rem -= 1;
            }
        }
        if rem == 0 {
            return None;
        }
    }
    used.iter().position(|&u| !u).map(|idx| CANDS[idx])
}

fn try_parse_hex_row(
    s: &[u8],
    hex_len: usize,
    is_uuid: bool,
    uppercase: bool,
    out_bytes: &mut [u8],
) -> bool {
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

fn encode_rle(values: &[&[u8]], out: &mut Vec<u8>) {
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
        out.push(1);
        write_varint(const_len as u64, out);
        out.extend_from_slice(&lcps);
        for &s in &suffixes {
            out.extend_from_slice(s);
        }
    } else if let Some(sentinel) = find_unused_sentinel(&suffixes) {
        out.push(2);
        out.push(sentinel);
        out.extend_from_slice(&lcps);
        for &s in &suffixes {
            out.extend_from_slice(s);
            out.push(sentinel);
        }
    } else {
        out.push(0);
        out.extend_from_slice(&lcps);
        for &s in &suffixes {
            write_varint(s.len() as u64, out);
        }
        for &s in &suffixes {
            out.extend_from_slice(s);
        }
    }
}

fn encode_jshd_column(values: &[&[u8]], out: &mut Vec<u8>) {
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

    // 3. RLE vs 1-byte Dict
    let mut runs = 1usize;
    for i in 1..n {
        if values[i] != values[i - 1] {
            runs += 1;
        }
    }
    let rle_eligible = n >= 8 && runs * 3 <= n;

    let mut dict_vals: Vec<&[u8]> = Vec::new();
    let mut dict_ok = false;
    if n >= 8 {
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

    if rle_eligible && dict_ok {
        let dict_tbl_bytes: usize = dict_vals.iter().map(|v| v.len() + 2).sum();
        let dict_est = dict_tbl_bytes + n;
        let mut rle_est = values[0].len() + 3;
        for i in 1..n {
            if values[i] != values[i - 1] {
                rle_est += values[i].len() + 3;
            }
        }
        if rle_est < dict_est {
            encode_rle(values, out);
        } else {
            encode_dict(values, &dict_vals, out);
        }
        return;
    } else if dict_ok {
        encode_dict(values, &dict_vals, out);
        return;
    } else if rle_eligible {
        encode_rle(values, out);
        return;
    }

    // 4. LCP-gated FrontCode (lcp_share >= 25% && avg_lcp > 1.25)
    if n >= 16 {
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
        if total_lcp * 4 >= total_bytes && total_lcp > n + n / 4 {
            encode_front_code(values, all_same_len, first_len, out);
            return;
        }
    }

    // 5. Refined HexBinary (even-length >= 8 or UUID)
    if try_encode_hex_col(values, out) {
        return;
    }

    // 6. Length-variance-gated RawDelim vs RawSplit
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
        max_cnt * 10 < checked * 7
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

    out.push(COL_RAW_SPLIT);
    write_varint(n as u64, out);
    for &v in values {
        write_varint(v.len() as u64, out);
    }
    for &v in values {
        out.extend_from_slice(v);
    }
}

enum DecodedCol {
    Dense {
        buf: Vec<u8>,
        ranges: Vec<(u32, u32)>,
        cursor: usize,
    },
    Const {
        val: Vec<u8>,
        rem: usize,
    },
    Rle {
        buf: Vec<u8>,
        runs: Vec<(u32, u32, usize)>,
        run_idx: usize,
        run_rem: usize,
    },
}

impl DecodedCol {
    #[inline]
    fn next_val(&mut self) -> Result<&[u8]> {
        match self {
            DecodedCol::Dense {
                buf,
                ranges,
                cursor,
            } => {
                let &(s, e) = ranges
                    .get(*cursor)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd column cursor underflow".into()))?;
                *cursor += 1;
                buf.get(s as usize..e as usize)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd column range out of bounds".into()))
            }
            DecodedCol::Const { val, rem } => {
                if *rem == 0 {
                    return Err(TfsError::InvalidFormat("jshd const column cursor underflow".into()));
                }
                *rem -= 1;
                Ok(val.as_slice())
            }
            DecodedCol::Rle {
                buf,
                runs,
                run_idx,
                run_rem,
            } => {
                while *run_rem == 0 {
                    if *run_idx >= runs.len() {
                        return Err(TfsError::InvalidFormat(
                            "jshd rle column cursor underflow".into(),
                        ));
                    }
                    let count = runs[*run_idx].2;
                    if count > 0 {
                        *run_rem = count;
                        break;
                    }
                    *run_idx += 1;
                }
                let (s, e, _) = runs[*run_idx];
                *run_rem -= 1;
                if *run_rem == 0 {
                    *run_idx += 1;
                }
                buf.get(s as usize..e as usize)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd rle range out of bounds".into()))
            }
        }
    }
}

fn decode_jshd_column(
    buf: &[u8],
    pos: &mut usize,
    rem_rows: &mut usize,
    rem_bytes: &mut usize,
) -> Result<DecodedCol> {
    let cap = (*rem_bytes).min(MAX_COL_DATA_BYTES);
    let row_cap = (*rem_rows).min(MAX_COL_ROWS);
    let &tag = buf
        .get(*pos)
        .ok_or_else(|| TfsError::InvalidFormat("truncated jshd column tag".into()))?;
    *pos += 1;
    let mut out_buf = Vec::new();
    let mut ranges: Vec<(u32, u32)> = Vec::new();

    match tag {
        COL_EMPTY => {
            return Ok(DecodedCol::Dense {
                buf: out_buf,
                ranges,
                cursor: 0,
            });
        }
        COL_CONST => {
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap {
                return Err(TfsError::InvalidFormat(
                    "jshd const col exceeds row budget".into(),
                ));
            }
            let val = read_bytes_lp(buf, pos)?;
            if val.len() > cap {
                return Err(TfsError::InvalidFormat("jshd const col exceeds size limit".into()));
            }
            let mat_bytes = n
                .checked_mul(val.len().max(1))
                .ok_or_else(|| TfsError::InvalidFormat("jshd const col size overflow".into()))?;
            if mat_bytes > cap {
                return Err(TfsError::InvalidFormat(
                    "jshd const col materialized size exceeds budget".into(),
                ));
            }
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(mat_bytes);
            return Ok(DecodedCol::Const {
                val: val.to_vec(),
                rem: n,
            });
        }
        COL_RAW_SPLIT => {
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap || n > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("jshd raw_split count invalid".into()));
            }
            let mut lens = try_alloc_vec(n, "jshd raw_split lens")?;
            let mut total = 0usize;
            for _ in 0..n {
                let l = read_varint_usize(buf, pos)?;
                total = total
                    .checked_add(l)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd raw_split len overflow".into()))?;
                lens.push(l);
            }
            if total > cap {
                return Err(TfsError::InvalidFormat("jshd raw_split exceeds size limit".into()));
            }
            let (sl, next) = checked_slice(buf, *pos, total, "truncated jshd raw_split payload")?;
            out_buf.extend_from_slice(sl);
            *pos = next;
            ranges = try_alloc_vec(n, "jshd raw_split ranges")?;
            let mut cur = 0u32;
            for l in lens {
                let l_u32 = u32::try_from(l)
                    .map_err(|_| TfsError::InvalidFormat("jshd raw_split cell exceeds u32".into()))?;
                let end = cur
                    .checked_add(l_u32)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd raw_split offset overflow".into()))?;
                ranges.push((cur, end));
                cur = end;
            }
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(total);
        }
        COL_RAW_DELIM => {
            let &sentinel = buf
                .get(*pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated jshd raw_delim sentinel".into()))?;
            *pos += 1;
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap || n > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("jshd raw_delim count invalid".into()));
            }
            ranges = try_alloc_vec(n, "jshd raw_delim ranges")?;
            let start_pos = *pos;
            let mut p = start_pos;
            let mut mat_bytes = 0usize;
            for _ in 0..n {
                let item_start = p - start_pos;
                let rel = memchr::memchr(sentinel, &buf[p..])
                    .ok_or_else(|| TfsError::InvalidFormat("truncated jshd raw_delim items".into()))?;
                p += rel;
                let item_end = p - start_pos;
                mat_bytes = mat_bytes.saturating_add(item_end - item_start);
                if mat_bytes > cap {
                    return Err(TfsError::InvalidFormat("jshd raw_delim exceeds size limit".into()));
                }
                let s_u32 = u32::try_from(item_start)
                    .map_err(|_| TfsError::InvalidFormat("jshd raw_delim start exceeds u32".into()))?;
                let e_u32 = u32::try_from(item_end)
                    .map_err(|_| TfsError::InvalidFormat("jshd raw_delim end exceeds u32".into()))?;
                ranges.push((s_u32, e_u32));
                p += 1;
            }
            out_buf.extend_from_slice(&buf[start_pos..p]);
            *pos = p;
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(mat_bytes);
        }
        COL_RLE => {
            let n_runs = read_varint_usize(buf, pos)?;
            if n_runs > row_cap || n_runs > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("jshd rle run count invalid".into()));
            }
            let mut run_lens = try_alloc_vec(n_runs, "jshd rle run_lens")?;
            let mut total_rows = 0usize;
            for _ in 0..n_runs {
                let rl = read_varint_usize(buf, pos)?;
                total_rows = total_rows
                    .checked_add(rl)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd rle row overflow".into()))?;
                if total_rows > row_cap {
                    return Err(TfsError::InvalidFormat("jshd rle rows exceed budget".into()));
                }
                run_lens.push(rl);
            }
            let mut runs: Vec<(u32, u32, usize)> = try_alloc_vec(n_runs, "jshd rle runs")?;
            let mut mat_bytes = 0usize;
            for rl in run_lens {
                let v = read_bytes_lp(buf, pos)?;
                check_out_cap(out_buf.len(), v.len(), cap)?;
                let run_bytes = rl
                    .checked_mul(v.len().max(1))
                    .ok_or_else(|| TfsError::InvalidFormat("jshd rle size overflow".into()))?;
                mat_bytes = mat_bytes
                    .checked_add(run_bytes)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd rle size overflow".into()))?;
                if mat_bytes > cap {
                    return Err(TfsError::InvalidFormat(
                        "jshd rle materialized size exceeds budget".into(),
                    ));
                }
                let s = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd rle offset exceeds u32".into()))?;
                out_buf.extend_from_slice(v);
                let e = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd rle offset exceeds u32".into()))?;
                runs.push((s, e, rl));
            }
            *rem_rows = rem_rows.saturating_sub(total_rows);
            *rem_bytes = rem_bytes.saturating_sub(mat_bytes);
            return Ok(DecodedCol::Rle {
                buf: out_buf,
                runs,
                run_idx: 0,
                run_rem: 0,
            });
        }
        COL_INT_DELTA | COL_INT_RAW => {
            let is_delta = tag == COL_INT_DELTA;
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap || n > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("jshd int count invalid".into()));
            }
            ranges = try_alloc_vec(n, "jshd int ranges")?;
            out_buf.reserve(n.min(65_536).saturating_mul(8).min(cap));
            let mut prev = 0i64;
            for i in 0..n {
                let raw = zigzag_decode(read_varint(buf, pos)?);
                let v = if is_delta && i > 0 {
                    prev.wrapping_add(raw)
                } else {
                    raw
                };
                prev = v;
                let s = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd int offset exceeds u32".into()))?;
                let _ = write!(&mut out_buf, "{v}");
                if out_buf.len() > cap {
                    return Err(TfsError::InvalidFormat("jshd int col exceeds size limit".into()));
                }
                let e = out_buf.len() as u32;
                ranges.push((s, e));
            }
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(out_buf.len());
        }
        COL_FIXED_DEC_DELTA | COL_FIXED_DEC_RAW => {
            let is_delta = tag == COL_FIXED_DEC_DELTA;
            let &scale = buf
                .get(*pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated jshd dec scale".into()))?;
            *pos += 1;
            if scale == 0 || scale > 9 {
                return Err(TfsError::InvalidFormat(format!(
                    "invalid jshd fixed decimal scale {scale}"
                )));
            }
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap || n > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("jshd fixed dec count invalid".into()));
            }
            ranges = try_alloc_vec(n, "jshd dec ranges")?;
            out_buf.reserve(n.min(65_536).saturating_mul(10).min(cap));
            let mut prev = 0i64;
            for i in 0..n {
                let raw = zigzag_decode(read_varint(buf, pos)?);
                let v = if is_delta && i > 0 {
                    prev.wrapping_add(raw)
                } else {
                    raw
                };
                prev = v;
                let s = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd dec offset exceeds u32".into()))?;
                format_canonical_fixed_dec(v, scale, &mut out_buf);
                if out_buf.len() > cap {
                    return Err(TfsError::InvalidFormat("jshd dec col exceeds size limit".into()));
                }
                let e = out_buf.len() as u32;
                ranges.push((s, e));
            }
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(out_buf.len());
        }
        COL_DICT => {
            let &dlen_u8 = buf
                .get(*pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated jshd dict len".into()))?;
            *pos += 1;
            let dlen = dlen_u8 as usize;
            let mut dict_ranges = try_alloc_vec(dlen, "jshd dict ranges")?;
            for _ in 0..dlen {
                let v = read_bytes_lp(buf, pos)?;
                check_out_cap(out_buf.len(), v.len(), cap)?;
                let s = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd dict offset exceeds u32".into()))?;
                out_buf.extend_from_slice(v);
                let e = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd dict offset exceeds u32".into()))?;
                dict_ranges.push((s, e));
            }
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap {
                return Err(TfsError::InvalidFormat("jshd dict rows exceed budget".into()));
            }
            let (ids, next) = checked_slice(buf, *pos, n, "truncated jshd dict ids")?;
            ranges = try_alloc_vec(n, "jshd dict row ranges")?;
            let mut mat_bytes = 0usize;
            for &id in ids {
                let r = dict_ranges
                    .get(id as usize)
                    .copied()
                    .ok_or_else(|| TfsError::InvalidFormat("jshd dict id out of bounds".into()))?;
                mat_bytes = mat_bytes.saturating_add(((r.1 - r.0) as usize).max(1));
                if mat_bytes > cap {
                    return Err(TfsError::InvalidFormat(
                        "jshd dict materialized size exceeds budget".into(),
                    ));
                }
                ranges.push(r);
            }
            *pos = next;
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(mat_bytes);
        }
        COL_FRONT_CODE => {
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap || n > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("jshd frontcode count invalid".into()));
            }
            let &submode = buf
                .get(*pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated jshd fc submode".into()))?;
            *pos += 1;
            let (const_len, sentinel) = match submode {
                1 => (read_varint_usize(buf, pos)?, 0u8),
                2 => {
                    let &s = buf
                        .get(*pos)
                        .ok_or_else(|| TfsError::InvalidFormat("truncated jshd fc sentinel".into()))?;
                    *pos += 1;
                    (0usize, s)
                }
                0 => (0usize, 0u8),
                other => {
                    return Err(TfsError::InvalidFormat(format!(
                        "unknown jshd fc submode {other}"
                    )));
                }
            };
            let (lcps, next) = checked_slice(buf, *pos, n, "truncated jshd fc lcps")?;
            *pos = next;

            let mut suf_lens: Vec<usize> = Vec::new();
            if submode == 0 {
                if n > buf.len().saturating_sub(*pos) {
                    return Err(TfsError::InvalidFormat("truncated jshd fc slens".into()));
                }
                suf_lens = try_alloc_vec(n, "jshd fc suf_lens")?;
                for _ in 0..n {
                    suf_lens.push(read_varint_usize(buf, pos)?);
                }
            }

            ranges = try_alloc_vec(n, "jshd fc ranges")?;
            let mut prev_range: (u32, u32) = (0, 0);
            for (i, &lcp_u8) in lcps.iter().enumerate() {
                let lcp = lcp_u8 as usize;
                let suf: &[u8] = match submode {
                    1 => {
                        if lcp > const_len {
                            return Err(TfsError::InvalidFormat("jshd fc lcp > const_len".into()));
                        }
                        let sl = const_len - lcp;
                        let (s, next_p) =
                            checked_slice(buf, *pos, sl, "truncated jshd fc const suf")?;
                        *pos = next_p;
                        s
                    }
                    2 => {
                        let start = *pos;
                        let rel = memchr::memchr(sentinel, &buf[start..]).ok_or_else(|| {
                            TfsError::InvalidFormat("truncated jshd fc delim suf".into())
                        })?;
                        *pos = start + rel + 1;
                        &buf[start..start + rel]
                    }
                    _ => {
                        let sl = suf_lens[i];
                        let (s, next_p) =
                            checked_slice(buf, *pos, sl, "truncated jshd fc split suf")?;
                        *pos = next_p;
                        s
                    }
                };
                let add_len = lcp
                    .checked_add(suf.len())
                    .ok_or_else(|| TfsError::InvalidFormat("jshd fc row len overflow".into()))?;
                check_out_cap(out_buf.len(), add_len, cap)?;
                let s_start = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd fc offset exceeds u32".into()))?;
                if lcp > 0 {
                    let ps = prev_range.0 as usize;
                    let pe = prev_range.1 as usize;
                    if lcp > pe - ps {
                        return Err(TfsError::InvalidFormat("jshd fc lcp > prev".into()));
                    }
                    out_buf.extend_from_within(ps..ps + lcp);
                }
                out_buf.extend_from_slice(suf);
                let s_end = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd fc offset exceeds u32".into()))?;
                prev_range = (s_start, s_end);
                ranges.push(prev_range);
            }
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(out_buf.len());
        }
        COL_HEX_BINARY => {
            if *pos + 2 > buf.len() {
                return Err(TfsError::InvalidFormat("truncated jshd hex hdr".into()));
            }
            let flags = buf[*pos];
            if (flags & !0x03) != 0 {
                return Err(TfsError::InvalidFormat(format!(
                    "unknown jshd hex flags {flags:#x}"
                )));
            }
            let byte_len = buf[*pos + 1] as usize;
            *pos += 2;
            let is_uuid = (flags & 1) != 0;
            let uppercase = (flags & 2) != 0;
            if is_uuid && byte_len != 16 {
                return Err(TfsError::InvalidFormat("invalid jshd uuid byte_len".into()));
            }
            if byte_len == 0 || byte_len > 64 {
                return Err(TfsError::InvalidFormat("invalid jshd hex byte_len".into()));
            }
            let n = read_varint_usize(buf, pos)?;
            if n > row_cap {
                return Err(TfsError::InvalidFormat("jshd hex row count exceeds budget".into()));
            }
            let n_out = read_varint_usize(buf, pos)?;
            if n_out > n || n_out > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("invalid jshd hex outlier count".into()));
            }
            let mut out_map: Vec<(usize, &[u8])> = try_alloc_vec(n_out, "jshd hex outliers")?;
            let mut acc = 0usize;
            for oi in 0..n_out {
                let d = read_varint_usize(buf, pos)?;
                if oi > 0 && d == 0 {
                    return Err(TfsError::InvalidFormat("duplicate jshd hex outlier idx".into()));
                }
                acc = acc
                    .checked_add(d)
                    .ok_or_else(|| TfsError::InvalidFormat("jshd hex outlier idx overflow".into()))?;
                if acc >= n {
                    return Err(TfsError::InvalidFormat("jshd hex outlier idx out of bounds".into()));
                }
                let v = read_bytes_lp(buf, pos)?;
                out_map.push((acc, v));
            }
            let normal_rows = n - n_out;
            let bin_bytes = normal_rows
                .checked_mul(byte_len)
                .ok_or_else(|| TfsError::InvalidFormat("jshd hex bin overflow".into()))?;
            let (bin, next) = checked_slice(buf, *pos, bin_bytes, "truncated jshd hex bin")?;
            *pos = next;

            ranges = try_alloc_vec(n, "jshd hex ranges")?;
            out_buf.reserve(n.min(65_536).saturating_mul(byte_len * 2 + 4).min(cap));
            let mut oc = 0usize;
            let mut bc = 0usize;
            for i in 0..n {
                let s = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd hex offset exceeds u32".into()))?;
                if oc < out_map.len() && out_map[oc].0 == i {
                    check_out_cap(out_buf.len(), out_map[oc].1.len(), cap)?;
                    out_buf.extend_from_slice(out_map[oc].1);
                    oc += 1;
                } else {
                    let add_len = if is_uuid { 36 } else { byte_len * 2 };
                    check_out_cap(out_buf.len(), add_len, cap)?;
                    let slice_b = &bin[bc..bc + byte_len];
                    bc += byte_len;
                    if is_uuid {
                        for (bi, &b) in slice_b.iter().enumerate() {
                            if matches!(bi, 4 | 6 | 8 | 10) {
                                out_buf.push(b'-');
                            }
                            out_buf.push(nibble_to_hex(b >> 4, uppercase));
                            out_buf.push(nibble_to_hex(b & 0x0f, uppercase));
                        }
                    } else {
                        for &b in slice_b {
                            out_buf.push(nibble_to_hex(b >> 4, uppercase));
                            out_buf.push(nibble_to_hex(b & 0x0f, uppercase));
                        }
                    }
                }
                let e = u32::try_from(out_buf.len())
                    .map_err(|_| TfsError::InvalidFormat("jshd hex offset exceeds u32".into()))?;
                ranges.push((s, e));
            }
            *rem_rows = rem_rows.saturating_sub(n);
            *rem_bytes = rem_bytes.saturating_sub(out_buf.len());
        }
        other => {
            return Err(TfsError::InvalidFormat(format!(
                "unknown jshd internal col tag {other}"
            )));
        }
    }

    Ok(DecodedCol::Dense {
        buf: out_buf,
        ranges,
        cursor: 0,
    })
}

// ============================================================================
// Unified Shape-Collapsed & Suffix-Key Tree Encoder / Decoder (`ENVELOPE_JSHD`)
// ============================================================================

type ShapeSig<'a> = Vec<(&'a [u8], u8)>;

fn encode_jshd_payload(doc: &ParsedJson, out: &mut Vec<u8>) {
    out.push(ENVELOPE_JSHD);

    // 1. Formatting section
    doc.ws.serialize(out);

    // 2. Discover Object Shapes (count >= MIN_SHAPE_COUNT, len in 1..=MAX_SHAPE_FIELDS)
    let mut shape_counts: HashMap<ShapeSig<'_>, usize> = HashMap::new();
    for node in &doc.nodes {
        if let Node::Obj { start, len } = *node {
            let l = len as usize;
            if (1..=MAX_SHAPE_FIELDS).contains(&l) {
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
    hot_shapes_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hot_shapes_vec.truncate(MAX_SHAPES);

    let mut shape_map: HashMap<ShapeSig<'_>, usize> =
        HashMap::with_capacity(hot_shapes_vec.len() * 2);
    for (sid, (sig, _)) in hot_shapes_vec.iter().enumerate() {
        shape_map.insert(sig.clone(), sid);
    }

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

    // 3. Count scalar leaf occurrences by (ctx_key, flags)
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

    struct EmitCtx<'a, 'b> {
        doc: &'b ParsedJson<'a>,
        shape_map: &'b HashMap<ShapeSig<'a>, usize>,
        col_lookup: &'b HashMap<(&'a [u8], u8), usize>,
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
    write_varint(shape_keys.len() as u64, out);
    for &k in &shape_keys {
        write_bytes_lp(k, out);
    }
    write_varint(hot_shapes_vec.len() as u64, out);
    for (sig, _) in &hot_shapes_vec {
        write_varint(sig.len() as u64, out);
        for &(k, tag) in sig {
            write_varint(shape_key_map[k] as u64, out);
            out.push(tag);
        }
    }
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

    // 7. Dynamic-Key Columns
    let active_key_depths = dyn_keys
        .iter()
        .rposition(|v| !v.is_empty())
        .map(|i| i + 1)
        .unwrap_or(0);
    write_varint(active_key_depths as u64, out);
    for col in &dyn_keys[..active_key_depths] {
        encode_jshd_column(col, out);
    }

    // 8. Scalar Columns (FALLBACK_STR, FALLBACK_NUM, dedicated_cols...)
    for col in &scalar_cols {
        encode_jshd_column(col, out);
    }
}

/// Encode a single-document RFC 8259 JSON payload into a `TransformKind::JsonTree` (`JSHD`) stream.
pub fn encode_json_tree(data: &[u8], _mode: RoundtripMode) -> Result<Option<EncodedTransform>> {
    let Some(doc) = parse_json(data) else {
        return Ok(None);
    };
    let mut payload = Vec::with_capacity(data.len() / 2 + 64);
    encode_jshd_payload(&doc, &mut payload);
    Ok(Some(EncodedTransform {
        kind: TransformKind::JsonTree,
        meta_cbor: Vec::new(),
        streams: vec![("jshd".to_string(), payload)],
    }))
}

/// Decode a `TransformKind::JsonTree` (`JSHD`) stream back to exact original JSON bytes.
pub fn decode_json_tree(buf: &[u8]) -> Result<Vec<u8>> {
    decode_json_tree_bounded(buf, MAX_COL_DATA_BYTES)
}

/// Decode a `TransformKind::JsonTree` (`JSHD`) stream with a hard output byte cap against crafted bombs.
pub fn decode_json_tree_bounded(buf: &[u8], max_out_bytes: usize) -> Result<Vec<u8>> {
    let max_out = max_out_bytes.min(MAX_COL_DATA_BYTES);
    if buf.first() != Some(&ENVELOPE_JSHD) {
        return Err(TfsError::InvalidFormat("bad jshd envelope magic".into()));
    }
    let mut pos = 1usize;
    let ws = WsEmitter::deserialize(buf, &mut pos)?;

    // 1. Schema Header
    let n_skeys = read_varint_usize(buf, &mut pos)?;
    if n_skeys > MAX_COL_ROWS || n_skeys > buf.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("invalid jshd shape_keys count".into()));
    }
    let mut shape_keys: Vec<&[u8]> = try_alloc_vec(n_skeys, "jshd shape_keys")?;
    for _ in 0..n_skeys {
        shape_keys.push(read_bytes_lp(buf, &mut pos)?);
    }

    let n_shapes = read_varint_usize(buf, &mut pos)?;
    if n_shapes > MAX_SHAPES || n_shapes > buf.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("invalid jshd shapes count".into()));
    }
    let mut shapes: Vec<Vec<(&[u8], u8)>> = try_alloc_vec(n_shapes, "jshd shapes")?;
    for _ in 0..n_shapes {
        let flen = read_varint_usize(buf, &mut pos)?;
        if flen > MAX_SHAPE_FIELDS || flen > buf.len().saturating_sub(pos) {
            return Err(TfsError::InvalidFormat("invalid jshd shape field count".into()));
        }
        let mut fields = try_alloc_vec(flen, "jshd shape fields")?;
        for _ in 0..flen {
            let kid = read_varint_usize(buf, &mut pos)?;
            if kid >= n_skeys {
                return Err(TfsError::InvalidFormat("jshd shape key out of bounds".into()));
            }
            let &tag = buf
                .get(pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated jshd shape tag".into()))?;
            pos += 1;
            fields.push((shape_keys[kid], tag));
        }
        shapes.push(fields);
    }

    let n_dcols = read_varint_usize(buf, &mut pos)?;
    if n_dcols > MAX_DEDICATED_COLS || n_dcols > buf.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("invalid jshd dedicated_cols count".into()));
    }
    let mut col_lookup: HashMap<(&[u8], u8), usize> = HashMap::with_capacity(n_dcols * 2);
    for idx in 0..n_dcols {
        let k = read_bytes_lp(buf, &mut pos)?;
        let &fl = buf
            .get(pos)
            .ok_or_else(|| TfsError::InvalidFormat("truncated jshd col flag".into()))?;
        pos += 1;
        col_lookup.insert((k, fl), 2 + idx);
    }

    // 2. Structural Streams
    let op_stream = read_bytes_lp(buf, &mut pos)?;
    let n_ext = read_varint_usize(buf, &mut pos)?;
    if n_ext > MAX_COL_ROWS || n_ext > buf.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("invalid jshd ext_shape_ids count".into()));
    }
    let mut ext_shape_ids = try_alloc_vec(n_ext, "jshd ext_shape_ids")?;
    for _ in 0..n_ext {
        ext_shape_ids.push(read_varint_usize(buf, &mut pos)?);
    }
    let n_al = read_varint_usize(buf, &mut pos)?;
    if n_al > MAX_COL_ROWS || n_al > buf.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("invalid jshd arr_lens count".into()));
    }
    let mut arr_lens = try_alloc_vec(n_al, "jshd arr_lens")?;
    for _ in 0..n_al {
        arr_lens.push(read_varint_usize(buf, &mut pos)?);
    }
    let n_dl = read_varint_usize(buf, &mut pos)?;
    if n_dl > MAX_COL_ROWS || n_dl > buf.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("invalid jshd dyn_obj_lens count".into()));
    }
    let mut dyn_obj_lens = try_alloc_vec(n_dl, "jshd dyn_obj_lens")?;
    for _ in 0..n_dl {
        dyn_obj_lens.push(read_varint_usize(buf, &mut pos)?);
    }

    // 3. Dynamic-Key Columns & 4. Scalar Columns share one total row/byte budget bounded by max_out.
    let mut rem_rows = max_out;
    let mut rem_bytes = max_out;
    let active_key_depths = read_varint_usize(buf, &mut pos)?;
    if active_key_depths > MAX_KEY_DEPTH + 1 {
        return Err(TfsError::InvalidFormat("invalid jshd key depths".into()));
    }
    let mut dyn_keys: Vec<DecodedCol> = try_alloc_vec(active_key_depths, "jshd dyn_keys")?;
    for _ in 0..active_key_depths {
        dyn_keys.push(decode_jshd_column(buf, &mut pos, &mut rem_rows, &mut rem_bytes)?);
    }

    // 4. Scalar Columns
    let total_scalar_cols = 2 + n_dcols;
    let mut scalar_cols: Vec<DecodedCol> = try_alloc_vec(total_scalar_cols, "jshd scalar_cols")?;
    for _ in 0..total_scalar_cols {
        scalar_cols.push(decode_jshd_column(buf, &mut pos, &mut rem_rows, &mut rem_bytes)?);
    }
    if pos != buf.len() {
        return Err(TfsError::InvalidFormat(
            "trailing unconsumed bytes in jshd payload".into(),
        ));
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
        max_out: usize,
    }

    impl<'a> DecCtx<'a> {
        #[inline]
        fn push_byte(&mut self, b: u8) -> Result<()> {
            check_out_cap(self.out.len(), 1, self.max_out)?;
            self.out.push(b);
            Ok(())
        }

        #[inline]
        fn push_slice(&mut self, s: &[u8]) -> Result<()> {
            check_out_cap(self.out.len(), s.len(), self.max_out)?;
            self.out.extend_from_slice(s);
            Ok(())
        }

        #[inline]
        fn emit_scalar(&mut self, ctx_key: &[u8], in_arr: bool, is_num: bool) -> Result<()> {
            let fl = (in_arr as u8) | ((is_num as u8) << 1);
            let cid = self
                .col_lookup
                .get(&(ctx_key, fl))
                .copied()
                .unwrap_or(if is_num { 1 } else { 0 });
            let val = self.scalar_cols[cid].next_val()?;
            let add = val.len() + if is_num { 0 } else { 2 };
            check_out_cap(self.out.len(), add, self.max_out)?;
            if !is_num {
                self.out.push(b'"');
                self.out.extend_from_slice(val);
                self.out.push(b'"');
            } else {
                self.out.extend_from_slice(val);
            }
            Ok(())
        }

        fn decode_node(&mut self, depth: usize, ctx_key: &[u8], in_arr: bool) -> Result<()> {
            if depth > MAX_DEPTH || self.op_pos >= self.op_stream.len() {
                return Err(TfsError::InvalidFormat("jshd op underflow or max depth".into()));
            }
            let op = self.op_stream[self.op_pos];
            self.op_pos += 1;
            match op {
                OP_NULL => self.push_slice(b"null")?,
                OP_FALSE => self.push_slice(b"false")?,
                OP_TRUE => self.push_slice(b"true")?,
                OP_NUM => self.emit_scalar(ctx_key, in_arr, true)?,
                OP_STR => self.emit_scalar(ctx_key, in_arr, false)?,
                OP_EMPTY_ARR => {
                    self.push_byte(b'[')?;
                    self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                    self.push_byte(b']')?;
                }
                OP_ARR_STR | OP_ARR_NUM => {
                    let is_num = op == OP_ARR_NUM;
                    let &len = self.arr_lens.get(self.al_pos).ok_or_else(|| {
                        TfsError::InvalidFormat("jshd arr_lens underflow".into())
                    })?;
                    self.al_pos += 1;
                    self.push_byte(b'[')?;
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                    for i in 0..len {
                        self.emit_scalar(ctx_key, true, is_num)?;
                        if i + 1 < len {
                            self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                            self.push_byte(b',')?;
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out, self.max_out)?;
                    self.push_byte(b']')?;
                }
                OP_ARR_MIXED => {
                    let &len = self.arr_lens.get(self.al_pos).ok_or_else(|| {
                        TfsError::InvalidFormat("jshd arr_lens underflow".into())
                    })?;
                    self.al_pos += 1;
                    self.push_byte(b'[')?;
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                    for i in 0..len {
                        self.decode_node(depth + 1, ctx_key, true)?;
                        if i + 1 < len {
                            self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                            self.push_byte(b',')?;
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out, self.max_out)?;
                    self.push_byte(b']')?;
                }
                OP_EMPTY_OBJ => {
                    self.push_byte(b'{')?;
                    self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                    self.push_byte(b'}')?;
                }
                OP_DYN_OBJ => {
                    let &len = self.dyn_obj_lens.get(self.dl_pos).ok_or_else(|| {
                        TfsError::InvalidFormat("jshd dyn_obj_lens underflow".into())
                    })?;
                    self.dl_pos += 1;
                    let kb = depth.min(MAX_KEY_DEPTH);
                    if kb >= self.dyn_keys.len() {
                        return Err(TfsError::InvalidFormat("jshd dyn_keys depth out of bounds".into()));
                    }
                    self.push_byte(b'{')?;
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                    for i in 0..len {
                        let k_owned = self.dyn_keys[kb].next_val()?.to_vec();
                        check_out_cap(self.out.len(), k_owned.len() + 3, self.max_out)?;
                        self.out.push(b'"');
                        self.out.extend_from_slice(&k_owned);
                        self.out.push(b'"');
                        self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                        self.push_byte(b':')?;
                        self.ws.emit(WsSlot::AfterColon, &mut self.out, self.max_out)?;

                        self.decode_node(depth + 1, &k_owned, false)?;
                        if i + 1 < len {
                            self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                            self.push_byte(b',')?;
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out, self.max_out)?;
                    self.push_byte(b'}')?;
                }
                OP_SHAPE_EXT | OP_SHAPE_BASE..=255 => {
                    let sid = if op == OP_SHAPE_EXT {
                        let &s = self.ext_shape_ids.get(self.ext_pos).ok_or_else(|| {
                            TfsError::InvalidFormat("jshd ext_shape underflow".into())
                        })?;
                        self.ext_pos += 1;
                        s
                    } else {
                        (op - OP_SHAPE_BASE) as usize
                    };
                    if sid >= self.shapes.len() {
                        return Err(TfsError::InvalidFormat("jshd shape id out of bounds".into()));
                    }
                    let flen = self.shapes[sid].len();
                    self.push_byte(b'{')?;
                    self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                    for i in 0..flen {
                        let (k, ctag) = self.shapes[sid][i];
                        check_out_cap(self.out.len(), k.len() + 3, self.max_out)?;
                        self.out.push(b'"');
                        self.out.extend_from_slice(k);
                        self.out.push(b'"');
                        self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                        self.push_byte(b':')?;
                        self.ws.emit(WsSlot::AfterColon, &mut self.out, self.max_out)?;
                        match ctag {
                            CTAG_NULL => self.push_slice(b"null")?,
                            CTAG_FALSE => self.push_slice(b"false")?,
                            CTAG_TRUE => self.push_slice(b"true")?,
                            CTAG_NUM => self.emit_scalar(k, false, true)?,
                            CTAG_STR => self.emit_scalar(k, false, false)?,
                            CTAG_ARR | CTAG_OBJ => self.decode_node(depth + 1, k, false)?,
                            other => {
                                return Err(TfsError::InvalidFormat(format!(
                                    "unknown jshd shape child tag {other}"
                                )));
                            }
                        }
                        if i + 1 < flen {
                            self.ws.emit(WsSlot::Empty, &mut self.out, self.max_out)?;
                            self.push_byte(b',')?;
                            self.ws.emit(WsSlot::Indent(depth + 1), &mut self.out, self.max_out)?;
                        }
                    }
                    self.ws.emit(WsSlot::Indent(depth), &mut self.out, self.max_out)?;
                    self.push_byte(b'}')?;
                }
                other => {
                    return Err(TfsError::InvalidFormat(format!("unknown jshd opcode {other}")));
                }
            }
            Ok(())
        }
    }

    let est_cap = buf.len().saturating_mul(3).min(max_out).min(4 * 1024 * 1024);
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
        out: Vec::with_capacity(est_cap),
        max_out,
    };
    dctx.ws.emit(WsSlot::Empty, &mut dctx.out, dctx.max_out)?;
    dctx.decode_node(0, b"", false)?;
    dctx.ws.emit(WsSlot::Trailing, &mut dctx.out, dctx.max_out)?;
    if dctx.op_pos != dctx.op_stream.len() {
        return Err(TfsError::InvalidFormat(
            "trailing unconsumed opcodes in jshd payload".into(),
        ));
    }
    Ok(dctx.out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_jshd_roundtrip(input: &[u8]) {
        let enc = encode_json_tree(input, RoundtripMode::Strict)
            .unwrap()
            .expect("valid JSON should encode");
        assert_eq!(enc.kind, TransformKind::JsonTree);
        assert_eq!(enc.streams.len(), 1);
        let dec = decode_json_tree(&enc.streams[0].1).unwrap();
        assert_eq!(dec, input, "byte-exact JSON roundtrip mismatch");
    }

    #[test]
    fn roundtrip_pretty_minified_unicode_and_edge_cases() {
        // Pretty-printed array of records with Unicode escapes, CRLF, and typed arrays
        let mut pretty = String::from("{\r\n  \"items\": [\r\n");
        for i in 0..40 {
            if i > 0 {
                pretty.push_str(",\r\n");
            }
            pretty.push_str(&format!(
                "    {{\r\n      \"code\": \"{:03}\",\r\n      \"name\": \"caf\\u00e9 \\\"{i}\\\"\",\r\n      \"tags\": [\"alpha\", \"beta\"],\r\n      \"score\": {}.{},\r\n      \"active\": {}\r\n    }}",
                i,
                10 + i,
                i % 10,
                if i % 2 == 0 { "true" } else { "false" }
            ));
        }
        pretty.push_str("\r\n  ],\r\n  \"empty_obj\": {},\r\n  \"empty_arr\": []\r\n}\r\n");
        assert_jshd_roundtrip(pretty.as_bytes());

        // Minified dynamic-key map (VSCode telemetry / GPU matrix style)
        let mut mini = String::from("{");
        for i in 0..50 {
            if i > 0 {
                mini.push(',');
            }
            mini.push_str(&format!(
                "\"ext.metric.{i:04}\":{{\"comment\":\"Tracks latency for op {i}\",\"classification\":\"SystemMetaData\",\"features\":[\"f1\",\"f2\",\"f3\"],\"counts\":[1,2,3],\"nullable\":null}}"
            ));
        }
        mini.push('}');
        assert_jshd_roundtrip(mini.as_bytes());

        // Trivial edge cases
        assert_jshd_roundtrip(b"{}");
        assert_jshd_roundtrip(b"[]");

        // JSONL (multiple top-level documents) MUST return Ok(None)
        let jsonl = b"{\"a\":1}\n{\"a\":2}\n";
        assert!(encode_json_tree(jsonl, RoundtripMode::Strict).unwrap().is_none());
    }

    #[test]
    fn malformed_and_truncated_jshd_never_panics() {
        let valid = encode_json_tree(
            br#"{"items":[{"a":1,"b":"hello"},{"a":2,"b":"world"},{"a":3,"b":"foo"},{"a":4,"b":"bar"}]}"#,
            RoundtripMode::Strict,
        )
        .unwrap()
        .unwrap();
        let payload = &valid.streams[0].1;
        // Every prefix truncation must return Err cleanly (zero panics!)
        for cut in 0..payload.len() {
            assert!(
                decode_json_tree_bounded(&payload[..cut], 1024 * 1024).is_err(),
                "expected Err on truncated prefix len {cut}"
            );
        }
        // Output byte cap enforcement
        assert!(decode_json_tree_bounded(payload, 10).is_err());

        // Crafted amplification header (claims 10M ws exceptions in 12-byte buffer)
        let bomb = [ENVELOPE_JSHD, 0, 0, 0x80, 0x80, 0x80, 0x80, 0x01];
        assert!(decode_json_tree_bounded(&bomb, 64 * 1024).is_err());
    }
}

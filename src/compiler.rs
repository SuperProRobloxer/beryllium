use std::{fmt::Write as _, time::Instant};

use full_moon::LuaVersion;
use mlua::chunk::Compiler;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::error::BerylliumError;

const AUTO_ZSTD_THRESHOLD_BYTES: usize = 64 * 1024;
const RAW_BYPASS_THRESHOLD_BYTES: usize = 48;
const PARALLEL_SCAN_THRESHOLD_BYTES: usize = 512 * 1024;
const FULL_MOON_VALIDATE_CAP_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportCodec {
    Auto,
    Lz4,
    Zstd(i32),
}

impl TransportCodec {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (LZ4 ≤64K / Zstd >64K)",
            Self::Lz4 => "LZ4 (Ultra-Low Latency)",
            Self::Zstd(_) => "Zstd (Max Ratio)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveCodec {
    Raw,
    Lz4,
    Zstd,
}

impl ActiveCodec {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Raw => "RAW",
            Self::Lz4 => "LZ4",
            Self::Zstd => "ZSTD",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressedPayload {
    pub codec: ActiveCodec,
    pub raw_len: usize,
    pub bytes: Vec<u8>,
    pub sha256_prefix: [u8; 4],
}

impl CompressedPayload {
    pub fn compress(raw: &[u8], requested: TransportCodec) -> Result<Self, BerylliumError> {
        let digest = Sha256::digest(raw);
        let sha256_prefix = [digest[0], digest[1], digest[2], digest[3]];

        if raw.len() < RAW_BYPASS_THRESHOLD_BYTES {
            return Ok(Self {
                codec: ActiveCodec::Raw,
                raw_len: raw.len(),
                bytes: raw.to_vec(),
                sha256_prefix,
            });
        }

        let chosen = match requested {
            TransportCodec::Auto => {
                if raw.len() > AUTO_ZSTD_THRESHOLD_BYTES {
                    TransportCodec::Zstd(3)
                } else {
                    TransportCodec::Lz4
                }
            }
            other => other,
        };

        let (codec, bytes) = match chosen {
            TransportCodec::Lz4 | TransportCodec::Auto => (
                ActiveCodec::Lz4,
                lz4_flex::block::compress_prepend_size(raw),
            ),
            TransportCodec::Zstd(level) => {
                let packed = zstd::bulk::compress(raw, level.clamp(1, 19)).map_err(|e| {
                    BerylliumError::Compression {
                        codec: "Zstd",
                        reason: e.to_string(),
                    }
                })?;
                (ActiveCodec::Zstd, packed)
            }
        };

        // Never store compressed bytes if compression expanded the payload
        if bytes.len() >= raw.len() {
            return Ok(Self {
                codec: ActiveCodec::Raw,
                raw_len: raw.len(),
                bytes: raw.to_vec(),
                sha256_prefix,
            });
        }

        Ok(Self {
            codec,
            raw_len: raw.len(),
            bytes,
            sha256_prefix,
        })
    }

    pub fn from_text(text: &str, requested: TransportCodec) -> Result<Self, BerylliumError> {
        Self::compress(text.as_bytes(), requested)
    }

    pub fn decompress(&self) -> Result<Vec<u8>, BerylliumError> {
        let out =
            match self.codec {
                ActiveCodec::Raw => self.bytes.clone(),
                ActiveCodec::Lz4 => lz4_flex::block::decompress_size_prepended(&self.bytes)
                    .map_err(|e| BerylliumError::Compression {
                        codec: "LZ4",
                        reason: e.to_string(),
                    })?,
                ActiveCodec::Zstd => {
                    zstd::bulk::decompress(&self.bytes, self.raw_len).map_err(|e| {
                        BerylliumError::Compression {
                            codec: "Zstd",
                            reason: e.to_string(),
                        }
                    })?
                }
            };

        if out.len() != self.raw_len {
            return Err(BerylliumError::Compression {
                codec: self.codec.tag(),
                reason: format!(
                    "decompressed length mismatch (expected {}, got {})",
                    self.raw_len,
                    out.len()
                ),
            });
        }

        let digest = Sha256::digest(&out);
        if digest[..4] != self.sha256_prefix {
            return Err(BerylliumError::Compression {
                codec: self.codec.tag(),
                reason: "SHA-256 payload integrity check failed".to_owned(),
            });
        }

        Ok(out)
    }

    pub fn decompress_utf8(&self) -> Result<String, BerylliumError> {
        let bytes = self.decompress()?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Zero-allocation exact IPC frame byte length (`BLBC` header + compressed bytes).
    #[must_use]
    pub const fn ipc_packet_len(&self) -> usize {
        13 + self.bytes.len()
    }

    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn ratio_pct(&self) -> f32 {
        if self.raw_len == 0 {
            return 100.0;
        }
        (self.bytes.len() as f32 / self.raw_len as f32) * 100.0
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SourceMetrics {
    pub bytes: usize,
    pub lines: usize,
    pub comment_bytes: usize,
    pub approx_tokens: usize,
    pub syntax_errors: usize,
}

impl SourceMetrics {
    /// Parallel chunked metric scan for massive scripts (>= 512 KiB),
    /// or single-pass zero-allocation scan for normal scripts.
    #[must_use]
    pub fn scan(source: &str) -> Self {
        if source.len() < PARALLEL_SCAN_THRESHOLD_BYTES {
            return scan_chunk(source);
        }

        let chunks = split_on_newlines(source, 256 * 1024);
        chunks
            .par_iter()
            .map(|chunk| scan_chunk(chunk))
            .reduce(Self::default, |a, b| Self {
                bytes: a.bytes + b.bytes,
                lines: a.lines + b.lines,
                comment_bytes: a.comment_bytes + b.comment_bytes,
                approx_tokens: a.approx_tokens + b.approx_tokens,
                syntax_errors: a.syntax_errors + b.syntax_errors,
            })
    }
}

fn split_on_newlines(source: &str, target_chunk: usize) -> Vec<&str> {
    let mut chunks = Vec::with_capacity((source.len() / target_chunk) + 1);
    let bytes = source.as_bytes();
    let mut start = 0usize;
    while start < source.len() {
        let mut end = (start + target_chunk).min(source.len());
        while end < source.len() && bytes[end] != b'\n' {
            end += 1;
        }
        if end < source.len() {
            end += 1;
        }
        chunks.push(&source[start..end]);
        start = end;
    }
    chunks
}

fn scan_chunk(chunk: &str) -> SourceMetrics {
    let bytes = chunk.as_bytes();
    let mut lines = if bytes.is_empty() { 0 } else { 1 };
    let mut comment_bytes = 0usize;
    let mut approx_tokens = 0usize;
    let mut in_word = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            lines += 1;
            in_word = false;
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            comment_bytes += i - start;
            in_word = false;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            if !in_word {
                approx_tokens += 1;
                in_word = true;
            }
        } else {
            in_word = false;
            if !b.is_ascii_whitespace() {
                approx_tokens += 1;
            }
        }
        i += 1;
    }

    SourceMetrics {
        bytes: bytes.len(),
        lines,
        comment_bytes,
        approx_tokens,
        syntax_errors: 0,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CompileOptions {
    pub opt_level: u8,
    pub debug_level: u8,
    pub type_info_level: u8,
    pub pre_minify: bool,
    pub validate_ast: bool,
    pub codec: TransportCodec,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            opt_level: 1,
            debug_level: 2,
            type_info_level: 1,
            pre_minify: true,
            validate_ast: true,
            codec: TransportCodec::Auto,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompileArtifact {
    pub payload: CompressedPayload,
    pub source_metrics: SourceMetrics,
    pub bytecode_version: u8,
    pub compile_micros: u128,
    pub compress_micros: u128,
    pub ipc_packet_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct MinifyArtifact {
    pub code: String,
    pub original_bytes: usize,
    pub minified_bytes: usize,
    pub comments_stripped: usize,
    pub folded_constants: usize,
    pub dead_branches_stripped: usize,
    pub elapsed_micros: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexKind {
    Whitespace,
    Comment,
    Word,
    Number,
    StringLit,
    Symbol,
}

#[derive(Debug, Clone, Copy)]
struct LexToken<'a> {
    kind: LexKind,
    slice: &'a str,
}

/// Zero-allocation, `Copy`-able streaming Luau lexer slicing directly into `&'a str`.
#[derive(Clone, Copy)]
struct LuauLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> LuauLexer<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn scan_long_bracket(&self, start_idx: usize) -> Option<usize> {
        if self.bytes.get(start_idx).copied() != Some(b'[') {
            return None;
        }
        let mut eq_count = 0usize;
        let mut p = start_idx + 1;
        while self.bytes.get(p).copied() == Some(b'=') {
            eq_count += 1;
            p += 1;
        }
        if self.bytes.get(p).copied() != Some(b'[') {
            return None;
        }
        p += 1;
        while p < self.bytes.len() {
            if self.bytes[p] == b']' {
                let mut q = p + 1;
                let mut matched = 0usize;
                while matched < eq_count && self.bytes.get(q).copied() == Some(b'=') {
                    matched += 1;
                    q += 1;
                }
                if matched == eq_count && self.bytes.get(q).copied() == Some(b']') {
                    return Some(q + 1);
                }
            }
            p += 1;
        }
        Some(self.bytes.len())
    }
}

impl<'a> Iterator for LuauLexer<'a> {
    type Item = LexToken<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        let start = self.pos;
        let b = self.bytes[start];

        // 1. Whitespace
        if b.is_ascii_whitespace() {
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            return Some(LexToken {
                kind: LexKind::Whitespace,
                slice: &self.src[start..self.pos],
            });
        }

        // 2. Comments (`--` or `--[=[...]=]`)
        if b == b'-' && self.bytes.get(start + 1).copied() == Some(b'-') {
            if let Some(end) = self.scan_long_bracket(start + 2) {
                self.pos = end;
            } else {
                self.pos = start + 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            }
            return Some(LexToken {
                kind: LexKind::Comment,
                slice: &self.src[start..self.pos],
            });
        }

        // 3. Long-bracket string (`[[...]]` / `[=[...]=]`)
        if b == b'['
            && let Some(end) = self.scan_long_bracket(start)
        {
            self.pos = end;
            return Some(LexToken {
                kind: LexKind::StringLit,
                slice: &self.src[start..self.pos],
            });
        }

        // 4. Quoted or interpolated strings
        if matches!(b, b'"' | b'\'' | b'`') {
            let quote = b;
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let c = self.bytes[self.pos];
                if c == b'\\' && self.pos + 1 < self.bytes.len() {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                if c == quote {
                    break;
                }
            }
            return Some(LexToken {
                kind: LexKind::StringLit,
                slice: &self.src[start..self.pos],
            });
        }

        // 5. Numbers (hex, binary, underscores, scientific notation)
        if b.is_ascii_digit()
            || (b == b'.' && self.bytes.get(start + 1).is_some_and(u8::is_ascii_digit))
        {
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let c = self.bytes[self.pos];
                if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_') {
                    if matches!(c, b'e' | b'E')
                        && matches!(self.bytes.get(self.pos + 1).copied(), Some(b'+' | b'-'))
                    {
                        self.pos += 2;
                        continue;
                    }
                    self.pos += 1;
                } else {
                    break;
                }
            }
            return Some(LexToken {
                kind: LexKind::Number,
                slice: &self.src[start..self.pos],
            });
        }

        // 6. Identifiers / Keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let c = self.bytes[self.pos];
                if c.is_ascii_alphanumeric() || c == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            return Some(LexToken {
                kind: LexKind::Word,
                slice: &self.src[start..self.pos],
            });
        }

        // 7. Multi-character Luau symbols
        let two = self.bytes.get(start..start + 2);
        let three = self.bytes.get(start..start + 3);
        let sym_len = if matches!(three, Some(b"..." | b"..=" | b"//=")) {
            3
        } else if matches!(
            two,
            Some(
                b"=="
                    | b"~="
                    | b"<="
                    | b">="
                    | b".."
                    | b"//"
                    | b"+="
                    | b"-="
                    | b"*="
                    | b"/="
                    | b"%="
                    | b"^="
                    | b"->"
                    | b"::"
            )
        ) {
            2
        } else {
            self.src[start..].chars().next().map_or(1, char::len_utf8)
        };
        self.pos += sym_len;
        Some(LexToken {
            kind: LexKind::Symbol,
            slice: &self.src[start..self.pos],
        })
    }
}

/// Lossless streaming Luau minifier using O(1) stack memory (zero token-vector allocation),
/// with 1:1 line preservation, dead `if false` pruning, and constant folding.
pub fn minify_luau(source: &str, preserve_lines: bool) -> Result<MinifyArtifact, BerylliumError> {
    let start = Instant::now();
    let mut lexer = LuauLexer::new(source);

    let mut out = String::with_capacity(source.len());
    let mut comments_stripped = 0usize;
    let mut folded_constants = 0usize;
    let mut dead_branches_stripped = 0usize;
    let mut prev_kind: Option<LexKind> = None;
    let mut prev_non_trivia = "";

    while let Some(tok) = lexer.next() {
        match tok.kind {
            LexKind::Whitespace => {
                if preserve_lines {
                    let nl = tok.slice.bytes().filter(|&b| b == b'\n').count();
                    for _ in 0..nl {
                        out.push('\n');
                    }
                    if nl > 0 {
                        prev_kind = Some(LexKind::Whitespace);
                    }
                }
                continue;
            }
            LexKind::Comment => {
                comments_stripped += 1;
                if preserve_lines {
                    let nl = tok.slice.bytes().filter(|&b| b == b'\n').count();
                    for _ in 0..nl {
                        out.push('\n');
                    }
                    if nl > 0 {
                        prev_kind = Some(LexKind::Whitespace);
                    }
                }
                continue;
            }
            LexKind::Word if tok.slice == "if" && !matches!(prev_non_trivia, "." | ":") => {
                if let Some((resume_pos, nl_count)) = try_find_dead_if_false_streaming(lexer) {
                    dead_branches_stripped += 1;
                    if preserve_lines {
                        for _ in 0..nl_count {
                            out.push('\n');
                        }
                        if nl_count > 0 {
                            prev_kind = Some(LexKind::Whitespace);
                        }
                    }
                    lexer.pos = resume_pos;
                    prev_non_trivia = "end";
                    continue;
                }
            }
            _ => {}
        }

        // Peephole fold simple standalone `= <int> <+|-|*> <int>` right-hand expressions
        if tok.kind == LexKind::Symbol
            && tok.slice == "="
            && let Some((folded_val, resume_pos)) = try_fold_simple_rhs_streaming(lexer)
        {
            out.push('=');
            let _ = write!(out, "{folded_val}");
            folded_constants += 1;
            prev_kind = Some(LexKind::Number);
            prev_non_trivia = "=";
            lexer.pos = resume_pos;
            continue;
        }

        if needs_token_separator(prev_kind, tok.kind) {
            out.push(' ');
        }
        out.push_str(tok.slice);
        prev_kind = Some(tok.kind);
        prev_non_trivia = tok.slice;
    }

    Ok(MinifyArtifact {
        minified_bytes: out.len(),
        code: out,
        original_bytes: source.len(),
        comments_stripped,
        folded_constants,
        dead_branches_stripped,
        elapsed_micros: start.elapsed().as_micros(),
    })
}

fn next_non_trivia<'a>(lexer: &mut LuauLexer<'a>, nl_acc: &mut usize) -> Option<LexToken<'a>> {
    for tok in lexer.by_ref() {
        match tok.kind {
            LexKind::Whitespace | LexKind::Comment => {
                *nl_acc += tok.slice.bytes().filter(|&b| b == b'\n').count();
            }
            _ => return Some(tok),
        }
    }
    None
}

fn try_find_dead_if_false_streaming(mut look: LuauLexer<'_>) -> Option<(usize, usize)> {
    let mut nl_count = 0usize;
    if next_non_trivia(&mut look, &mut nl_count)?.slice != "false" {
        return None;
    }
    if next_non_trivia(&mut look, &mut nl_count)?.slice != "then" {
        return None;
    }

    let mut depth = 1usize;
    let mut prev_sym = "";
    while let Some(tok) = next_non_trivia(&mut look, &mut nl_count) {
        if tok.kind == LexKind::Word && !matches!(prev_sym, "." | ":") {
            match tok.slice {
                "if" | "do" | "function" => depth += 1,
                "else" | "elseif" if depth == 1 => return None,
                "end" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((look.pos, nl_count));
                    }
                }
                _ => {}
            }
        }
        prev_sym = tok.slice;
    }
    None
}

fn try_fold_simple_rhs_streaming(mut look: LuauLexer<'_>) -> Option<(i64, usize)> {
    let mut ignored_nl = 0usize;
    let lhs = next_non_trivia(&mut look, &mut ignored_nl)?;
    let op = next_non_trivia(&mut look, &mut ignored_nl)?;
    let rhs = next_non_trivia(&mut look, &mut ignored_nl)?;
    let resume_pos = look.pos;
    let after = next_non_trivia(&mut look, &mut ignored_nl);

    if lhs.kind != LexKind::Number || op.kind != LexKind::Symbol || rhs.kind != LexKind::Number {
        return None;
    }

    if let Some(next_tok) = after
        && next_tok.kind == LexKind::Symbol
        && matches!(next_tok.slice, "*" | "/" | "//" | "^" | "%" | "." | "..")
    {
        return None;
    }

    let a: i64 = lhs.slice.parse().ok()?;
    let b: i64 = rhs.slice.parse().ok()?;
    let res = match op.slice {
        "+" => a.checked_add(b)?,
        "-" => a.checked_sub(b)?,
        "*" => a.checked_mul(b)?,
        _ => return None,
    };
    Some((res, resume_pos))
}

fn needs_token_separator(prev: Option<LexKind>, curr: LexKind) -> bool {
    let Some(p) = prev else {
        return false;
    };
    matches!(
        (p, curr),
        (
            LexKind::Word | LexKind::Number,
            LexKind::Word | LexKind::Number
        ) | (LexKind::Number, LexKind::StringLit)
    )
}

/// Fast streaming 4-space Luau beautifier.
#[must_use]
pub fn beautify_luau(source: &str) -> String {
    let mut out = String::with_capacity(source.len() + source.len() / 5);
    let mut indent: usize = 0;
    let mut at_line_start = true;
    let mut prev_slice = "";
    let mut prev_kind: Option<LexKind> = None;

    for tok in LuauLexer::new(source) {
        match tok.kind {
            LexKind::Whitespace => {
                let nl = tok.slice.bytes().filter(|&b| b == b'\n').count();
                if nl > 1 && !at_line_start {
                    out.push_str("\n\n");
                    at_line_start = true;
                    prev_slice = "";
                    prev_kind = None;
                }
                continue;
            }
            LexKind::Comment => {
                if !at_line_start {
                    out.push(' ');
                } else {
                    for _ in 0..indent {
                        out.push_str("    ");
                    }
                }
                out.push_str(tok.slice);
                out.push('\n');
                at_line_start = true;
                prev_slice = "";
                prev_kind = None;
                continue;
            }
            _ => {}
        }

        let s = tok.slice;
        let closes = matches!(s, "end" | "else" | "elseif" | "until" | "}");
        if closes && at_line_start {
            indent = indent.saturating_sub(1);
        }

        if at_line_start {
            for _ in 0..indent {
                out.push_str("    ");
            }
            at_line_start = false;
        } else if needs_beautify_space(prev_kind, prev_slice, tok.kind, s) {
            out.push(' ');
        }

        out.push_str(s);

        let opens = matches!(s, "then" | "do" | "repeat" | "else" | "{" | "function");
        if opens {
            indent += 1;
        }

        if matches!(s, ";" | "then" | "do" | "repeat" | "else" | "end") {
            out.push('\n');
            at_line_start = true;
            prev_slice = "";
            prev_kind = None;
        } else {
            prev_slice = s;
            prev_kind = Some(tok.kind);
        }
    }

    out.trim_end().to_owned()
}

fn needs_beautify_space(
    prev_kind: Option<LexKind>,
    prev: &str,
    curr_kind: LexKind,
    curr: &str,
) -> bool {
    if prev.is_empty() || matches!(prev, "(" | "[" | "." | ":" | "{" | "::") {
        return false;
    }
    if matches!(curr, ")" | "]" | "," | ";" | "." | ":" | "(" | "::") {
        return false;
    }
    if prev == "," {
        return true;
    }
    if needs_token_separator(prev_kind, curr_kind) {
        return true;
    }
    matches!(
        prev,
        "=" | "=="
            | "~="
            | "<="
            | ">="
            | "<"
            | ">"
            | "+"
            | "-"
            | "*"
            | "/"
            | "//"
            | "%"
            | "^"
            | ".."
            | "+="
            | "-="
            | "*="
            | "/="
            | "->"
    ) || matches!(
        curr,
        "=" | "=="
            | "~="
            | "<="
            | ">="
            | "<"
            | ">"
            | "+"
            | "-"
            | "*"
            | "/"
            | "//"
            | "%"
            | "^"
            | ".."
            | "+="
            | "-="
            | "*="
            | "/="
            | "->"
    )
}

/// Compiles Luau source into bytecode, verifies the LBC header, compresses immediately
/// with LZ4/Zstd, and drops raw intermediate buffers to keep memory flat.
pub fn compile_luau(source: &str, opts: CompileOptions) -> Result<CompileArtifact, BerylliumError> {
    let mut metrics = SourceMetrics::scan(source);

    if opts.validate_ast && source.len() <= FULL_MOON_VALIDATE_CAP_BYTES {
        let parsed = full_moon::parse_fallible(source, LuaVersion::luau());
        metrics.syntax_errors = parsed.errors().len();
        if let Some(first_err) = parsed.errors().first()
            && opts.pre_minify
        {
            return Err(BerylliumError::AstParse(first_err.to_string()));
        }
    }

    let prepared_owned;
    let compile_slice: &str = if opts.pre_minify {
        prepared_owned = minify_luau(source, true)?.code;
        &prepared_owned
    } else {
        source
    };

    let comp_start = Instant::now();
    let compiler = Compiler::new()
        .set_optimization_level(opts.opt_level.min(2))
        .set_debug_level(opts.debug_level.min(2))
        .set_type_info_level(opts.type_info_level.min(1));

    let raw_bytecode = compiler
        .compile(compile_slice.as_bytes())
        .map_err(|e| BerylliumError::Compile(e.to_string()))?;
    let compile_micros = comp_start.elapsed().as_micros();

    let bytecode_version = *raw_bytecode.first().unwrap_or(&0);
    if bytecode_version == 0 {
        let msg = String::from_utf8_lossy(raw_bytecode.get(1..).unwrap_or_default()).into_owned();
        return Err(BerylliumError::Compile(msg));
    }

    let pack_start = Instant::now();
    let payload = CompressedPayload::compress(&raw_bytecode, opts.codec)?;
    let compress_micros = pack_start.elapsed().as_micros();
    let ipc_packet_bytes = payload.ipc_packet_len();

    Ok(CompileArtifact {
        payload,
        source_metrics: metrics,
        bytecode_version,
        compile_micros,
        compress_micros,
        ipc_packet_bytes,
    })
}

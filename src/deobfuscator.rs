use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use full_moon::LuaVersion;
use mlua::{
    Function, Lua, MetaMethod, MultiValue, Table, UserData, UserDataMethods, Value, Variadic,
    VmState,
};
use parking_lot::Mutex;

use crate::{compiler::TransportCodec, decompiler};

const MAX_STATIC_PASSES: usize = 10;
const MAX_SIMPLIFICATION_PASSES: usize = 5;
const MAX_STATE_UNROLL_STEPS: usize = 256;
const HONEYPOT_MEMORY_BYTES: usize = 64 * 1024 * 1024;
const HONEYPOT_TIMEOUT_MS: u64 = 1200;
const SANDBOX_MEMORY_BYTES: usize = 8 * 1024 * 1024;
const SANDBOX_TIMEOUT_MS: u64 = 80;
const MAX_CAPTURED_ITEMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditVerdict {
    Clean,
    Suspicious,
    HighRiskBackdoor,
}

impl AuditVerdict {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Suspicious => "SUSPICIOUS",
            Self::HighRiskBackdoor => "HIGH RISK BACKDOOR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Critical,
    High,
    Medium,
    Info,
}

impl RiskLevel {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditFinding {
    pub level: RiskLevel,
    pub rule: &'static str,
    pub line: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct DeobfStats {
    pub passes: usize,
    pub escapes_decoded: usize,
    pub constants_folded: usize,
    pub dead_branches_pruned: usize,
    pub states_unflattened: usize,
    pub vars_renamed: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct DeobfuscationReport {
    pub clean_source: String,
    pub verdict: AuditVerdict,
    pub risk_score: u8,
    pub findings: Vec<AuditFinding>,
    pub unpacked_payloads: Vec<String>,
    pub captured_urls: Vec<String>,
    pub captured_asset_ids: Vec<u64>,
    pub captured_remotes: Vec<String>,
    pub decrypted_strings: Vec<String>,
    pub stats: DeobfStats,
}

pub fn deobfuscate_and_audit(source: &str, run_honeypot: bool) -> DeobfuscationReport {
    let total_start = Instant::now();
    let mut stats = DeobfStats::default();
    let max_passes = if source.len() > 2 * 1024 * 1024 {
        4
    } else {
        MAX_STATIC_PASSES
    };

    let mut current = run_static_stage(source, max_passes, &mut stats);
    if let (Some(renamed), n) = rename_obfuscated_identifiers(&current) {
        stats.vars_renamed = n;
        current = renamed;
    }
    current = run_simplification_layer(
        &current,
        max_passes.min(MAX_SIMPLIFICATION_PASSES),
        &mut stats,
    );
    current = beautify_luau_safe(&current);

    let honeypot = if run_honeypot {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_honeypot_unpacker(&current)
        }))
        .unwrap_or_default()
    } else {
        HoneypotCapture::default()
    };

    let mut unpacked_payloads = Vec::with_capacity(honeypot.unpacked_sources.len());
    for raw_inner in &honeypot.unpacked_sources {
        let mut s = DeobfStats::default();
        let mut clean = run_static_stage(raw_inner, 5, &mut s);
        if let (Some(ren), _) = rename_obfuscated_identifiers(&clean) {
            clean = ren;
        }
        clean = run_simplification_layer(&clean, 3, &mut s);
        unpacked_payloads.push(beautify_luau_safe(&clean));
    }

    let mut findings = Vec::new();
    collect_static_audit_findings(&current, &stats, &mut findings);
    collect_honeypot_findings(&honeypot, &mut findings);
    for (idx, inner) in unpacked_payloads.iter().enumerate() {
        let mut inner_findings = Vec::new();
        collect_static_audit_findings(inner, &DeobfStats::default(), &mut inner_findings);
        for mut f in inner_findings {
            f.detail = format!("[Unpacked Payload #{}] {}", idx + 1, f.detail);
            findings.push(f);
        }
    }

    findings.sort_by_key(|f| (f.level, f.line));
    let risk_score = compute_risk_score(&findings);
    let verdict = if risk_score >= 60 {
        AuditVerdict::HighRiskBackdoor
    } else if risk_score >= 25 {
        AuditVerdict::Suspicious
    } else {
        AuditVerdict::Clean
    };
    stats.elapsed_ms = total_start.elapsed().as_millis();

    DeobfuscationReport {
        clean_source: current,
        verdict,
        risk_score,
        findings,
        unpacked_payloads,
        captured_urls: honeypot.urls,
        captured_asset_ids: honeypot.asset_ids,
        captured_remotes: honeypot.remotes,
        decrypted_strings: honeypot.strings,
        stats,
    }
}

fn run_static_stage(source: &str, max_passes: usize, stats: &mut DeobfStats) -> String {
    let mut cur = source.to_owned();
    for pass in 1..=max_passes {
        stats.passes = stats.passes.max(pass);
        let mut changed = false;
        macro_rules! step {
            ($fn:ident, $field:ident) => {
                if let (Some(next), n) = $fn(&cur) {
                    stats.$field += n;
                    cur = next;
                    changed = true;
                }
            };
        }
        step!(decode_escapes_and_radix, escapes_decoded);
        step!(resolve_env_and_brackets, constants_folded);
        step!(eliminate_dead_stores, dead_branches_pruned);
        step!(propagate_constant_tables, constants_folded);
        step!(propagate_immutable_constants, constants_folded);
        step!(propagate_sequential_constants, constants_folded);
        step!(fold_expressions_to_fixpoint, constants_folded);
        step!(prune_opaque_predicates, dead_branches_pruned);
        step!(unflatten_state_machines, states_unflattened);
        step!(eliminate_dead_locals, dead_branches_pruned);
        if !changed {
            break;
        }
    }
    cur
}

fn run_simplification_layer(source: &str, max_passes: usize, stats: &mut DeobfStats) -> String {
    let mut cur = source.to_owned();
    for _ in 0..max_passes {
        let mut changed = false;
        if cur.len() <= 768 * 1024
            && let Ok((Some(evaled), n)) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    evaluate_pure_functions_sandbox(&cur)
                }))
        {
            stats.constants_folded += n;
            cur = evaled;
            changed = true;
        }
        let next = run_static_stage(&cur, 4, stats);
        if next != cur {
            cur = next;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    cur
}

// ============================================================================
//  Zero-Copy Luau Tokenizer
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Whitespace,
    Comment,
    Word,
    Number,
    StringLit,
    Symbol,
}

#[derive(Debug, Clone, Copy)]
struct Tok<'a> {
    kind: TokKind,
    slice: &'a str,
}

#[derive(Clone, Copy)]
struct Scanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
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
        let (mut eq, mut p) = (0usize, start_idx + 1);
        while self.bytes.get(p).copied() == Some(b'=') {
            eq += 1;
            p += 1;
        }
        if self.bytes.get(p).copied() != Some(b'[') {
            return None;
        }
        p += 1;
        while p < self.bytes.len() {
            if self.bytes[p] == b']' {
                let (mut q, mut m) = (p + 1, 0usize);
                while m < eq && self.bytes.get(q).copied() == Some(b'=') {
                    m += 1;
                    q += 1;
                }
                if m == eq && self.bytes.get(q).copied() == Some(b']') {
                    return Some(q + 1);
                }
            }
            p += 1;
        }
        Some(self.bytes.len())
    }
}

impl<'a> Iterator for Scanner<'a> {
    type Item = Tok<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        let start = self.pos;
        let b = self.bytes[start];

        if b.is_ascii_whitespace() {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            return Some(Tok {
                kind: TokKind::Whitespace,
                slice: &self.src[start..self.pos],
            });
        }
        if b == b'-' && self.bytes.get(start + 1).copied() == Some(b'-') {
            if let Some(end) = self.scan_long_bracket(start + 2) {
                self.pos = end;
            } else {
                self.pos = start + 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            }
            return Some(Tok {
                kind: TokKind::Comment,
                slice: &self.src[start..self.pos],
            });
        }
        if b == b'['
            && let Some(end) = self.scan_long_bracket(start)
        {
            self.pos = end;
            return Some(Tok {
                kind: TokKind::StringLit,
                slice: &self.src[start..self.pos],
            });
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let c = self.bytes[self.pos];
                if c == b'\\' && self.pos + 1 < self.bytes.len() {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                if c == b {
                    break;
                }
            }
            return Some(Tok {
                kind: TokKind::StringLit,
                slice: &self.src[start..self.pos],
            });
        }
        if b.is_ascii_digit()
            || (b == b'.' && self.bytes.get(start + 1).is_some_and(u8::is_ascii_digit))
        {
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let c = self.bytes[self.pos];
                if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_') {
                    if matches!(c, b'e' | b'E' | b'p' | b'P')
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
            return Some(Tok {
                kind: TokKind::Number,
                slice: &self.src[start..self.pos],
            });
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            self.pos += 1;
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            return Some(Tok {
                kind: TokKind::Word,
                slice: &self.src[start..self.pos],
            });
        }

        let sym_len = if matches!(
            self.bytes.get(start..start + 3),
            Some(b"..." | b"..=" | b"//=")
        ) {
            3
        } else if matches!(
            self.bytes.get(start..start + 2),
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
        Some(Tok {
            kind: TokKind::Symbol,
            slice: &self.src[start..self.pos],
        })
    }
}

// ============================================================================
//  Syntax-Safe Luau Formatter (AST-Validated)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FmtBlock {
    IfStmt,
    IfExpr,
    IfExprElse,
    LoopHeader,
    DoBlock,
    Repeat,
    FnParams {
        paren_depth: usize,
        saw_open: bool,
        in_ret_type: bool,
        ret_depth: usize,
    },
    FnBody,
    Table {
        multiline: bool,
    },
    Paren,
    Bracket,
}

fn beautify_luau_safe(source: &str) -> String {
    if source.trim().is_empty() {
        return String::new();
    }
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let mut out = String::with_capacity(source.len() + source.len() / 4);
    let (mut indent, mut at_start, mut prev_ws_nl) = (0usize, true, true);
    let (mut prev_sig, mut prev_unary) = (None::<Tok<'_>>, false);
    let mut stack: Vec<FmtBlock> = Vec::new();

    let nl = |out: &mut String, at_start: &mut bool| {
        if !*at_start {
            out.push('\n');
            *at_start = true;
        }
    };
    let emit = |out: &mut String,
                at_start: &mut bool,
                prev: Option<Tok<'_>>,
                unary: bool,
                indent: usize,
                slice: &str,
                kind: TokKind| {
        if *at_start {
            for _ in 0..indent {
                out.push_str("    ");
            }
            *at_start = false;
        } else if needs_space_between(prev, unary, slice, kind) {
            out.push(' ');
        }
        out.push_str(slice);
    };

    for (i, &tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Whitespace {
            prev_ws_nl |= tok.slice.contains('\n');
            continue;
        }
        if tok.kind == TokKind::Comment {
            if !tok.slice.starts_with("--[") {
                continue;
            }
            if prev_ws_nl || at_start {
                nl(&mut out, &mut at_start);
                for _ in 0..indent {
                    out.push_str("    ");
                }
                out.push_str(tok.slice);
                at_start = false;
            } else {
                out.push(' ');
                out.push_str(tok.slice);
            }
            prev_ws_nl = false;
            continue;
        }

        let is_member = matches!(prev_sig.map(|t| t.slice), Some("." | ":"));
        if let Some(FmtBlock::FnParams {
            paren_depth: 0,
            saw_open: true,
            in_ret_type: true,
            ret_depth,
        }) = stack.last_mut()
        {
            let cont = *ret_depth > 0
                || matches!(
                    tok.slice,
                    ":" | "." | "->" | "|" | "&" | "?" | "<" | ">" | "(" | "{"
                )
                || (tok.kind == TokKind::Word
                    && matches!(
                        prev_sig.map(|t| t.slice),
                        Some(":" | "." | "->" | "|" | "&" | "<" | ",")
                    ));
            if !cont {
                stack.pop();
                stack.push(FmtBlock::FnBody);
                indent += 1;
                nl(&mut out, &mut at_start);
                prev_sig = None;
            } else if matches!(tok.slice, "(" | "{" | "<") {
                *ret_depth += 1;
            } else if matches!(tok.slice, ")" | "}" | ">") && *ret_depth > 0 {
                *ret_depth -= 1;
            }
        }

        while matches!(stack.last(), Some(FmtBlock::IfExprElse)) {
            let ends = matches!(
                tok.slice,
                "," | ")" | "]" | "}" | ";" | "then" | "do" | "else" | "elseif" | "end" | "until"
            ) || (!is_member
                && prev_sig.is_some_and(|p| !fmt_can_continue_stmt(p, tok)));
            if ends {
                stack.pop();
            } else {
                break;
            }
        }

        let g_depth = stack
            .iter()
            .filter(|b| {
                matches!(
                    b,
                    FmtBlock::Paren | FmtBlock::Bracket | FmtBlock::Table { .. }
                )
            })
            .count();
        if g_depth == 0
            && !at_start
            && !is_member
            && !matches!(
                stack.last(),
                Some(
                    FmtBlock::FnParams { .. }
                        | FmtBlock::LoopHeader
                        | FmtBlock::IfExpr
                        | FmtBlock::IfExprElse
                )
            )
            && !matches!(tok.slice, "elseif" | "else" | "end" | "until" | ";")
            && prev_sig.is_some_and(|p| !fmt_can_continue_stmt(p, tok))
        {
            nl(&mut out, &mut at_start);
        }

        let mut handled = true;
        if !is_member && tok.kind == TokKind::Word {
            match tok.slice {
                "if" => {
                    let tern = prev_sig.is_some_and(|p| is_ternary_if_prev(p.slice, &stack));
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "if",
                        tok.kind,
                    );
                    stack.push(if tern {
                        FmtBlock::IfExpr
                    } else {
                        FmtBlock::IfStmt
                    });
                }
                "then" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "then",
                        tok.kind,
                    );
                    if !matches!(stack.last(), Some(FmtBlock::IfExpr)) {
                        indent += 1;
                        nl(&mut out, &mut at_start);
                    }
                }
                "elseif" => {
                    if matches!(stack.last(), Some(FmtBlock::IfExpr)) {
                        emit(
                            &mut out,
                            &mut at_start,
                            prev_sig,
                            prev_unary,
                            indent,
                            "elseif",
                            tok.kind,
                        );
                    } else {
                        indent = indent.saturating_sub(1);
                        nl(&mut out, &mut at_start);
                        emit(
                            &mut out,
                            &mut at_start,
                            None,
                            false,
                            indent,
                            "elseif",
                            tok.kind,
                        );
                    }
                }
                "else" => {
                    if matches!(stack.last(), Some(FmtBlock::IfExpr)) {
                        stack.pop();
                        stack.push(FmtBlock::IfExprElse);
                        emit(
                            &mut out,
                            &mut at_start,
                            prev_sig,
                            prev_unary,
                            indent,
                            "else",
                            tok.kind,
                        );
                    } else {
                        indent = indent.saturating_sub(1);
                        nl(&mut out, &mut at_start);
                        emit(
                            &mut out,
                            &mut at_start,
                            None,
                            false,
                            indent,
                            "else",
                            tok.kind,
                        );
                        indent += 1;
                        nl(&mut out, &mut at_start);
                    }
                }
                "while" | "for" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        tok.slice,
                        tok.kind,
                    );
                    stack.push(FmtBlock::LoopHeader);
                }
                "do" => {
                    if matches!(stack.last(), Some(FmtBlock::LoopHeader)) {
                        stack.pop();
                    }
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "do",
                        tok.kind,
                    );
                    stack.push(FmtBlock::DoBlock);
                    indent += 1;
                    nl(&mut out, &mut at_start);
                }
                "repeat" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "repeat",
                        tok.kind,
                    );
                    stack.push(FmtBlock::Repeat);
                    indent += 1;
                    nl(&mut out, &mut at_start);
                }
                "until" => {
                    if matches!(stack.last(), Some(FmtBlock::Repeat)) {
                        stack.pop();
                        indent = indent.saturating_sub(1);
                    }
                    nl(&mut out, &mut at_start);
                    emit(
                        &mut out,
                        &mut at_start,
                        None,
                        false,
                        indent,
                        "until",
                        tok.kind,
                    );
                }
                "function" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "function",
                        tok.kind,
                    );
                    stack.push(FmtBlock::FnParams {
                        paren_depth: 0,
                        saw_open: false,
                        in_ret_type: false,
                        ret_depth: 0,
                    });
                }
                "end" => {
                    if matches!(
                        stack.last(),
                        Some(FmtBlock::IfStmt | FmtBlock::DoBlock | FmtBlock::FnBody)
                    ) {
                        stack.pop();
                        indent = indent.saturating_sub(1);
                    }
                    nl(&mut out, &mut at_start);
                    emit(
                        &mut out,
                        &mut at_start,
                        None,
                        false,
                        indent,
                        "end",
                        tok.kind,
                    );
                }
                _ => handled = false,
            }
        } else {
            handled = false;
        }

        if !handled {
            match tok.slice {
                ";" => {
                    if matches!(stack.last(), Some(FmtBlock::Table { multiline: true })) {
                        out.push(';');
                    }
                    nl(&mut out, &mut at_start);
                }
                "(" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "(",
                        tok.kind,
                    );
                    if let Some(FmtBlock::FnParams {
                        paren_depth,
                        saw_open,
                        in_ret_type: false,
                        ..
                    }) = stack.last_mut()
                    {
                        *paren_depth += 1;
                        *saw_open = true;
                    } else {
                        stack.push(FmtBlock::Paren);
                    }
                }
                ")" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        ")",
                        tok.kind,
                    );
                    if let Some(FmtBlock::FnParams {
                        paren_depth,
                        saw_open: true,
                        in_ret_type,
                        ..
                    }) = stack.last_mut()
                    {
                        *paren_depth = paren_depth.saturating_sub(1);
                        if *paren_depth == 0 {
                            if next_sig_with_idx(&tokens, i).is_some_and(|(_, nt)| nt.slice == ":")
                            {
                                *in_ret_type = true;
                            } else {
                                stack.pop();
                                stack.push(FmtBlock::FnBody);
                                indent += 1;
                                nl(&mut out, &mut at_start);
                            }
                        }
                    } else if matches!(stack.last(), Some(FmtBlock::Paren)) {
                        stack.pop();
                    }
                }
                "[" => {
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "[",
                        tok.kind,
                    );
                    stack.push(FmtBlock::Bracket);
                }
                "]" => {
                    if matches!(stack.last(), Some(FmtBlock::Bracket)) {
                        stack.pop();
                    }
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "]",
                        tok.kind,
                    );
                }
                "{" => {
                    let multiline = should_table_be_multiline(&tokens, i);
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        "{",
                        tok.kind,
                    );
                    stack.push(FmtBlock::Table { multiline });
                    if multiline {
                        indent += 1;
                        nl(&mut out, &mut at_start);
                    }
                }
                "}" => {
                    let multiline = match stack.last().copied() {
                        Some(FmtBlock::Table { multiline }) => {
                            stack.pop();
                            multiline
                        }
                        _ => false,
                    };
                    if multiline {
                        indent = indent.saturating_sub(1);
                        nl(&mut out, &mut at_start);
                        emit(&mut out, &mut at_start, None, false, indent, "}", tok.kind);
                    } else {
                        out.push_str(if prev_sig.is_some_and(|p| p.slice == "{") {
                            "}"
                        } else {
                            " }"
                        });
                        at_start = false;
                    }
                }
                "," => {
                    out.push(',');
                    at_start = false;
                    if matches!(stack.last(), Some(FmtBlock::Table { multiline: true })) {
                        nl(&mut out, &mut at_start);
                    }
                }
                _ => {
                    let cur_unary = matches!(tok.slice, "-" | "#")
                        && prev_sig.is_none_or(|p| is_unary_prev(p.slice));
                    emit(
                        &mut out,
                        &mut at_start,
                        prev_sig,
                        prev_unary,
                        indent,
                        tok.slice,
                        tok.kind,
                    );
                    prev_unary = cur_unary;
                    prev_sig = Some(tok);
                    prev_ws_nl = false;
                    continue;
                }
            }
        }

        prev_unary = false;
        prev_sig = Some(tok);
        prev_ws_nl = false;
    }

    let trimmed = out.trim_end().to_owned();
    if trimmed.is_empty()
        || full_moon::parse_fallible(&trimmed, LuaVersion::luau())
            .errors()
            .len()
            > full_moon::parse_fallible(source, LuaVersion::luau())
                .errors()
                .len()
    {
        return source.to_owned();
    }
    trimmed
}

fn should_table_be_multiline(tokens: &[Tok<'_>], open_idx: usize) -> bool {
    let (mut depth, mut len, mut commas, mut p) = (1usize, 0usize, 0usize, open_idx + 1);
    while p < tokens.len() {
        let t = tokens[p];
        if t.slice == "{" || t.kind == TokKind::Comment || t.slice == "function" {
            return true;
        }
        if t.slice == "}" {
            depth -= 1;
            if depth == 0 {
                return len > 64 || commas > 5;
            }
        }
        if t.slice == "," {
            commas += 1;
        }
        if t.kind != TokKind::Whitespace {
            len += t.slice.len() + 1;
        }
        p += 1;
    }
    false
}

fn is_unary_prev(prev: &str) -> bool {
    matches!(
        prev,
        "=" | "("
            | "["
            | "{"
            | ","
            | ";"
            | "return"
            | "if"
            | "elseif"
            | "while"
            | "until"
            | "then"
            | "do"
            | "else"
            | "not"
            | "and"
            | "or"
            | "+"
            | "-"
            | "*"
            | "/"
            | "//"
            | "%"
            | "^"
            | ".."
            | "=="
            | "~="
            | "<"
            | "<="
            | ">"
            | ">="
            | "+="
            | "-="
            | "*="
            | "/="
            | "//="
            | "%="
            | "^="
            | "..="
    )
}

fn is_ternary_if_prev(prev: &str, stack: &[FmtBlock]) -> bool {
    (matches!(stack.last(), Some(FmtBlock::IfExpr | FmtBlock::IfExprElse))
        && matches!(prev, "then" | "else"))
        || matches!(
            prev,
            "=" | "("
                | ","
                | "{"
                | "["
                | "return"
                | "and"
                | "or"
                | "not"
                | "#"
                | "+"
                | "-"
                | "*"
                | "/"
                | "//"
                | "%"
                | "^"
                | ".."
                | "=="
                | "~="
                | "<"
                | "<="
                | ">"
                | ">="
                | "+="
                | "-="
                | "*="
                | "/="
                | "//="
                | "%="
                | "^="
                | "..="
                | "::"
        )
}

fn fmt_can_continue_stmt(prev: Tok<'_>, next: Tok<'_>) -> bool {
    if matches!(
        prev.slice,
        "local"
            | "function"
            | "return"
            | "not"
            | "#"
            | "."
            | ":"
            | "::"
            | "->"
            | ","
            | "="
            | "+="
            | "-="
            | "*="
            | "/="
            | "//="
            | "%="
            | "^="
            | "..="
            | "+"
            | "-"
            | "*"
            | "/"
            | "//"
            | "%"
            | "^"
            | ".."
            | "=="
            | "~="
            | "<"
            | "<="
            | ">"
            | ">="
            | "and"
            | "or"
            | "if"
            | "elseif"
            | "while"
            | "for"
            | "until"
            | "in"
    ) {
        return true;
    }
    if prev.slice == "break" {
        return false;
    }
    if prev.slice == "continue" {
        return matches!(
            next.slice,
            "=" | "+=" | "-=" | "(" | "." | ":" | "[" | "," | ";"
        ) || is_binary_op(next.slice);
    }
    if is_binary_op(next.slice)
        || matches!(
            next.slice,
            "," | "="
                | "+="
                | "-="
                | "*="
                | "/="
                | "//="
                | "%="
                | "^="
                | "..="
                | ";"
                | "::"
                | "."
                | ":"
                | "->"
                | "then"
                | "do"
                | "in"
                | "else"
                | "elseif"
                | "end"
                | "until"
                | ")"
                | "]"
                | "}"
        )
    {
        return true;
    }
    if prev.slice == "end" {
        return false;
    }
    let callable = (prev.kind == TokKind::Word && !is_luau_keyword(prev.slice))
        || matches!(prev.slice, ")" | "]");
    callable && (matches!(next.slice, "(" | "[" | "{") || next.kind == TokKind::StringLit)
}

fn needs_space_between(
    prev_sig: Option<Tok<'_>>,
    prev_unary: bool,
    cur: &str,
    cur_kind: TokKind,
) -> bool {
    let Some(prev) = prev_sig else {
        return false;
    };
    if (prev_unary && matches!(prev.slice, "-" | "#"))
        || matches!(prev.slice, "." | ":" | "::" | "(" | "[")
        || matches!(cur, "." | ":" | "::" | "," | ";" | ")" | "]")
    {
        return false;
    }
    if prev.slice == "{" {
        return cur != "}";
    }
    let callable = (prev.kind == TokKind::Word && !is_luau_keyword(prev.slice))
        || matches!(prev.slice, ")" | "]");
    if matches!(cur, "(" | "[") {
        return !callable;
    }
    if (cur == "{" || cur_kind == TokKind::StringLit) && callable {
        return true;
    }
    true
}

fn is_binary_op(s: &str) -> bool {
    matches!(
        s,
        "+" | "-"
            | "*"
            | "/"
            | "//"
            | "%"
            | "^"
            | ".."
            | "=="
            | "~="
            | "<"
            | "<="
            | ">"
            | ">="
            | "and"
            | "or"
    )
}

fn is_luau_keyword(s: &str) -> bool {
    matches!(
        s,
        "and"
            | "break"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while"
    )
}

fn is_valid_luau_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
        && !is_luau_keyword(s)
}

fn is_pure_stdlib_root(s: &str) -> bool {
    matches!(
        s,
        "bit32"
            | "math"
            | "string"
            | "table"
            | "utf8"
            | "tonumber"
            | "tostring"
            | "type"
            | "typeof"
            | "pairs"
            | "ipairs"
            | "next"
            | "select"
            | "unpack"
            | "rawget"
            | "rawset"
            | "rawequal"
            | "rawlen"
            | "pcall"
            | "xpcall"
            | "assert"
    )
}

fn is_safe_global_alias_root(s: &str) -> bool {
    is_pure_stdlib_root(s)
        || matches!(
            s,
            "task"
                | "coroutine"
                | "buffer"
                | "vector"
                | "print"
                | "warn"
                | "error"
                | "tick"
                | "time"
                | "elapsedTime"
                | "wait"
                | "delay"
                | "spawn"
                | "Instance"
                | "Vector3"
                | "Vector2"
                | "CFrame"
                | "Color3"
                | "UDim"
                | "UDim2"
                | "Enum"
                | "TweenInfo"
                | "Ray"
                | "BrickColor"
                | "NumberRange"
                | "NumberSequence"
                | "ColorSequence"
                | "Rect"
                | "OverlapParams"
                | "RaycastParams"
                | "require"
                | "loadstring"
                | "getfenv"
                | "setfenv"
        )
}

// ============================================================================
//  Pass 1A: String Escape & Hex/Binary Radix Decoding
// ============================================================================

fn decode_escapes_and_radix(source: &str) -> (Option<String>, usize) {
    let (mut count, mut out, mut allocated, mut copied_until) =
        (0usize, String::new(), false, 0usize);
    for tok in Scanner::new(source) {
        let start = tok.slice.as_ptr() as usize - source.as_ptr() as usize;
        let end = start + tok.slice.len();
        match tok.kind {
            TokKind::StringLit
                if (tok.slice.starts_with('"') || tok.slice.starts_with('\''))
                    && tok.slice.contains('\\') =>
            {
                let (decoded, n) = decode_quoted_string_escapes(tok.slice);
                if n > 0 {
                    if !allocated {
                        out.reserve(source.len());
                        allocated = true;
                    }
                    out.push_str(&source[copied_until..start]);
                    out.push_str(&decoded);
                    copied_until = end;
                    count += n;
                }
            }
            TokKind::Number
                if tok.slice.starts_with("0x")
                    || tok.slice.starts_with("0X")
                    || tok.slice.starts_with("0b")
                    || tok.slice.starts_with("0B") =>
            {
                if let Some(num) = parse_luau_int(tok.slice) {
                    if !allocated {
                        out.reserve(source.len());
                        allocated = true;
                    }
                    out.push_str(&source[copied_until..start]);
                    let _ = write!(out, "{num}");
                    copied_until = end;
                    count += 1;
                }
            }
            _ => {}
        }
    }
    if !allocated {
        return (None, 0);
    }
    out.push_str(&source[copied_until..]);
    (Some(out), count)
}

#[allow(clippy::cast_possible_truncation)]
fn decode_quoted_string_escapes(lit: &str) -> (String, usize) {
    let bytes = lit.as_bytes();
    if bytes.len() < 2 {
        return (lit.to_owned(), 0);
    }
    let (quote, inner) = (bytes[0], &bytes[1..bytes.len() - 1]);
    let (mut decoded, mut i, mut changes) = (Vec::with_capacity(inner.len()), 0usize, 0usize);
    while i < inner.len() {
        if inner[i] != b'\\' || i + 1 >= inner.len() {
            decoded.push(inner[i]);
            i += 1;
            continue;
        }
        let next = inner[i + 1];
        if next.is_ascii_digit() {
            let (mut val, mut digits) = (0u16, 0usize);
            while digits < 3
                && i + 1 + digits < inner.len()
                && inner[i + 1 + digits].is_ascii_digit()
            {
                val = val * 10 + u16::from(inner[i + 1 + digits] - b'0');
                digits += 1;
            }
            if val <= 255 && is_safe_printable_byte(val as u8) {
                decoded.push(val as u8);
                changes += 1;
            } else {
                decoded.extend_from_slice(&inner[i..i + 1 + digits]);
            }
            i += 1 + digits;
        } else if (next == b'x' || next == b'X')
            && i + 3 < inner.len()
            && inner[i + 2].is_ascii_hexdigit()
            && inner[i + 3].is_ascii_hexdigit()
        {
            if let Ok(hs) = std::str::from_utf8(&inner[i + 2..i + 4])
                && let Ok(v) = u8::from_str_radix(hs, 16)
                && is_safe_printable_byte(v)
            {
                decoded.push(v);
                changes += 1;
            } else {
                decoded.extend_from_slice(&inner[i..i + 4]);
            }
            i += 4;
        } else if next == b'u'
            && inner.get(i + 2).copied() == Some(b'{')
            && let Some(rel_end) = inner[i + 3..].iter().position(|&b| b == b'}')
        {
            if let Ok(hs) = std::str::from_utf8(&inner[i + 3..i + 3 + rel_end])
                && let Ok(cp) = u32::from_str_radix(hs, 16)
                && let Some(ch) = char::from_u32(cp)
                && !ch.is_control()
                && ch != '\\'
                && ch != char::from(quote)
            {
                let mut buf = [0_u8; 4];
                decoded.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                changes += 1;
            } else {
                decoded.extend_from_slice(&inner[i..i + 4 + rel_end]);
            }
            i += 4 + rel_end;
        } else {
            decoded.push(b'\\');
            decoded.push(next);
            i += 2;
        }
    }
    if changes == 0 {
        return (String::new(), 0);
    }
    let mut out = String::with_capacity(decoded.len() + 2);
    out.push(char::from(quote));
    for &b in &decoded {
        if b == quote {
            out.push('\\');
        }
        out.push(char::from(b));
    }
    out.push(char::from(quote));
    (out, changes)
}

const fn is_safe_printable_byte(b: u8) -> bool {
    b >= 0x20 && b <= 0x7E && b != b'\\' && b != b'"' && b != b'\''
}

fn parse_luau_int(s: &str) -> Option<i64> {
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        i64::from_str_radix(bin, 2).ok()
    } else {
        clean.parse::<i64>().ok()
    }
}

fn parse_luau_f64(s: &str) -> Option<f64> {
    if let Some(i) = parse_luau_int(s) {
        #[allow(clippy::cast_precision_loss)]
        return Some(i as f64);
    }
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if clean.starts_with("0x")
        || clean.starts_with("0X")
        || clean.starts_with("0b")
        || clean.starts_with("0B")
    {
        return None;
    }
    clean.parse::<f64>().ok().filter(|v| v.is_finite())
}

#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn format_luau_f64(v: f64) -> Option<String> {
    if !v.is_finite() {
        return None;
    }
    let clean = if v == 0.0 { 0.0 } else { v };
    if clean.fract() == 0.0 && clean.abs() <= 9_007_199_254_740_991.0 {
        Some(format!("{}", clean as i64))
    } else {
        Some(format!("{clean}"))
    }
}

// ============================================================================
//  Scope & Token Helpers
// ============================================================================

fn collect_decl_counts<'a>(tokens: &[Tok<'a>]) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    let nt: Vec<Tok<'a>> = tokens
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    let mut i = 0usize;
    while i < nt.len() {
        let t = nt[i];
        let prev = i.checked_sub(1).map(|p| nt[p].slice);
        if t.kind == TokKind::Word && !matches!(prev, Some("." | ":")) {
            if t.slice == "local" {
                let is_local_fn = nt.get(i + 1).is_some_and(|x| x.slice == "function");
                let mut j = i + 1 + usize::from(is_local_fn);
                while j < nt.len() && nt[j].kind == TokKind::Word {
                    *counts.entry(nt[j].slice).or_insert(0) += 1;
                    j += 1;
                    if !is_local_fn && nt.get(j).is_some_and(|x| x.slice == ":") {
                        j += 1;
                        let mut td = 0usize;
                        while j < nt.len() {
                            if matches!(nt[j].slice, "(" | "{" | "<") {
                                td += 1;
                            } else if matches!(nt[j].slice, ")" | "}" | ">") {
                                if td == 0 {
                                    break;
                                }
                                td -= 1;
                            } else if td == 0
                                && (matches!(nt[j].slice, "," | "=" | ";")
                                    || (nt[j].kind == TokKind::Word
                                        && !matches!(
                                            j.checked_sub(1).map(|p| nt[p].slice),
                                            Some(":" | "." | "->" | "|" | "&" | "<")
                                        )))
                            {
                                break;
                            }
                            j += 1;
                        }
                    }
                    if nt.get(j).is_some_and(|x| x.slice == ",") {
                        j += 1;
                    } else {
                        break;
                    }
                }
            } else if t.slice == "for" {
                let mut j = i + 1;
                while j < nt.len() && nt[j].kind == TokKind::Word {
                    *counts.entry(nt[j].slice).or_insert(0) += 1;
                    j += 1;
                    if nt.get(j).is_some_and(|x| x.slice == ":") {
                        j += 1;
                        let mut td = 0usize;
                        while j < nt.len() {
                            if matches!(nt[j].slice, "(" | "{" | "<") {
                                td += 1;
                            } else if matches!(nt[j].slice, ")" | "}" | ">") && td > 0 {
                                td -= 1;
                            } else if td == 0 && matches!(nt[j].slice, "," | "=" | "in") {
                                break;
                            }
                            j += 1;
                        }
                    }
                    if nt.get(j).is_some_and(|x| x.slice == ",") {
                        j += 1;
                    } else {
                        break;
                    }
                }
            } else if t.slice == "function" {
                let mut j = i + 1;
                let from_local = prev == Some("local");
                while j < nt.len() && nt[j].slice != "(" {
                    if !from_local
                        && nt[j].kind == TokKind::Word
                        && !matches!(j.checked_sub(1).map(|p| nt[p].slice), Some("." | ":"))
                    {
                        *counts.entry(nt[j].slice).or_insert(0) += 1;
                    }
                    j += 1;
                }
                if nt.get(j).is_some_and(|x| x.slice == "(") {
                    j += 1;
                    let (mut td, mut in_t) = (0usize, false);
                    while j < nt.len() && !(nt[j].slice == ")" && td == 0) {
                        if in_t {
                            if matches!(nt[j].slice, "(" | "{" | "<") {
                                td += 1;
                            } else if matches!(nt[j].slice, ")" | "}" | ">") && td > 0 {
                                td -= 1;
                            } else if td == 0 && nt[j].slice == "," {
                                in_t = false;
                            }
                        } else if nt[j].slice == ":" {
                            in_t = true;
                        } else if nt[j].kind == TokKind::Word && nt[j].slice != "..." {
                            *counts.entry(nt[j].slice).or_insert(0) += 1;
                        }
                        j += 1;
                    }
                }
            }
        }
        i += 1;
    }
    counts
}

fn collect_mutated_globals<'a>(tokens: &[Tok<'a>]) -> HashSet<&'a str> {
    let mut out = HashSet::new();
    for (idx, tok) in tokens.iter().enumerate() {
        let prev = prev_sig_slice(tokens, idx);
        if tok.kind != TokKind::Word
            || matches!(prev, Some("." | ":" | "local" | "function"))
            || (matches!(prev, Some("{" | "," | ";")) && next_sig_slice(tokens, idx) == Some("="))
        {
            continue;
        }
        let is_assign = |op: Option<&str>| {
            matches!(
                op,
                Some("=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..=")
            )
        };
        if let Some((ni, nx)) = next_sig_with_idx(tokens, idx) {
            if is_assign(Some(nx.slice))
                || (nx.slice == "."
                    && next_sig_with_idx(tokens, ni)
                        .is_some_and(|(fi, _)| is_assign(next_sig_slice(tokens, fi))))
                || (nx.slice == "["
                    && find_matching_delim(tokens, ni, "[", "]")
                        .is_some_and(|c| is_assign(next_sig_slice(tokens, c))))
            {
                out.insert(tok.slice);
            }
        }
    }
    out
}

fn prev_sig_slice<'a>(tokens: &[Tok<'a>], mut idx: usize) -> Option<&'a str> {
    while idx > 0 {
        idx -= 1;
        if !matches!(tokens[idx].kind, TokKind::Whitespace | TokKind::Comment) {
            return Some(tokens[idx].slice);
        }
    }
    None
}

fn prev_sig_with_idx<'a>(tokens: &[Tok<'a>], mut idx: usize) -> Option<(usize, Tok<'a>)> {
    while idx > 0 {
        idx -= 1;
        if !matches!(tokens[idx].kind, TokKind::Whitespace | TokKind::Comment) {
            return Some((idx, tokens[idx]));
        }
    }
    None
}

fn next_sig_slice<'a>(tokens: &[Tok<'a>], mut idx: usize) -> Option<&'a str> {
    while idx + 1 < tokens.len() {
        idx += 1;
        if !matches!(tokens[idx].kind, TokKind::Whitespace | TokKind::Comment) {
            return Some(tokens[idx].slice);
        }
    }
    None
}

fn next_sig_with_idx<'a>(tokens: &[Tok<'a>], mut idx: usize) -> Option<(usize, Tok<'a>)> {
    while idx + 1 < tokens.len() {
        idx += 1;
        if !matches!(tokens[idx].kind, TokKind::Whitespace | TokKind::Comment) {
            return Some((idx, tokens[idx]));
        }
    }
    None
}

fn find_matching_delim(
    tokens: &[Tok<'_>],
    open_idx: usize,
    open_s: &str,
    close_s: &str,
) -> Option<usize> {
    let (mut depth, mut p) = (1usize, open_idx + 1);
    while p < tokens.len() {
        if tokens[p].slice == open_s {
            depth += 1;
        } else if tokens[p].slice == close_s {
            depth -= 1;
            if depth == 0 {
                return Some(p);
            }
        }
        p += 1;
    }
    None
}

fn skip_luau_return_type(tokens: &[Tok<'_>], colon_idx: usize) -> usize {
    let (mut p, mut depth) = (colon_idx + 1, 0usize);
    while p < tokens.len() {
        let t = tokens[p];
        if !matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            if matches!(t.slice, "(" | "{" | "<") {
                depth += 1;
            } else if matches!(t.slice, ")" | "}" | ">") {
                depth = depth.saturating_sub(1);
            } else if depth == 0 {
                let prev = prev_sig_slice(tokens, p);
                let cont = matches!(t.slice, ":" | "." | "->" | "|" | "&" | "?" | "<" | ">")
                    || (t.kind == TokKind::Word
                        && matches!(prev, Some(":" | "." | "->" | "|" | "&" | "<" | ",")));
                if !cont {
                    return p;
                }
            }
        }
        p += 1;
    }
    p
}

// ============================================================================
//  Pass 1A-2: Environment Table & Bracket Indexing Normalization
// ============================================================================

fn resolve_env_and_brackets(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);
    let mutated = collect_mutated_globals(&tokens);
    let (env_sh, g_sh, gf_sh) = (
        decls.contains_key("_ENV"),
        decls.contains_key("_G"),
        decls.contains_key("getfenv"),
    );

    let mut writes: HashMap<&str, usize> = HashMap::new();
    for (idx, tok) in tokens.iter().enumerate() {
        let prev = prev_sig_slice(&tokens, idx);
        if tok.kind == TokKind::Word
            && !matches!(prev, Some("." | ":" | "{" | "," | ";"))
            && matches!(
                next_sig_slice(&tokens, idx),
                Some("=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..=")
            )
        {
            *writes.entry(tok.slice).or_insert(0) += 1;
        }
    }

    let mut env_aliases: HashSet<&str> = HashSet::new();
    for _ in 0..4 {
        let mut added = false;
        for (i, tok) in tokens.iter().enumerate() {
            if tok.slice == "local"
                && !matches!(prev_sig_slice(&tokens, i), Some("." | ":"))
                && let Some((vi, vt)) = next_sig_with_idx(&tokens, i)
                && vt.kind == TokKind::Word
                && decls.get(vt.slice) == Some(&1)
                && writes.get(vt.slice) == Some(&1)
                && !mutated.contains(vt.slice)
                && !env_aliases.contains(vt.slice)
                && let Some((ei, et)) = next_sig_with_idx(&tokens, vi)
                && et.slice == "="
                && (is_env_root_rhs(&tokens, ei, env_sh, g_sh, gf_sh, &env_aliases)
                    || is_env_proxy_metatable(
                        &tokens,
                        ei,
                        env_sh,
                        g_sh,
                        gf_sh,
                        &env_aliases,
                        &decls,
                    ))
            {
                env_aliases.insert(vt.slice);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    let (mut out, mut changes, mut i) = (String::with_capacity(source.len()), 0usize, 0usize);
    while i < tokens.len() {
        let tok = tokens[i];
        let prev = prev_sig_slice(&tokens, i);
        let is_ref = tok.kind == TokKind::Word
            && !matches!(prev, Some("." | ":" | "local" | "function"))
            && !(matches!(prev, Some("{" | "," | ";")) && next_sig_slice(&tokens, i) == Some("="));

        if is_ref
            && ((tok.slice == "_ENV" && !env_sh)
                || (tok.slice == "_G" && !g_sh)
                || env_aliases.contains(tok.slice))
            && let Some((ident, end_i)) = match_env_member_access(&tokens, i)
        {
            out.push_str(&ident);
            changes += 1;
            i = end_i;
            continue;
        }
        if is_ref
            && tok.slice == "getfenv"
            && !gf_sh
            && let Some((oi, ot)) = next_sig_with_idx(&tokens, i)
            && ot.slice == "("
            && let Some(ci) = find_matching_delim(&tokens, oi, "(", ")")
            && is_zero_or_one_arg(&tokens[oi + 1..ci])
            && let Some((ident, end_i)) = match_env_member_access(&tokens, ci)
        {
            out.push_str(&ident);
            changes += 1;
            i = end_i;
            continue;
        }
        if tok.slice == "["
            && let Some((_, pt)) = prev_sig_with_idx(&tokens, i)
            && (matches!(pt.slice, ")" | "]")
                || (pt.kind == TokKind::Word && !is_luau_keyword(pt.slice)))
            && let Some((ki, kt)) = next_sig_with_idx(&tokens, i)
            && kt.kind == TokKind::StringLit
            && let Some((ci, ct)) = next_sig_with_idx(&tokens, ki)
            && ct.slice == "]"
            && let Some(ident) = unquote_simple_string(kt.slice)
            && is_valid_luau_ident(&ident)
        {
            out.push('.');
            out.push_str(&ident);
            changes += 1;
            i = ci + 1;
            continue;
        }
        out.push_str(tok.slice);
        i += 1;
    }
    if changes == 0 {
        (None, 0)
    } else {
        (Some(out), changes)
    }
}

fn is_zero_or_one_arg(slice: &[Tok<'_>]) -> bool {
    let args: Vec<Tok<'_>> = slice
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    args.is_empty() || (args.len() == 1 && matches!(parse_luau_int(args[0].slice), Some(0 | 1)))
}

fn is_env_root_rhs(
    tokens: &[Tok<'_>],
    eq_idx: usize,
    env_sh: bool,
    g_sh: bool,
    gf_sh: bool,
    env_aliases: &HashSet<&str>,
) -> bool {
    let Some(rhs_end) = find_any_rhs_end(tokens, eq_idx + 1) else {
        return false;
    };
    let sig: Vec<Tok<'_>> = tokens[eq_idx + 1..=rhs_end]
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    is_env_root_slice(&sig, env_sh, g_sh, gf_sh, env_aliases)
}

fn is_env_root_slice(
    mut sig: &[Tok<'_>],
    env_sh: bool,
    g_sh: bool,
    gf_sh: bool,
    env_aliases: &HashSet<&str>,
) -> bool {
    while sig.len() >= 2 && sig[0].slice == "(" && sig[sig.len() - 1].slice == ")" {
        let (mut d, mut wraps_all) = (0usize, true);
        for (idx, t) in sig.iter().enumerate() {
            if matches!(t.slice, "(" | "[" | "{") {
                d += 1;
            } else if matches!(t.slice, ")" | "]" | "}") {
                d = d.saturating_sub(1);
                if d == 0 && idx < sig.len() - 1 {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all {
            sig = &sig[1..sig.len() - 1];
        } else {
            break;
        }
    }
    if sig.is_empty() {
        return false;
    }

    let mut d = 0usize;
    for (i, t) in sig.iter().enumerate() {
        if matches!(t.slice, "(" | "[" | "{") {
            d += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            d = d.saturating_sub(1);
        } else if d == 0 && t.slice == "or" && i > 0 && i + 1 < sig.len() {
            return is_env_root_slice(&sig[..i], env_sh, g_sh, gf_sh, env_aliases)
                && is_env_root_slice(&sig[i + 1..], env_sh, g_sh, gf_sh, env_aliases);
        }
    }

    d = 0;
    for (i, t) in sig.iter().enumerate() {
        if matches!(t.slice, "(" | "[" | "{") {
            d += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            d = d.saturating_sub(1);
        } else if d == 0 && t.slice == "and" && i > 0 && i + 1 < sig.len() {
            let guard_ok = !gf_sh
                && ((sig[..i].len() == 1 && sig[0].slice == "getfenv")
                    || (sig[..i].len() >= 5
                        && sig[0].slice == "type"
                        && sig[1].slice == "("
                        && sig[2].slice == "getfenv"
                        && sig[3].slice == ")"));
            return guard_ok && is_env_root_slice(&sig[i + 1..], env_sh, g_sh, gf_sh, env_aliases);
        }
    }

    if sig.len() == 1 {
        return (!env_sh && sig[0].slice == "_ENV")
            || (!g_sh && sig[0].slice == "_G")
            || env_aliases.contains(sig[0].slice);
    }

    !gf_sh
        && sig.len() >= 3
        && sig[0].slice == "getfenv"
        && sig[1].slice == "("
        && sig[sig.len() - 1].slice == ")"
        && is_zero_or_one_arg(&sig[2..sig.len() - 1])
}

fn is_env_proxy_metatable(
    tokens: &[Tok<'_>],
    eq_idx: usize,
    env_sh: bool,
    g_sh: bool,
    gf_sh: bool,
    env_aliases: &HashSet<&str>,
    decls: &HashMap<&str, usize>,
) -> bool {
    if decls.contains_key("setmetatable") {
        return false;
    }
    let Some(rhs_end) = find_any_rhs_end(tokens, eq_idx + 1) else {
        return false;
    };
    let sig: Vec<Tok<'_>> = tokens[eq_idx + 1..=rhs_end]
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    if sig.len() < 8
        || sig[0].slice != "setmetatable"
        || sig[1].slice != "("
        || sig[sig.len() - 1].slice != ")"
    {
        return false;
    }

    let inner = &sig[2..sig.len() - 1];
    let (mut depth, mut comma_pos) = (0usize, None);
    for (i, t) in inner.iter().enumerate() {
        if matches!(t.slice, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && t.slice == "," {
            if comma_pos.is_some() {
                return false;
            }
            comma_pos = Some(i);
        }
    }
    let Some(c_pos) = comma_pos else {
        return false;
    };
    let (arg0, arg1) = (&inner[..c_pos], &inner[c_pos + 1..]);
    if arg0.len() != 2 || arg0[0].slice != "{" || arg0[1].slice != "}" {
        return false;
    }
    if arg1.len() < 5 || arg1[0].slice != "{" || arg1[arg1.len() - 1].slice != "}" {
        return false;
    }

    let mt_inner = &arg1[1..arg1.len() - 1];
    let (mut start, mut d) = (0usize, 0usize);
    for pos in 0..=mt_inner.len() {
        let is_sep = pos == mt_inner.len() || (d == 0 && matches!(mt_inner[pos].slice, "," | ";"));
        if !is_sep {
            if matches!(mt_inner[pos].slice, "(" | "[" | "{") {
                d += 1;
            } else if matches!(mt_inner[pos].slice, ")" | "]" | "}") {
                d = d.saturating_sub(1);
            }
            continue;
        }
        let field = &mt_inner[start..pos];
        start = pos + 1;
        let val_slice = if field.len() >= 3 && field[0].slice == "__index" && field[1].slice == "="
        {
            &field[2..]
        } else if field.len() >= 5
            && field[0].slice == "["
            && field[2].slice == "]"
            && field[3].slice == "="
            && unquote_simple_string(field[1].slice).as_deref() == Some("__index")
        {
            &field[4..]
        } else {
            continue;
        };

        if is_env_root_slice(val_slice, env_sh, g_sh, gf_sh, env_aliases) {
            return true;
        }
        if val_slice.len() >= 11
            && val_slice[0].slice == "function"
            && val_slice[1].slice == "("
            && val_slice[val_slice.len() - 1].slice == "end"
            && let Some(close_p) = val_slice.iter().position(|t| t.slice == ")")
        {
            let params = extract_fn_params(&val_slice[2..close_p]);
            let mut body = &val_slice[close_p + 1..val_slice.len() - 1];
            if body.first().is_some_and(|t| t.slice == ":") {
                let mut k = 1usize;
                while k < body.len() && body[k].slice != "return" {
                    k += 1;
                }
                body = &body[k..];
            }
            while body.last().is_some_and(|t| t.slice == ";") {
                body = &body[..body.len() - 1];
            }
            if params.len() == 2 && body.first().is_some_and(|t| t.slice == "return") {
                let mut ret_expr = &body[1..];
                while ret_expr.len() >= 2
                    && ret_expr[0].slice == "("
                    && ret_expr[ret_expr.len() - 1].slice == ")"
                {
                    ret_expr = &ret_expr[1..ret_expr.len() - 1];
                }
                if ret_expr.len() >= 4
                    && ret_expr.last().is_some_and(|t| t.slice == "]")
                    && let Some(open_b) = ret_expr.iter().rposition(|t| t.slice == "[")
                    && open_b + 2 == ret_expr.len() - 1
                    && ret_expr[open_b + 1].slice == params[1]
                    && is_env_root_slice(&ret_expr[..open_b], env_sh, g_sh, gf_sh, env_aliases)
                {
                    return true;
                }
                if ret_expr.len() >= 6
                    && ret_expr[0].slice == "rawget"
                    && ret_expr[1].slice == "("
                    && ret_expr[ret_expr.len() - 1].slice == ")"
                    && ret_expr[ret_expr.len() - 2].slice == params[1]
                    && ret_expr[ret_expr.len() - 3].slice == ","
                    && is_env_root_slice(
                        &ret_expr[2..ret_expr.len() - 3],
                        env_sh,
                        g_sh,
                        gf_sh,
                        env_aliases,
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

fn match_env_member_access(tokens: &[Tok<'_>], base_end: usize) -> Option<(String, usize)> {
    let (ai, at) = next_sig_with_idx(tokens, base_end)?;
    let is_assign = |op: Option<&str>| {
        matches!(
            op,
            Some("=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..=")
        )
    };
    if at.slice == "[" {
        let (ki, kt) = next_sig_with_idx(tokens, ai)?;
        let (ci, ct) = next_sig_with_idx(tokens, ki)?;
        if kt.kind == TokKind::StringLit
            && ct.slice == "]"
            && !is_assign(next_sig_slice(tokens, ci))
        {
            let id = unquote_simple_string(kt.slice)?;
            if is_valid_luau_ident(&id) {
                return Some((id, ci + 1));
            }
        }
    } else if at.slice == "." {
        let (fi, ft) = next_sig_with_idx(tokens, ai)?;
        if ft.kind == TokKind::Word
            && is_valid_luau_ident(ft.slice)
            && !is_assign(next_sig_slice(tokens, fi))
        {
            return Some((ft.slice.to_owned(), fi + 1));
        }
    }
    None
}

// ============================================================================
//  Pass 1A-3: Dead Store Elimination (DSE)
// ============================================================================

fn eliminate_dead_stores(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);

    #[derive(Clone)]
    struct Pending<'a> {
        var: &'a str,
        is_local: bool,
        start: usize,
        end: usize,
        depth: usize,
        has_cf: bool,
        dirty_read: bool,
    }

    let mut pending: Vec<Pending<'_>> = Vec::new();
    let mut remove: Vec<(usize, usize)> = Vec::new();
    let mut promote_local: HashSet<usize> = HashSet::new();
    let (mut depth, mut if_expr, mut i) = (0usize, 0usize, 0usize);

    let mark_reads = |pending: &mut Vec<Pending<'_>>, slice: &[Tok<'_>]| {
        for (off, t) in slice.iter().enumerate() {
            if t.kind == TokKind::Word
                && !matches!(prev_sig_slice(slice, off), Some("." | ":"))
                && !(matches!(prev_sig_slice(slice, off), Some("{" | "," | ";"))
                    && next_sig_slice(slice, off) == Some("="))
            {
                for p in pending.iter_mut() {
                    if p.var == t.slice {
                        p.dirty_read = true;
                    }
                }
            }
        }
    };

    while i < tokens.len() {
        let tok = tokens[i];
        if matches!(tok.kind, TokKind::Whitespace | TokKind::Comment) {
            i += 1;
            continue;
        }
        let prev = prev_sig_slice(&tokens, i);
        let is_kw = tok.kind == TokKind::Word && !matches!(prev, Some("." | ":"));
        if is_kw {
            match tok.slice {
                "if" => {
                    if is_ternary_if_token(&tokens, i)
                        || (if_expr > 0 && matches!(prev, Some("then" | "else")))
                    {
                        if_expr += 1;
                    } else {
                        pending.iter_mut().for_each(|p| p.has_cf = true);
                        depth += 1;
                    }
                    i += 1;
                    continue;
                }
                "do" | "function" | "repeat" => {
                    pending.iter_mut().for_each(|p| p.has_cf = true);
                    depth += 1;
                    i += 1;
                    continue;
                }
                "elseif" if if_expr == 0 => {
                    pending.retain(|p| p.depth < depth);
                    pending.iter_mut().for_each(|p| p.has_cf = true);
                    i += 1;
                    continue;
                }
                "else" => {
                    if if_expr > 0 {
                        if_expr -= 1;
                    } else {
                        pending.retain(|p| p.depth < depth);
                        pending.iter_mut().for_each(|p| p.has_cf = true);
                    }
                    i += 1;
                    continue;
                }
                "end" | "until" => {
                    pending.retain(|p| p.depth < depth);
                    depth = depth.saturating_sub(1);
                    pending.iter_mut().for_each(|p| p.has_cf = true);
                    i += 1;
                    continue;
                }
                "while" | "for" | "return" | "break" | "continue" => {
                    pending.iter_mut().for_each(|p| p.has_cf = true);
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }

        if is_kw
            && tok.slice == "local"
            && let Some((ni, nt)) = next_sig_with_idx(&tokens, i)
            && nt.kind == TokKind::Word
        {
            let nx = next_sig_with_idx(&tokens, ni);
            if let Some((eq_i, eq_t)) = nx
                && eq_t.slice == "="
                && let Some(rhs_end) = find_any_rhs_end(&tokens, eq_i + 1)
            {
                let rhs = &tokens[eq_i + 1..=rhs_end];
                if !slice_mentions_ident(rhs, nt.slice)
                    && let Some(pos) = pending
                        .iter()
                        .rposition(|p| p.var == nt.slice && p.depth == depth && p.is_local)
                {
                    let prev_s = pending.remove(pos);
                    if !prev_s.dirty_read {
                        remove.push((prev_s.start, prev_s.end));
                    }
                }
                mark_reads(&mut pending, rhs);
                if is_pure_initializer(rhs, &decls) {
                    pending.push(Pending {
                        var: nt.slice,
                        is_local: true,
                        start: i,
                        end: rhs_end,
                        depth,
                        has_cf: false,
                        dirty_read: false,
                    });
                }
                i = rhs_end + 1;
                continue;
            } else if nx.is_none_or(|(_, nxt)| {
                !matches!(nxt.slice, "," | ":" | "(" | "=" | ".") && !fmt_can_continue_stmt(nt, nxt)
            }) {
                pending.push(Pending {
                    var: nt.slice,
                    is_local: true,
                    start: i,
                    end: ni,
                    depth,
                    has_cf: false,
                    dirty_read: false,
                });
                i = ni + 1;
                continue;
            }
        }

        if tok.kind == TokKind::Word
            && !matches!(prev, Some("." | ":" | "local" | "function" | "for"))
            && prev.is_none_or(|ps| {
                matches!(ps, ";" | "then" | "do" | "else" | "repeat")
                    || prev_sig_with_idx(&tokens, i)
                        .is_some_and(|(_, pt)| !fmt_can_continue_stmt(pt, tok))
            })
            && let Some((eq_i, eq_t)) = next_sig_with_idx(&tokens, i)
            && eq_t.slice == "="
            && let Some(rhs_end) = find_any_rhs_end(&tokens, eq_i + 1)
        {
            let rhs = &tokens[eq_i + 1..=rhs_end];
            let mut promoted = false;
            if !slice_mentions_ident(rhs, tok.slice)
                && let Some(pos) = pending
                    .iter()
                    .rposition(|p| p.var == tok.slice && p.depth == depth)
            {
                let p = &pending[pos];
                if !p.dirty_read && (p.is_local || !p.has_cf) {
                    let old = pending.remove(pos);
                    remove.push((old.start, old.end));
                    if old.is_local {
                        promote_local.insert(i);
                        promoted = true;
                    }
                } else {
                    pending.remove(pos);
                }
            }
            mark_reads(&mut pending, rhs);
            if is_pure_initializer(rhs, &decls) {
                pending.push(Pending {
                    var: tok.slice,
                    is_local: promoted,
                    start: i,
                    end: rhs_end,
                    depth,
                    has_cf: false,
                    dirty_read: false,
                });
            }
            i = rhs_end + 1;
            continue;
        }

        if tok.kind == TokKind::Word
            && !matches!(prev, Some("." | ":"))
            && !(matches!(prev, Some("{" | "," | ";")) && next_sig_slice(&tokens, i) == Some("="))
        {
            for p in &mut pending {
                if p.var == tok.slice {
                    p.dirty_read = true;
                }
            }
        }
        i += 1;
    }

    if remove.is_empty() {
        return (None, 0);
    }
    remove.sort_by_key(|r| r.0);
    let mut clean: Vec<(usize, usize)> = Vec::with_capacity(remove.len());
    for (s, e) in remove {
        if clean.last().is_none_or(|&(_, pe)| s > pe) {
            clean.push((s, e));
        }
    }

    let (mut out, mut ri, mut ti) = (String::with_capacity(source.len()), 0usize, 0usize);
    while ti < tokens.len() {
        if ri < clean.len() && ti == clean[ri].0 {
            ti = clean[ri].1 + 1;
            ri += 1;
            if ti < tokens.len() && tokens[ti].slice == ";" {
                ti += 1;
            }
            continue;
        }
        if promote_local.contains(&ti) {
            out.push_str("local ");
        }
        out.push_str(tokens[ti].slice);
        ti += 1;
    }
    (Some(out), clean.len())
}

fn slice_mentions_ident(slice: &[Tok<'_>], ident: &str) -> bool {
    slice.iter().enumerate().any(|(i, t)| {
        t.kind == TokKind::Word
            && t.slice == ident
            && !matches!(prev_sig_slice(slice, i), Some("." | ":"))
            && !(matches!(prev_sig_slice(slice, i), Some("{" | "," | ";"))
                && next_sig_slice(slice, i) == Some("="))
    })
}

fn find_any_rhs_end(tokens: &[Tok<'_>], rhs_start: usize) -> Option<usize> {
    let (mut p, mut depth, mut last_sig) = (rhs_start, 0usize, None);
    while p < tokens.len() {
        let t = tokens[p];
        if matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            p += 1;
            continue;
        }
        if matches!(t.slice, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            if depth == 0 {
                break;
            }
            depth -= 1;
        } else if depth == 0 {
            if t.slice == ";" || matches!(t.slice, "else" | "elseif" | "end" | "until") {
                break;
            }
            if t.slice == "," {
                return None;
            }
            if t.kind == TokKind::Word
                && t.slice == "function"
                && let Some((oi, ot)) = next_sig_with_idx(tokens, p)
                && ot.slice == "("
                && let Some(ci) = find_matching_delim(tokens, oi, "(", ")")
            {
                let bs = match next_sig_with_idx(tokens, ci) {
                    Some((col, ct)) if ct.slice == ":" => skip_luau_return_type(tokens, col),
                    _ => ci + 1,
                };
                if let Some((_, fn_end)) = find_matching_if_end(tokens, bs) {
                    last_sig = Some(fn_end);
                    p = fn_end + 1;
                    continue;
                }
            }
            if let Some(prev_i) = last_sig
                && !fmt_can_continue_stmt(tokens[prev_i], t)
            {
                break;
            }
        }
        last_sig = Some(p);
        p += 1;
    }
    last_sig
}

// ============================================================================
//  Pass 1B: Constant Table & Global/Library Alias Propagation
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TableKey {
    Int(i64),
    Str(String),
}

fn propagate_constant_tables(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);
    let mutated_g = collect_mutated_globals(&tokens);
    let mut defs: HashMap<&str, (usize, usize, HashMap<TableKey, String>)> = HashMap::new();
    let mut bad: HashSet<&str> = HashSet::new();

    for (i, tok) in tokens.iter().enumerate() {
        if tok.slice == "local"
            && !matches!(prev_sig_slice(&tokens, i), Some("." | ":"))
            && let Some((ni, nt)) = next_sig_with_idx(&tokens, i)
            && nt.kind == TokKind::Word
            && decls.get(nt.slice) == Some(&1)
            && let Some((ei, et)) = next_sig_with_idx(&tokens, ni)
            && et.slice == "="
            && let Some((bi, bt)) = next_sig_with_idx(&tokens, ei)
            && bt.slice == "{"
            && let Some((end_b, map)) = parse_pure_table_entries(&tokens, bi, &decls, &mutated_g)
            && !map.is_empty()
        {
            defs.insert(nt.slice, (i, end_b, map));
        }
    }
    if defs.is_empty() {
        return (None, 0);
    }

    let is_assign = |op: Option<&str>| {
        matches!(
            op,
            Some("=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..=")
        )
    };
    for (idx, tok) in tokens.iter().enumerate() {
        let Some(&(ds, de, _)) = defs.get(tok.slice) else {
            continue;
        };
        if (idx >= ds && idx <= de)
            || matches!(prev_sig_slice(&tokens, idx), Some("." | ":"))
            || (matches!(prev_sig_slice(&tokens, idx), Some("{" | "," | ";"))
                && next_sig_slice(&tokens, idx) == Some("="))
        {
            continue;
        }
        let ok = match next_sig_with_idx(&tokens, idx) {
            Some((bi, br)) if br.slice == "[" => find_matching_delim(&tokens, bi, "[", "]")
                .is_some_and(|c| !is_assign(next_sig_slice(&tokens, c))),
            Some((di, dot)) if dot.slice == "." => {
                next_sig_with_idx(&tokens, di).is_some_and(|(fi, ft)| {
                    ft.kind == TokKind::Word && !is_assign(next_sig_slice(&tokens, fi))
                })
            }
            _ => false,
        };
        if !ok {
            bad.insert(tok.slice);
        }
    }
    defs.retain(|k, _| !bad.contains(k));
    if defs.is_empty() {
        return (None, 0);
    }

    let (mut out, mut reps, mut idx) = (String::with_capacity(source.len()), 0usize, 0usize);
    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok.kind == TokKind::Word
            && !matches!(prev_sig_slice(&tokens, idx), Some("." | ":"))
            && !(matches!(prev_sig_slice(&tokens, idx), Some("{" | "," | ";"))
                && next_sig_slice(&tokens, idx) == Some("="))
            && let Some(&(ds, de, ref entries)) = defs.get(tok.slice)
            && !(idx >= ds && idx <= de)
        {
            if let Some((bi, br)) = next_sig_with_idx(&tokens, idx)
                && br.slice == "["
                && let Some((ki, kt)) = next_sig_with_idx(&tokens, bi)
                && let Some((ci, ct)) = next_sig_with_idx(&tokens, ki)
                && ct.slice == "]"
            {
                let key = if kt.kind == TokKind::Number {
                    parse_luau_int(kt.slice).map(TableKey::Int)
                } else if kt.kind == TokKind::StringLit {
                    unquote_simple_string(kt.slice).map(TableKey::Str)
                } else {
                    None
                };
                if let Some(k) = key
                    && let Some(val) = entries.get(&k)
                {
                    out.push_str(val);
                    reps += 1;
                    idx = ci + 1;
                    continue;
                }
            } else if let Some((di, dot)) = next_sig_with_idx(&tokens, idx)
                && dot.slice == "."
                && let Some((fi, ft)) = next_sig_with_idx(&tokens, di)
                && ft.kind == TokKind::Word
                && let Some(val) = entries.get(&TableKey::Str(ft.slice.to_owned()))
            {
                out.push_str(val);
                reps += 1;
                idx = fi + 1;
                continue;
            }
        }
        out.push_str(tok.slice);
        idx += 1;
    }
    if reps == 0 {
        (None, 0)
    } else {
        (Some(out), reps)
    }
}

fn parse_pure_table_entries(
    tokens: &[Tok<'_>],
    open_b: usize,
    decls: &HashMap<&str, usize>,
    mutated_g: &HashSet<&str>,
) -> Option<(usize, HashMap<TableKey, String>)> {
    let close_b = find_matching_delim(tokens, open_b, "{", "}")?;
    let sig: Vec<Tok<'_>> = tokens[open_b + 1..close_b]
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    let (mut map, mut arr_idx, mut pos) = (HashMap::new(), 1i64, 0usize);

    while pos < sig.len() {
        if matches!(sig[pos].slice, "," | ";") {
            pos += 1;
            continue;
        }
        let f_start = pos;
        let mut depth = 0usize;
        while pos < sig.len() {
            let s = sig[pos].slice;
            if matches!(s, "(" | "[" | "{") {
                depth += 1;
            } else if matches!(s, ")" | "]" | "}") {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && matches!(s, "," | ";") {
                break;
            }
            pos += 1;
        }
        let field = &sig[f_start..pos];
        if field.is_empty() {
            continue;
        }
        let (key, val_s) = if field.len() >= 5
            && field[0].slice == "["
            && field[2].slice == "]"
            && field[3].slice == "="
        {
            let k = if field[1].kind == TokKind::Number {
                TableKey::Int(parse_luau_int(field[1].slice)?)
            } else if field[1].kind == TokKind::StringLit {
                TableKey::Str(unquote_simple_string(field[1].slice)?)
            } else {
                return None;
            };
            (k, &field[4..])
        } else if field.len() >= 3 && field[0].kind == TokKind::Word && field[1].slice == "=" {
            (TableKey::Str(field[0].slice.to_owned()), &field[2..])
        } else {
            let k = TableKey::Int(arr_idx);
            arr_idx += 1;
            (k, field)
        };

        let val_str = if val_s.len() == 1 {
            let t = val_s[0];
            if matches!(t.kind, TokKind::Number | TokKind::StringLit)
                || matches!(t.slice, "true" | "false" | "nil")
            {
                t.slice.to_owned()
            } else if t.kind == TokKind::Word
                && is_safe_global_alias_root(t.slice)
                && !decls.contains_key(t.slice)
                && !mutated_g.contains(t.slice)
            {
                t.slice.to_owned()
            } else {
                return None;
            }
        } else if val_s.len() == 2 && val_s[0].slice == "-" && val_s[1].kind == TokKind::Number {
            format!("-{}", val_s[1].slice)
        } else if val_s.len() >= 3
            && val_s.len() % 2 == 1
            && is_safe_global_alias_root(val_s[0].slice)
            && !decls.contains_key(val_s[0].slice)
            && !mutated_g.contains(val_s[0].slice)
        {
            let mut path = val_s[0].slice.to_owned();
            for pair in val_s[1..].chunks_exact(2) {
                if pair[0].slice != "." || pair[1].kind != TokKind::Word {
                    return None;
                }
                path.push('.');
                path.push_str(pair[1].slice);
            }
            path
        } else {
            return None;
        };
        map.insert(key, val_str);
    }
    Some((close_b, map))
}

fn propagate_immutable_constants(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);
    let mutated_g = collect_mutated_globals(&tokens);
    let mut writes: HashMap<&str, usize> = HashMap::new();
    let mut consts: HashMap<&str, String> = HashMap::new();

    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind != TokKind::Word {
            continue;
        }
        let prev = prev_sig_slice(&tokens, idx);
        if matches!(
            next_sig_slice(&tokens, idx),
            Some("=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..=")
        ) && !matches!(prev, Some("." | ":" | "{" | "," | ";"))
        {
            *writes.entry(tok.slice).or_insert(0) += 1;
        }
        if tok.slice == "local"
            && !matches!(prev, Some("." | ":"))
            && let Some((vi, vt)) = next_sig_with_idx(&tokens, idx)
            && vt.kind == TokKind::Word
            && let Some((ei, et)) = next_sig_with_idx(&tokens, vi)
            && et.slice == "="
            && let Some((rhs_s, _)) = extract_const_or_alias(&tokens, ei, &decls, &mutated_g)
        {
            consts.insert(vt.slice, rhs_s);
        }
    }

    consts.retain(|n, _| writes.get(n) == Some(&1) && decls.get(n) == Some(&1));
    if consts.is_empty() {
        return (None, 0);
    }

    let (mut out, mut reps) = (String::with_capacity(source.len()), 0usize);
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Word
            && let Some(lit) = consts.get(tok.slice)
        {
            let prev = prev_sig_slice(&tokens, idx);
            let next = next_sig_slice(&tokens, idx);
            if !(prev == Some("local") && next == Some("="))
                && !matches!(prev, Some("." | ":" | "function"))
                && !(matches!(prev, Some("{" | "," | ";")) && next == Some("="))
            {
                out.push_str(lit);
                reps += 1;
                continue;
            }
        }
        out.push_str(tok.slice);
    }
    if reps == 0 {
        (None, 0)
    } else {
        (Some(out), reps)
    }
}

fn extract_const_or_alias(
    tokens: &[Tok<'_>],
    eq_idx: usize,
    decls: &HashMap<&str, usize>,
    mutated_g: &HashSet<&str>,
) -> Option<(String, usize)> {
    if let Some(s) = extract_simple_const_rhs(tokens, eq_idx) {
        return Some(s);
    }
    let (fi, ft) = next_sig_with_idx(tokens, eq_idx)?;
    if ft.kind != TokKind::Word
        || !is_safe_global_alias_root(ft.slice)
        || decls.contains_key(ft.slice)
        || mutated_g.contains(ft.slice)
    {
        return None;
    }
    let (mut path, mut cur_end) = (ft.slice.to_owned(), fi);
    while let Some((di, dt)) = next_sig_with_idx(tokens, cur_end) {
        if dt.slice != "." {
            break;
        }
        let (fld_i, fld_t) = next_sig_with_idx(tokens, di)?;
        if fld_t.kind != TokKind::Word {
            return None;
        }
        path.push('.');
        path.push_str(fld_t.slice);
        cur_end = fld_i;
    }
    let after = next_sig_with_idx(tokens, cur_end).map(|(_, t)| t);
    if after.is_some_and(|t| {
        matches!(
            t.slice,
            "(" | "["
                | "{"
                | ":"
                | "+"
                | "-"
                | "*"
                | "/"
                | "//"
                | "%"
                | "^"
                | ".."
                | ","
                | "and"
                | "or"
                | "=="
                | "~="
                | "<"
                | "<="
                | ">"
                | ">="
        ) || t.kind == TokKind::StringLit
    }) {
        return None;
    }
    Some((path, cur_end + 1))
}

fn propagate_sequential_constants(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);
    let mut escaped: HashSet<&str> = HashSet::new();
    let mut fn_depth = 0usize;
    for (i, t) in tokens.iter().enumerate() {
        if t.kind == TokKind::Word && !matches!(prev_sig_slice(&tokens, i), Some("." | ":")) {
            if t.slice == "function" {
                fn_depth += 1;
            } else if t.slice == "end" && fn_depth > 0 {
                fn_depth -= 1;
            } else if fn_depth > 0 && decls.get(t.slice) == Some(&1) {
                escaped.insert(t.slice);
            }
        }
    }

    let (mut env, mut out, mut reps, mut pdepth, mut idx) = (
        HashMap::<&str, String>::new(),
        String::with_capacity(source.len()),
        0usize,
        0usize,
        0usize,
    );
    while idx < tokens.len() {
        let tok = tokens[idx];
        if matches!(tok.slice, "(" | "[" | "{") {
            pdepth += 1;
        } else if matches!(tok.slice, ")" | "]" | "}") {
            pdepth = pdepth.saturating_sub(1);
        }
        let prev = prev_sig_slice(&tokens, idx);
        if tok.kind == TokKind::Word
            && !matches!(prev, Some("." | ":"))
            && matches!(
                tok.slice,
                "while"
                    | "for"
                    | "until"
                    | "then"
                    | "do"
                    | "else"
                    | "elseif"
                    | "repeat"
                    | "function"
                    | "end"
            )
        {
            env.clear();
        }
        if pdepth == 0 && tok.kind == TokKind::Word && !matches!(prev, Some("." | ":")) {
            if tok.slice == "local"
                && let Some((vi, vt)) = next_sig_with_idx(&tokens, idx)
                && vt.kind == TokKind::Word
                && decls.get(vt.slice) == Some(&1)
                && !escaped.contains(vt.slice)
                && let Some((ei, et)) = next_sig_with_idx(&tokens, vi)
                && et.slice == "="
            {
                if let Some((lit, end_i)) = extract_simple_const_rhs(&tokens, ei) {
                    env.insert(vt.slice, lit);
                    tokens[idx..end_i]
                        .iter()
                        .for_each(|t| out.push_str(t.slice));
                    idx = end_i;
                    continue;
                }
                env.remove(vt.slice);
            } else if decls.get(tok.slice) == Some(&1)
                && !escaped.contains(tok.slice)
                && let Some((ei, et)) = next_sig_with_idx(&tokens, idx)
                && matches!(
                    et.slice,
                    "=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..="
                )
            {
                if et.slice == "="
                    && let Some((lit, end_i)) = extract_simple_const_rhs(&tokens, ei)
                {
                    env.insert(tok.slice, lit);
                    tokens[idx..end_i]
                        .iter()
                        .for_each(|t| out.push_str(t.slice));
                    idx = end_i;
                    continue;
                }
                env.remove(tok.slice);
            } else if let Some(lit) = env.get(tok.slice) {
                let next = next_sig_slice(&tokens, idx);
                let tbl_k = matches!(prev, Some("{" | "," | ";")) && next == Some("=");
                let lhs = matches!(
                    next,
                    Some("=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..=")
                );
                if !tbl_k && !lhs {
                    out.push_str(lit);
                    reps += 1;
                    idx += 1;
                    continue;
                }
            }
        } else if tok.kind == TokKind::Word
            && !matches!(prev, Some("." | ":"))
            && let Some(lit) = env.get(tok.slice)
            && !(matches!(prev, Some("{" | "," | ";")) && next_sig_slice(&tokens, idx) == Some("="))
        {
            out.push_str(lit);
            reps += 1;
            idx += 1;
            continue;
        }
        out.push_str(tok.slice);
        idx += 1;
    }
    if reps == 0 {
        (None, 0)
    } else {
        (Some(out), reps)
    }
}

fn extract_simple_const_rhs(tokens: &[Tok<'_>], eq_idx: usize) -> Option<(String, usize)> {
    let (vi, vt) = next_sig_with_idx(tokens, eq_idx)?;
    let (lit, end_i) = if (matches!(vt.kind, TokKind::Number | TokKind::StringLit)
        || matches!(vt.slice, "true" | "false" | "nil"))
        && vt.slice.len() <= 96
    {
        (vt.slice.to_owned(), vi + 1)
    } else if vt.slice == "-"
        && let Some((ni, nt)) = next_sig_with_idx(tokens, vi)
        && nt.kind == TokKind::Number
    {
        (format!("-{}", nt.slice), ni + 1)
    } else {
        return None;
    };
    let after = next_sig_slice(tokens, end_i - 1);
    if matches!(
        after,
        Some(
            "+" | "-"
                | "*"
                | "/"
                | "//"
                | "%"
                | "^"
                | ".."
                | ","
                | "."
                | ":"
                | "and"
                | "or"
                | "=="
                | "~="
                | "<"
                | "<="
                | ">"
                | ">="
        )
    ) {
        return None;
    }
    Some((lit, end_i))
}

// ============================================================================
//  Pass 1C: Constant Folding (Math, Bit32, String, Table, Precedence Ops, Ternary)
// ============================================================================

fn fold_expressions_to_fixpoint(source: &str) -> (Option<String>, usize) {
    let (mut cur, mut total) = (source.to_owned(), 0usize);
    for _ in 0..8 {
        if let (Some(next), n) = fold_expressions_and_intrinsics(&cur) {
            cur = next;
            total += n;
        } else {
            break;
        }
    }
    if total == 0 {
        (None, 0)
    } else {
        (Some(cur), total)
    }
}

fn fold_expressions_and_intrinsics(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let (mut out, mut folds, mut i) = (String::with_capacity(source.len()), 0usize, 0usize);

    while i < tokens.len() {
        let tok = tokens[i];
        let prev = prev_sig_slice(&tokens, i);
        let not_mem = !matches!(prev, Some("." | ":"));

        if tok.kind == TokKind::Word
            && not_mem
            && matches!(tok.slice, "tonumber" | "tostring")
            && let Some((res, next_i)) = try_fold_cast_call(&tokens, i)
        {
            out.push_str(&res);
            folds += 1;
            i = next_i;
            continue;
        }
        if tok.kind == TokKind::Word
            && not_mem
            && matches!(tok.slice, "string" | "table" | "bit32" | "math")
            && let Some((res, next_i)) = try_fold_intrinsic_call(&tokens, i)
        {
            out.push_str(&res);
            folds += 1;
            i = next_i;
            continue;
        }
        if tok.kind == TokKind::Word
            && tok.slice == "if"
            && is_ternary_if_token(&tokens, i)
            && let Some((res, next_i)) = try_fold_ternary_if_expr(&tokens, i)
        {
            out.push_str(&res);
            folds += 1;
            i = next_i;
            continue;
        }
        if tok.slice == "("
            && !matches!(
                prev,
                Some(w) if w.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !matches!(w, "return" | "if" | "elseif" | "while" | "until" | "not" | "and" | "or")
            )
            && !matches!(prev, Some(")" | "]"))
            && let Some((val, ci)) = try_unwrap_paren_literal(&tokens, i)
        {
            out.push_str(&val);
            folds += 1;
            i = ci + 1;
            continue;
        }
        if tok.slice == "not"
            && not_mem
            && let Some((bi, bt)) = next_sig_with_idx(&tokens, i)
            && let Some(truthy) = literal_truthiness(bt)
            && next_sig_slice(&tokens, bi).is_none_or(|a| binop_prec(a).is_none_or(|p| p < 7))
        {
            out.push_str(if truthy { "false" } else { "true" });
            folds += 1;
            i = bi + 1;
            continue;
        }
        if tok.slice == "#"
            && prev.is_none_or(is_unary_prev)
            && let Some((si, st)) = next_sig_with_idx(&tokens, i)
            && st.kind == TokKind::StringLit
            && let Some(inner) = unquote_simple_string(st.slice)
        {
            let _ = write!(out, "{}", inner.len());
            folds += 1;
            i = si + 1;
            continue;
        }
        if tok.slice == "-"
            && prev.is_none_or(is_unary_prev)
            && let Some((ni, nt)) = next_sig_with_idx(&tokens, i)
            && nt.kind == TokKind::Number
            && let Some((res, end_i)) = try_fold_binary_from(&tokens, Some(i), ni)
        {
            out.push_str(&res);
            folds += 1;
            i = end_i;
            continue;
        }
        if tok.kind == TokKind::Number
            && !prev_sig_with_idx(&tokens, i).is_some_and(|(mi, mt)| {
                mt.slice == "-" && prev_sig_slice(&tokens, mi).is_none_or(is_unary_prev)
            })
            && let Some((res, end_i)) = try_fold_binary_from(&tokens, None, i)
        {
            out.push_str(&res);
            folds += 1;
            i = end_i;
            continue;
        }
        if (tok.kind == TokKind::StringLit || matches!(tok.slice, "true" | "false" | "nil"))
            && let Some((res, end_i)) = try_fold_non_numeric_binary(&tokens, i)
        {
            out.push_str(&res);
            folds += 1;
            i = end_i;
            continue;
        }
        out.push_str(tok.slice);
        i += 1;
    }
    if folds == 0 {
        (None, 0)
    } else {
        (Some(out), folds)
    }
}

fn binop_prec(op: &str) -> Option<u8> {
    match op {
        "or" => Some(1),
        "and" => Some(2),
        "<" | "<=" | ">" | ">=" | "~=" | "==" => Some(3),
        ".." => Some(4),
        "+" | "-" => Some(5),
        "*" | "/" | "//" | "%" => Some(6),
        "^" => Some(8),
        _ => None,
    }
}

fn is_right_assoc(op: &str) -> bool {
    matches!(op, "^" | "..")
}

fn literal_truthiness(tok: Tok<'_>) -> Option<bool> {
    if matches!(tok.slice, "false" | "nil") {
        Some(false)
    } else if tok.slice == "true" || matches!(tok.kind, TokKind::Number | TokKind::StringLit) {
        Some(true)
    } else {
        None
    }
}

fn try_unwrap_paren_literal(tokens: &[Tok<'_>], open_idx: usize) -> Option<(String, usize)> {
    let (vi, val) = next_sig_with_idx(tokens, open_idx)?;
    let (lit, ci) = if matches!(val.kind, TokKind::Number | TokKind::StringLit)
        || matches!(val.slice, "true" | "false" | "nil")
    {
        let (ci, close) = next_sig_with_idx(tokens, vi)?;
        if close.slice != ")" {
            return None;
        }
        (val.slice.to_owned(), ci)
    } else if val.slice == "-"
        && let Some((ni, num)) = next_sig_with_idx(tokens, vi)
        && num.kind == TokKind::Number
        && let Some((ci, close)) = next_sig_with_idx(tokens, ni)
        && close.slice == ")"
    {
        (format!("-{}", num.slice), ci)
    } else {
        return None;
    };

    let after = next_sig_with_idx(tokens, ci).map(|(_, t)| t);
    if after.is_some_and(|t| {
        matches!(t.slice, "." | ":" | "[" | "(" | "{")
            || t.kind == TokKind::StringLit
            || (lit.starts_with('-') && t.slice == "^")
    }) {
        return None;
    }
    Some((lit, ci))
}

fn try_fold_binary_from(
    tokens: &[Tok<'_>],
    minus_idx: Option<usize>,
    num_idx: usize,
) -> Option<(String, usize)> {
    let start = minus_idx.unwrap_or(num_idx);
    if matches!(prev_sig_slice(tokens, start), Some("." | ":" | "#")) {
        return None;
    }
    let (op_i, op_t) = next_sig_with_idx(tokens, num_idx)?;
    let op_p = binop_prec(op_t.slice)?;
    if minus_idx.is_some() && op_t.slice == "^" {
        return None;
    }
    if let Some(prev) = prev_sig_slice(tokens, start) {
        if (matches!(prev, "not" | "#")
            || (prev == "-"
                && prev_sig_with_idx(tokens, start)
                    .is_some_and(|(pi, _)| prev_sig_slice(tokens, pi).is_none_or(is_unary_prev))))
            && op_p < 7
        {
            return None;
        }
        if let Some(pp) = binop_prec(prev)
            && (pp > op_p || (pp == op_p && !is_right_assoc(op_t.slice)))
        {
            return None;
        }
    }

    let (r1_i, r1) = next_sig_with_idx(tokens, op_i)?;
    let (b, rhs_end) = if r1.kind == TokKind::Number {
        (parse_luau_f64(r1.slice)?, r1_i)
    } else if r1.slice == "-"
        && let Some((rn_i, rn)) = next_sig_with_idx(tokens, r1_i)
        && rn.kind == TokKind::Number
    {
        (-parse_luau_f64(rn.slice)?, rn_i)
    } else {
        return None;
    };

    if let Some((_, after)) = next_sig_with_idx(tokens, rhs_end) {
        if matches!(after.slice, "." | ":" | "(" | "[" | "{") || after.kind == TokKind::StringLit {
            return None;
        }
        if let Some(ap) = binop_prec(after.slice)
            && (ap > op_p || (ap == op_p && is_right_assoc(op_t.slice)))
        {
            return None;
        }
    }

    let mut a = parse_luau_f64(tokens[num_idx].slice)?;
    if minus_idx.is_some() {
        a = -a;
    }
    #[allow(clippy::float_cmp)]
    let out = match op_t.slice {
        "+" => format_luau_f64(a + b)?,
        "-" => format_luau_f64(a - b)?,
        "*" => format_luau_f64(a * b)?,
        "/" if b != 0.0 => format_luau_f64(a / b)?,
        "//" if b != 0.0 => format_luau_f64((a / b).floor())?,
        "%" if b != 0.0 => format_luau_f64(a - (a / b).floor() * b)?,
        "^" => format_luau_f64(a.powf(b))?,
        "==" => (a == b).to_string(),
        "~=" => (a != b).to_string(),
        "<" => (a < b).to_string(),
        "<=" => (a <= b).to_string(),
        ">" => (a > b).to_string(),
        ">=" => (a >= b).to_string(),
        _ => return None,
    };
    Some((out, rhs_end + 1))
}

fn try_fold_non_numeric_binary(tokens: &[Tok<'_>], lhs_idx: usize) -> Option<(String, usize)> {
    let lhs = tokens[lhs_idx];
    if matches!(
        prev_sig_slice(tokens, lhs_idx),
        Some("." | ":" | "not" | "#")
    ) {
        return None;
    }
    let (op_i, op) = next_sig_with_idx(tokens, lhs_idx)?;
    let op_p = binop_prec(op.slice)?;
    if let Some(prev) = prev_sig_slice(tokens, lhs_idx)
        && let Some(pp) = binop_prec(prev)
        && (pp > op_p || (pp == op_p && !is_right_assoc(op.slice)))
    {
        return None;
    }
    let (rhs_i, rhs) = next_sig_with_idx(tokens, op_i)?;
    if let Some((_, after)) = next_sig_with_idx(tokens, rhs_i) {
        if matches!(after.slice, "." | ":" | "(" | "[" | "{") || after.kind == TokKind::StringLit {
            return None;
        }
        if let Some(ap) = binop_prec(after.slice)
            && (ap > op_p || (ap == op_p && is_right_assoc(op.slice)))
        {
            return None;
        }
    }

    if lhs.kind == TokKind::StringLit && rhs.kind == TokKind::StringLit {
        let a = unquote_simple_string(lhs.slice)?;
        let b = unquote_simple_string(rhs.slice)?;
        let res = match op.slice {
            ".." => quote_clean_string(&(a + &b)),
            "==" => (a == b).to_string(),
            "~=" => (a != b).to_string(),
            "<" => (a < b).to_string(),
            "<=" => (a <= b).to_string(),
            ">" => (a > b).to_string(),
            ">=" => (a >= b).to_string(),
            _ => return None,
        };
        return Some((res, rhs_i + 1));
    }
    if matches!(lhs.slice, "true" | "false" | "nil")
        && (matches!(rhs.slice, "true" | "false" | "nil")
            || matches!(rhs.kind, TokKind::Number | TokKind::StringLit))
    {
        return match op.slice {
            "==" => Some(((lhs.slice == rhs.slice).to_string(), rhs_i + 1)),
            "~=" => Some(((lhs.slice != rhs.slice).to_string(), rhs_i + 1)),
            "and" => Some((
                if literal_truthiness(lhs)? {
                    rhs.slice
                } else {
                    lhs.slice
                }
                .to_owned(),
                rhs_i + 1,
            )),
            "or" => Some((
                if literal_truthiness(lhs)? {
                    lhs.slice
                } else {
                    rhs.slice
                }
                .to_owned(),
                rhs_i + 1,
            )),
            _ => None,
        };
    }
    None
}

fn try_fold_ternary_if_expr(tokens: &[Tok<'_>], if_idx: usize) -> Option<(String, usize)> {
    let (ci, ct) = next_sig_with_idx(tokens, if_idx)?;
    let truthy = literal_truthiness(ct)?;
    let (ti, tt) = next_sig_with_idx(tokens, ci)?;
    if tt.slice != "then" {
        return None;
    }
    let (mut depth, mut nested, mut else_i, mut p) = (0usize, 0usize, None, ti + 1);
    while p < tokens.len() {
        let s = tokens[p].slice;
        if matches!(s, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(s, ")" | "]" | "}") {
            if depth == 0 {
                return None;
            }
            depth -= 1;
        } else if depth == 0 {
            if s == "if" {
                nested += 1;
            } else if s == "elseif" && nested == 0 {
                return None;
            } else if s == "else" {
                if nested == 0 {
                    else_i = Some(p);
                    break;
                }
                nested -= 1;
            }
        }
        p += 1;
    }
    let ei = else_i?;
    let then_expr = tokens[ti + 1..ei]
        .iter()
        .map(|t| t.slice)
        .collect::<String>()
        .trim()
        .to_owned();
    let (mut end_i, mut d2) = (ei + 1, 0usize);
    while end_i < tokens.len() {
        let t = tokens[end_i];
        if matches!(t.slice, "(" | "[" | "{") {
            d2 += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            if d2 == 0 {
                break;
            }
            d2 -= 1;
        } else if d2 == 0
            && (matches!(
                t.slice,
                "," | ";" | "then" | "do" | "else" | "elseif" | "end" | "until"
            ) || (end_i > ei + 1
                && !matches!(t.kind, TokKind::Whitespace | TokKind::Comment)
                && prev_sig_with_idx(tokens, end_i)
                    .is_some_and(|(_, pt)| !fmt_can_continue_stmt(pt, t))))
        {
            break;
        }
        end_i += 1;
    }
    let else_expr = tokens[ei + 1..end_i]
        .iter()
        .map(|t| t.slice)
        .collect::<String>()
        .trim()
        .to_owned();
    if then_expr.is_empty() || else_expr.is_empty() {
        return None;
    }
    Some((if truthy { then_expr } else { else_expr }, end_i))
}

fn try_fold_cast_call(tokens: &[Tok<'_>], fn_idx: usize) -> Option<(String, usize)> {
    let fn_name = tokens[fn_idx].slice;
    let (oi, open) = next_sig_with_idx(tokens, fn_idx)?;
    if open.slice != "(" {
        return None;
    }
    let ci = find_matching_delim(tokens, oi, "(", ")")?;
    let args: Vec<Tok<'_>> = tokens[oi + 1..ci]
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    let parts: Vec<&[Tok<'_>]> = args.split(|t| t.slice == ",").collect();

    match fn_name {
        "tonumber" if parts.len() == 1 && parts[0].len() == 1 => {
            if parts[0][0].kind == TokKind::StringLit {
                let num = parse_luau_f64(unquote_simple_string(parts[0][0].slice)?.trim())?;
                Some((format_luau_f64(num)?, ci + 1))
            } else if parts[0][0].kind == TokKind::Number {
                Some((parts[0][0].slice.to_owned(), ci + 1))
            } else {
                None
            }
        }
        "tonumber" if parts.len() == 2 && parts[0].len() == 1 && parts[1].len() == 1 => {
            let s = unquote_simple_string(parts[0][0].slice)?;
            let base = u32::try_from(parse_luau_int(parts[1][0].slice)?).ok()?;
            (2..=36)
                .contains(&base)
                .then(|| i64::from_str_radix(s.trim(), base).ok())
                .flatten()
                .map(|v| (v.to_string(), ci + 1))
        }
        "tostring" if parts.len() == 1 => {
            if let Some(n) = parse_signed_f64(parts[0]) {
                Some((quote_clean_string(&format_luau_f64(n)?), ci + 1))
            } else if parts[0].len() == 1 && matches!(parts[0][0].slice, "true" | "false" | "nil") {
                Some((quote_clean_string(parts[0][0].slice), ci + 1))
            } else if parts[0].len() == 1 && parts[0][0].kind == TokKind::StringLit {
                Some((parts[0][0].slice.to_owned(), ci + 1))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_signed_f64(slice: &[Tok<'_>]) -> Option<f64> {
    if slice.len() == 1 && slice[0].kind == TokKind::Number {
        parse_luau_f64(slice[0].slice)
    } else if slice.len() == 2 && slice[0].slice == "-" && slice[1].kind == TokKind::Number {
        parse_luau_f64(slice[1].slice).map(|v| -v)
    } else {
        None
    }
}

#[allow(clippy::cast_possible_truncation)]
fn parse_luau_u32(slice: &[Tok<'_>]) -> Option<u32> {
    let v = parse_signed_f64(slice)?;
    (v.is_finite() && v.abs() <= 4_294_967_296.0).then_some((v.trunc() as i64) as u32)
}

fn unquote_simple_string(lit: &str) -> Option<String> {
    if lit.len() < 2 || !matches!(lit.as_bytes()[0], b'"' | b'\'') {
        return None;
    }
    let inner = &lit[1..lit.len() - 1];
    (!inner.contains('\\')).then(|| inner.to_owned())
}

fn quote_clean_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let mut buf = [0_u8; 4];
                for &b in c.encode_utf8(&mut buf).as_bytes() {
                    let _ = write!(out, "\\{b:03}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn try_fold_intrinsic_call(tokens: &[Tok<'_>], lib_idx: usize) -> Option<(String, usize)> {
    let lib = tokens[lib_idx].slice;
    let (di, dot) = next_sig_with_idx(tokens, lib_idx)?;
    if dot.slice != "." {
        return None;
    }
    let (fi, fn_tok) = next_sig_with_idx(tokens, di)?;
    let (oi, open) = next_sig_with_idx(tokens, fi)?;
    if open.slice != "(" {
        return None;
    }
    let ci = find_matching_delim(tokens, oi, "(", ")")?;
    let args: Vec<Tok<'_>> = tokens[oi + 1..ci]
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    let end_i = ci + 1;

    let (mut parts, mut start, mut depth) = (Vec::new(), 0usize, 0usize);
    for (idx, t) in args.iter().enumerate() {
        if matches!(t.slice, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && t.slice == "," {
            parts.push(&args[start..idx]);
            start = idx + 1;
        }
    }
    if !args.is_empty() || start < args.len() {
        parts.push(&args[start..]);
    }

    match (lib, fn_tok.slice) {
        ("math", op) => {
            let nums: Vec<f64> = parts
                .iter()
                .map(|p| parse_signed_f64(p))
                .collect::<Option<_>>()?;
            let res = match (op, nums.as_slice()) {
                ("floor", &[x]) => x.floor(),
                ("ceil", &[x]) => x.ceil(),
                ("round", &[x]) => x.round(),
                ("abs", &[x]) => x.abs(),
                ("sqrt", &[x]) if x >= 0.0 => x.sqrt(),
                ("sin", &[x]) => x.sin(),
                ("cos", &[x]) => x.cos(),
                ("tan", &[x]) => x.tan(),
                ("exp", &[x]) => x.exp(),
                ("log", &[x]) if x > 0.0 => x.ln(),
                ("log", &[x, b]) if x > 0.0 && b > 0.0 && b != 1.0 => x.log(b),
                ("log10", &[x]) if x > 0.0 => x.log10(),
                ("deg", &[x]) => x.to_degrees(),
                ("rad", &[x]) => x.to_radians(),
                ("sign", &[x]) => {
                    if x > 0.0 {
                        1.0
                    } else if x < 0.0 {
                        -1.0
                    } else {
                        0.0
                    }
                }
                ("fmod", &[x, y]) if y != 0.0 => x % y,
                ("pow", &[x, y]) => x.powf(y),
                ("clamp", &[x, lo, hi]) if lo <= hi => x.clamp(lo, hi),
                ("min", xs) if !xs.is_empty() => xs.iter().copied().fold(f64::INFINITY, f64::min),
                ("max", xs) if !xs.is_empty() => {
                    xs.iter().copied().fold(f64::NEG_INFINITY, f64::max)
                }
                _ => return None,
            };
            Some((format_luau_f64(res)?, end_i))
        }
        ("bit32", op) => {
            if op == "btest" {
                let mut acc = u32::MAX;
                for p in &parts {
                    acc &= parse_luau_u32(p)?;
                }
                return Some(((acc != 0).to_string(), end_i));
            }
            if matches!(op, "bxor" | "band" | "bor") {
                let vs: Vec<u32> = parts
                    .iter()
                    .map(|p| parse_luau_u32(p))
                    .collect::<Option<_>>()?;
                let r = match op {
                    "bxor" => vs.into_iter().fold(0u32, |a, b| a ^ b),
                    "band" => vs.into_iter().fold(u32::MAX, |a, b| a & b),
                    _ => vs.into_iter().fold(0u32, |a, b| a | b),
                };
                return Some((r.to_string(), end_i));
            }
            if parts.len() == 1 {
                let a = parse_luau_u32(parts[0])?;
                let r = match op {
                    "bnot" => !a,
                    "countlz" => a.leading_zeros(),
                    "countrz" => a.trailing_zeros(),
                    _ => return None,
                };
                return Some((r.to_string(), end_i));
            }
            if parts.len() == 2 {
                let a = parse_luau_u32(parts[0])?;
                let d = parse_signed_f64(parts[1])?.trunc() as i64;
                let r = match op {
                    "lshift" => {
                        if d >= 32 || d <= -32 {
                            0
                        } else if d >= 0 {
                            a.wrapping_shl(d as u32)
                        } else {
                            a.wrapping_shr((-d) as u32)
                        }
                    }
                    "rshift" => {
                        if d >= 32 || d <= -32 {
                            0
                        } else if d >= 0 {
                            a.wrapping_shr(d as u32)
                        } else {
                            a.wrapping_shl((-d) as u32)
                        }
                    }
                    "arshift" => {
                        let sa = a as i32;
                        if d >= 32 {
                            if sa < 0 { u32::MAX } else { 0 }
                        } else if d <= -32 {
                            0
                        } else if d >= 0 {
                            (sa >> d) as u32
                        } else {
                            a.wrapping_shl((-d) as u32)
                        }
                    }
                    "lrotate" => a.rotate_left(d.rem_euclid(32) as u32),
                    "rrotate" => a.rotate_right(d.rem_euclid(32) as u32),
                    "extract" => {
                        let f = u32::try_from(d).ok()?;
                        return (f < 32).then(|| (((a >> f) & 1).to_string(), end_i));
                    }
                    _ => return None,
                };
                return Some((r.to_string(), end_i));
            }
            if op == "extract" && parts.len() == 3 {
                let n = parse_luau_u32(parts[0])?;
                let f = u32::try_from(parse_signed_f64(parts[1])?.trunc() as i64).ok()?;
                let w = u32::try_from(parse_signed_f64(parts[2])?.trunc() as i64).ok()?;
                if w == 0 || f + w > 32 {
                    return None;
                }
                let mask = if w == 32 { u32::MAX } else { (1u32 << w) - 1 };
                return Some((((n >> f) & mask).to_string(), end_i));
            }
            None
        }
        ("string", "char") => {
            let mut bytes = Vec::with_capacity(parts.len());
            for chunk in parts {
                let v = parse_signed_f64(chunk)?;
                if v.fract() != 0.0 || v < 0.0 || v > 255.0 {
                    return None;
                }
                let b = v as u8;
                if (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b > 0x7E {
                    return None;
                }
                bytes.push(b);
            }
            Some((quote_clean_string(&String::from_utf8(bytes).ok()?), end_i))
        }
        ("string", op) if !parts.is_empty() && parts[0].len() == 1 => {
            let s = unquote_simple_string(parts[0][0].slice)?;
            match (op, parts.len()) {
                ("reverse", 1) => Some((
                    quote_clean_string(&s.chars().rev().collect::<String>()),
                    end_i,
                )),
                ("len", 1) => Some((s.len().to_string(), end_i)),
                ("upper", 1) => Some((quote_clean_string(&s.to_ascii_uppercase()), end_i)),
                ("lower", 1) => Some((quote_clean_string(&s.to_ascii_lowercase()), end_i)),
                ("byte", 1 | 2) => {
                    let idx = if parts.len() == 2 {
                        parse_signed_f64(parts[1])?.trunc() as isize
                    } else {
                        1
                    };
                    #[allow(clippy::cast_possible_wrap)]
                    let ilen = s.len() as isize;
                    let r = if idx < 0 { ilen + idx + 1 } else { idx };
                    (r >= 1 && r <= ilen)
                        .then(|| (s.as_bytes()[(r - 1) as usize].to_string(), end_i))
                }
                ("sub", 2 | 3) => {
                    let i_r = parse_signed_f64(parts[1])?.trunc() as isize;
                    let j_r = if parts.len() == 3 {
                        parse_signed_f64(parts[2])?.trunc() as isize
                    } else {
                        -1
                    };
                    #[allow(clippy::cast_possible_wrap)]
                    let len = s.len() as isize;
                    let start = if i_r < 0 {
                        (len + i_r + 1).max(1)
                    } else {
                        i_r.max(1)
                    };
                    let end = if j_r < 0 { len + j_r + 1 } else { j_r.min(len) };
                    if start > end || start > len || end < 1 {
                        return Some(("\"\"".to_owned(), end_i));
                    }
                    let slice =
                        std::str::from_utf8(s.as_bytes().get((start - 1) as usize..end as usize)?)
                            .ok()?;
                    Some((quote_clean_string(slice), end_i))
                }
                ("rep", 2 | 3) => {
                    let n = parse_signed_f64(parts[1])?.trunc() as isize;
                    if n <= 0 {
                        return Some(("\"\"".to_owned(), end_i));
                    }
                    let sep = if parts.len() == 3 && parts[2].len() == 1 {
                        unquote_simple_string(parts[2][0].slice)?
                    } else {
                        String::new()
                    };
                    let cnt = n as usize;
                    if cnt > 1024 || cnt.saturating_mul(s.len() + sep.len()) > 4096 {
                        return None;
                    }
                    let res = vec![s; cnt].join(&sep);
                    Some((quote_clean_string(&res), end_i))
                }
                _ => None,
            }
        }
        ("table", "concat")
            if !parts.is_empty()
                && parts[0].len() >= 2
                && parts[0][0].slice == "{"
                && parts[0].last()?.slice == "}" =>
        {
            let mut elems = Vec::new();
            for chunk in parts[0][1..parts[0].len() - 1].split(|t| t.slice == ",") {
                if chunk.is_empty() {
                    continue;
                }
                if chunk.len() == 1 && chunk[0].kind == TokKind::StringLit {
                    elems.push(unquote_simple_string(chunk[0].slice)?);
                } else {
                    elems.push(format_luau_f64(parse_signed_f64(chunk)?)?);
                }
            }
            let sep = if parts.len() >= 2 && parts[1].len() == 1 {
                unquote_simple_string(parts[1][0].slice)?
            } else {
                String::new()
            };
            let s_idx = if parts.len() >= 3 {
                usize::try_from(parse_signed_f64(parts[2])?.trunc() as isize).ok()?
            } else {
                1
            };
            let e_idx = if parts.len() >= 4 {
                usize::try_from(parse_signed_f64(parts[3])?.trunc() as isize).ok()?
            } else {
                elems.len()
            };
            if parts.len() > 4 || s_idx == 0 {
                return None;
            }
            if s_idx > e_idx || s_idx > elems.len() {
                return Some(("\"\"".to_owned(), end_i));
            }
            Some((
                quote_clean_string(&elems[s_idx - 1..e_idx.min(elems.len())].join(&sep)),
                end_i,
            ))
        }
        _ => None,
    }
}

// ============================================================================
//  Pass 1D: Opaque Predicate & Dead-Branch Pruning
// ============================================================================

fn is_ternary_if_token(tokens: &[Tok<'_>], if_idx: usize) -> bool {
    prev_sig_slice(tokens, if_idx).is_some_and(|prev| {
        matches!(
            prev,
            "=" | "("
                | ","
                | "{"
                | "["
                | "return"
                | "and"
                | "or"
                | "not"
                | "#"
                | "+"
                | "-"
                | "*"
                | "/"
                | "//"
                | "%"
                | "^"
                | ".."
                | "=="
                | "~="
                | "<"
                | "<="
                | ">"
                | ">="
                | "+="
                | "-="
                | "*="
                | "/="
                | "//="
                | "%="
                | "^="
                | "..="
                | "::"
        )
    })
}

fn prune_opaque_predicates(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let (mut out, mut pruned, mut i) = (String::with_capacity(source.len()), 0usize, 0usize);

    while i < tokens.len() {
        let tok = tokens[i];
        let prev = prev_sig_slice(&tokens, i);
        if tok.kind == TokKind::Word
            && tok.slice == "if"
            && !matches!(prev, Some("." | ":"))
            && !is_ternary_if_token(&tokens, i)
            && let Some((ci, ct)) = next_sig_with_idx(&tokens, i)
            && let Some(truthy) = literal_truthiness(ct)
            && let Some((ti, tt)) = next_sig_with_idx(&tokens, ci)
            && tt.slice == "then"
            && let Some((else_opt, end_idx)) = find_matching_if_end(&tokens, ti + 1)
        {
            if truthy {
                let body_end = else_opt.unwrap_or(end_idx);
                tokens[ti + 1..body_end]
                    .iter()
                    .for_each(|t| out.push_str(t.slice));
            } else if let Some(ei) = else_opt {
                if tokens[ei].slice == "else" {
                    tokens[ei + 1..end_idx]
                        .iter()
                        .for_each(|t| out.push_str(t.slice));
                } else {
                    out.push_str("if");
                    tokens[ei + 1..=end_idx]
                        .iter()
                        .for_each(|t| out.push_str(t.slice));
                }
            }
            pruned += 1;
            i = end_idx + 1;
            continue;
        }
        if tok.kind == TokKind::Word
            && tok.slice == "while"
            && !matches!(prev, Some("." | ":"))
            && let Some((ci, ct)) = next_sig_with_idx(&tokens, i)
            && literal_truthiness(ct) == Some(false)
            && let Some((di, dt)) = next_sig_with_idx(&tokens, ci)
            && dt.slice == "do"
            && let Some((_, end_idx)) = find_matching_if_end(&tokens, di + 1)
        {
            pruned += 1;
            i = end_idx + 1;
            continue;
        }
        out.push_str(tok.slice);
        i += 1;
    }
    if pruned == 0 {
        (None, 0)
    } else {
        (Some(out), pruned)
    }
}

fn find_matching_if_end(tokens: &[Tok<'_>], start: usize) -> Option<(Option<usize>, usize)> {
    let (mut depth, mut top_else, mut tern, mut p, mut prev) = (1usize, None, 0usize, start, "");
    while p < tokens.len() {
        let t = tokens[p];
        if t.kind == TokKind::Word && !matches!(prev, "." | ":") {
            match t.slice {
                "if" => {
                    if is_ternary_if_token(tokens, p)
                        || (tern > 0 && matches!(prev, "then" | "else"))
                    {
                        tern += 1;
                    } else {
                        depth += 1;
                    }
                }
                "do" | "function" => depth += 1,
                "else" => {
                    if tern > 0 {
                        tern -= 1;
                    } else if depth == 1 && top_else.is_none() {
                        top_else = Some(p);
                    }
                }
                "elseif" if tern == 0 && depth == 1 && top_else.is_none() => top_else = Some(p),
                "end" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((top_else, p));
                    }
                }
                _ => {}
            }
        }
        if !matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            prev = t.slice;
        }
        p += 1;
    }
    None
}

// ============================================================================
//  Pass 1E: CFG-Based State-Machine Unflattening (Acyclic + While/Repeat-Until)
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum WhileCond {
    AlwaysTrue,
    Truthy,
    Falsy,
    Ne(i64),
    Eq(i64),
    Gt(i64),
    Ge(i64),
    Lt(i64),
    Le(i64),
}

impl WhileCond {
    const fn eval_int(self, v: i64) -> bool {
        match self {
            Self::AlwaysTrue | Self::Truthy => true,
            Self::Falsy => false,
            Self::Ne(k) => v != k,
            Self::Eq(k) => v == k,
            Self::Gt(k) => v > k,
            Self::Ge(k) => v >= k,
            Self::Lt(k) => v < k,
            Self::Le(k) => v <= k,
        }
    }

    const fn eval_bool(self, b: bool) -> bool {
        match self {
            Self::AlwaysTrue => true,
            Self::Truthy => b,
            Self::Falsy => !b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
enum StateTarget {
    State(i64),
    Exit {
        trailing_code: String,
        final_state: Option<i64>,
        sets_guard_false: bool,
    },
}

#[derive(Debug, Clone)]
enum StateTerm {
    Goto(i64),
    Exit {
        final_state: Option<i64>,
        sets_guard_false: bool,
    },
    Branch {
        cond: String,
        then_code: String,
        then_target: StateTarget,
        else_code: String,
        else_target: StateTarget,
    },
}

#[derive(Debug, Clone)]
struct StateBlock {
    prefix_code: String,
    term: StateTerm,
}

fn unflatten_state_machines(source: &str) -> (Option<String>, usize) {
    let mut cur = source.to_owned();
    let mut unflattened = 0usize;

    for _ in 0..32 {
        let tokens: Vec<Tok<'_>> = Scanner::new(&cur).collect();
        let mut applied = None;
        let mut i = tokens.len();
        while i > 0 {
            i -= 1;
            if tokens[i].kind == TokKind::Word
                && tokens[i].slice == "while"
                && !matches!(prev_sig_slice(&tokens, i), Some("." | ":"))
                && let Some((unwrapped, while_end)) = try_unwrap_while_cfg(&tokens, i)
            {
                let mut next = String::with_capacity(cur.len());
                tokens[..i].iter().for_each(|t| next.push_str(t.slice));
                next.push_str(&unwrapped);
                tokens[while_end + 1..]
                    .iter()
                    .for_each(|t| next.push_str(t.slice));
                applied = Some(next);
                break;
            }
        }
        if let Some(next) = applied {
            cur = next;
            unflattened += 1;
        } else {
            break;
        }
    }

    if unflattened == 0 {
        (None, 0)
    } else {
        (Some(cur), unflattened)
    }
}

fn parse_state_block(
    slice: &[Tok<'_>],
    state_var: &str,
    guard_var: Option<&str>,
    while_cond: WhileCond,
) -> Option<StateBlock> {
    let mut stmts = split_block_statements(slice)?;
    let (mut next_state, mut sets_guard_false, mut has_break) = (None, false, false);

    while let Some(&(s, e)) = stmts.last() {
        let sig: Vec<Tok<'_>> = slice[s..=e]
            .iter()
            .copied()
            .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
            .collect();
        if sig.len() == 1 && sig[0].slice == "break" {
            has_break = true;
            stmts.pop();
        } else if sig.len() >= 3
            && sig[0].slice == state_var
            && sig[1].slice == "="
            && next_state.is_none()
        {
            next_state = Some(parse_signed_int_slice(&sig[2..])?);
            stmts.pop();
        } else if let Some(gv) = guard_var
            && sig.len() == 3
            && sig[0].slice == gv
            && sig[1].slice == "="
        {
            match sig[2].slice {
                "false" => sets_guard_false = true,
                "true" => {}
                _ => return None,
            }
            stmts.pop();
        } else {
            break;
        }
    }

    if !has_break
        && !sets_guard_false
        && let Some(&(is, ie)) = stmts.last()
        && slice[is].slice == "if"
        && slice[ie].slice == "end"
        && (slice_mentions_ident(&slice[is..=ie], state_var)
            || guard_var.is_some_and(|gv| slice_mentions_ident(&slice[is..=ie], gv)))
    {
        stmts.pop();
        if next_state.is_none()
            && let Some(&(ds, de)) = stmts.last()
        {
            let dsig: Vec<Tok<'_>> = slice[ds..=de]
                .iter()
                .copied()
                .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
                .collect();
            if dsig.len() >= 3 && dsig[0].slice == state_var && dsig[1].slice == "=" {
                next_state = Some(parse_signed_int_slice(&dsig[2..])?);
                stmts.pop();
            }
        }
        let default_target = next_state.map(|k| {
            if guard_var.is_none() && !while_cond.eval_int(k) {
                StateTarget::Exit {
                    trailing_code: String::new(),
                    final_state: Some(k),
                    sets_guard_false: false,
                }
            } else {
                StateTarget::State(k)
            }
        });

        let mut prefix_code = String::new();
        for &(s, e) in &stmts {
            let sub = &slice[s..=e];
            if slice_mentions_ident(sub, state_var)
                || guard_var.is_some_and(|gv| slice_mentions_ident(sub, gv))
            {
                return None;
            }
            sub.iter().for_each(|t| prefix_code.push_str(t.slice));
            prefix_code.push('\n');
        }

        let (mut k, mut tern, mut then_i) = (is + 1, 0usize, None);
        while k < ie {
            let s = slice[k].slice;
            let ps = prev_sig_slice(slice, k);
            if s == "if"
                && (is_ternary_if_token(slice, k)
                    || (tern > 0 && matches!(ps, Some("then" | "else"))))
            {
                tern += 1;
            } else if s == "else" && tern > 0 {
                tern -= 1;
            } else if s == "then" && tern == 0 {
                then_i = Some(k);
                break;
            }
            k += 1;
        }
        let then_i = then_i?;
        let cond = slice[is + 1..then_i]
            .iter()
            .map(|t| t.slice)
            .collect::<String>()
            .trim()
            .to_owned();
        if cond.is_empty()
            || slice_mentions_ident(&slice[is + 1..then_i], state_var)
            || guard_var.is_some_and(|gv| slice_mentions_ident(&slice[is + 1..then_i], gv))
        {
            return None;
        }
        let (else_opt, end_rel) = find_matching_if_end(slice, then_i + 1)?;
        if end_rel != ie || else_opt.is_some_and(|ei| slice[ei].slice == "elseif") {
            return None;
        }
        let (then_code, then_target) = parse_simple_arm(
            &slice[then_i + 1..else_opt.unwrap_or(ie)],
            state_var,
            guard_var,
            default_target.as_ref(),
            while_cond,
        )?;
        let (else_code, else_target) = parse_simple_arm(
            else_opt.map_or(&[][..], |ei| &slice[ei + 1..ie]),
            state_var,
            guard_var,
            default_target.as_ref(),
            while_cond,
        )?;
        return Some(StateBlock {
            prefix_code,
            term: StateTerm::Branch {
                cond,
                then_code,
                then_target,
                else_code,
                else_target,
            },
        });
    }

    let mut prefix_code = String::new();
    for &(s, e) in &stmts {
        let sub = &slice[s..=e];
        if slice_mentions_ident(sub, state_var)
            || guard_var.is_some_and(|gv| slice_mentions_ident(sub, gv))
        {
            return None;
        }
        sub.iter().for_each(|t| prefix_code.push_str(t.slice));
        prefix_code.push('\n');
    }

    let term = if has_break
        || sets_guard_false
        || (guard_var.is_none() && next_state.is_some_and(|k| !while_cond.eval_int(k)))
    {
        StateTerm::Exit {
            final_state: next_state,
            sets_guard_false,
        }
    } else {
        StateTerm::Goto(next_state?)
    };
    Some(StateBlock { prefix_code, term })
}

fn try_unwrap_while_cfg(tokens: &[Tok<'_>], while_idx: usize) -> Option<(String, usize)> {
    let mut p = while_idx + 1;
    let mut do_i = None;
    while p < tokens.len() {
        if tokens[p].kind == TokKind::Word && tokens[p].slice == "do" {
            do_i = Some(p);
            break;
        }
        if matches!(
            tokens[p].slice,
            "then" | "end" | "function" | "if" | "while" | "for"
        ) {
            return None;
        }
        p += 1;
    }
    let do_idx = do_i?;
    let (_, while_end) = find_matching_if_end(tokens, do_idx + 1)?;
    let cond_sig: Vec<Tok<'_>> = tokens[while_idx + 1..do_idx]
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    let (cond_var_opt, while_cond) = parse_while_cond(&cond_sig)?;

    let (if_idx, if_tok) = next_sig_with_idx(tokens, do_idx)?;
    if if_tok.slice != "if" || if_idx >= while_end || is_ternary_if_token(tokens, if_idx) {
        return None;
    }
    let (_, if_end) = find_matching_if_end(tokens, if_idx + 1)?;
    if if_end >= while_end
        || next_sig_with_idx(tokens, if_end).is_some_and(|(ai, _)| ai < while_end)
    {
        return None;
    }

    let (lhs0_i, lhs0) = next_sig_with_idx(tokens, if_idx)?;
    let (cmp0_i, cmp0) = next_sig_with_idx(tokens, lhs0_i)?;
    if cmp0.slice != "==" {
        return None;
    }
    let (rhs0_i, rhs0) = next_sig_with_idx(tokens, cmp0_i)?;
    let state_var = if lhs0.kind == TokKind::Word && parse_signed_tok_int(tokens, rhs0_i).is_some()
    {
        lhs0.slice
    } else if rhs0.kind == TokKind::Word && parse_luau_int(lhs0.slice).is_some() {
        rhs0.slice
    } else {
        return None;
    };

    let guard_var = match cond_var_opt {
        Some(cv) if cv != state_var => {
            if !find_preceding_bool_init(tokens, while_idx, cv)
                .is_some_and(|b| while_cond.eval_bool(b))
            {
                return None;
            }
            Some(cv)
        }
        _ => None,
    };

    let init_state = find_preceding_int_init(tokens, while_idx, state_var)?;
    let mut blocks: HashMap<i64, StateBlock> = HashMap::new();
    let mut else_block: Option<StateBlock> = None;
    let mut cur_head = if_idx;

    loop {
        if tokens[cur_head].slice == "else" {
            else_block = Some(parse_state_block(
                &tokens[cur_head + 1..if_end],
                state_var,
                guard_var,
                while_cond,
            )?);
            break;
        }
        let (ai, at) = next_sig_with_idx(tokens, cur_head)?;
        let (ci, ct) = next_sig_with_idx(tokens, ai)?;
        if ct.slice != "==" {
            return None;
        }
        let (bi, bt) = next_sig_with_idx(tokens, ci)?;
        let (state_id, after_num) = if at.slice == state_var {
            parse_signed_tok_int(tokens, bi)?
        } else if bt.slice == state_var {
            (parse_luau_int(at.slice)?, bi)
        } else {
            return None;
        };
        let (ti, tt) = next_sig_with_idx(tokens, after_num)?;
        if tt.slice != "then" {
            return None;
        }
        let stop_i = find_branch_stop(tokens, ti + 1, if_end)?;
        blocks.insert(
            state_id,
            parse_state_block(&tokens[ti + 1..stop_i], state_var, guard_var, while_cond)?,
        );
        match tokens[stop_i].slice {
            "elseif" | "else" => cur_head = stop_i,
            "end" => break,
            _ => return None,
        }
    }

    if blocks.len() < 2 && else_block.is_none() {
        return None;
    }
    if guard_var.is_none() && !while_cond.eval_int(init_state) {
        return Some((String::new(), while_end));
    }

    let used_state_after = ident_used_after(&tokens[while_end + 1..], state_var);
    let used_guard_after =
        guard_var.is_some_and(|gv| ident_used_after(&tokens[while_end + 1..], gv));

    reconstruct_cfg_output(
        init_state,
        &blocks,
        else_block.as_ref(),
        state_var,
        guard_var,
        used_state_after,
        used_guard_after,
    )
    .map(|code| (code, while_end))
}

fn ident_used_after(slice: &[Tok<'_>], ident: &str) -> bool {
    slice.iter().enumerate().any(|(off, t)| {
        t.kind == TokKind::Word
            && t.slice == ident
            && !matches!(prev_sig_slice(slice, off), Some("." | ":"))
    })
}

fn parse_while_cond<'a>(sig: &[Tok<'a>]) -> Option<(Option<&'a str>, WhileCond)> {
    if sig.len() == 1 {
        return if sig[0].slice == "true" {
            Some((None, WhileCond::AlwaysTrue))
        } else if sig[0].kind == TokKind::Word {
            Some((Some(sig[0].slice), WhileCond::Truthy))
        } else {
            None
        };
    }
    if sig.len() == 2 && sig[0].slice == "not" && sig[1].kind == TokKind::Word {
        return Some((Some(sig[1].slice), WhileCond::Falsy));
    }
    if sig.len() == 3 && sig[0].kind == TokKind::Word && matches!(sig[2].slice, "true" | "false") {
        let eq_t = sig[2].slice == "true";
        return match sig[1].slice {
            "==" => Some((
                Some(sig[0].slice),
                if eq_t {
                    WhileCond::Truthy
                } else {
                    WhileCond::Falsy
                },
            )),
            "~=" => Some((
                Some(sig[0].slice),
                if eq_t {
                    WhileCond::Falsy
                } else {
                    WhileCond::Truthy
                },
            )),
            _ => None,
        };
    }
    if sig.len() >= 3 && sig[0].kind == TokKind::Word {
        let n = parse_signed_int_slice(&sig[2..])?;
        let c = match sig[1].slice {
            "~=" => WhileCond::Ne(n),
            "==" => WhileCond::Eq(n),
            ">" => WhileCond::Gt(n),
            ">=" => WhileCond::Ge(n),
            "<" => WhileCond::Lt(n),
            "<=" => WhileCond::Le(n),
            _ => return None,
        };
        return Some((Some(sig[0].slice), c));
    }
    if sig.len() >= 3 && sig.last().is_some_and(|t| t.kind == TokKind::Word) {
        let n = parse_signed_int_slice(&sig[..sig.len() - 2])?;
        let c = match sig[sig.len() - 2].slice {
            "~=" => WhileCond::Ne(n),
            "==" => WhileCond::Eq(n),
            ">" => WhileCond::Lt(n),
            ">=" => WhileCond::Le(n),
            "<" => WhileCond::Gt(n),
            "<=" => WhileCond::Ge(n),
            _ => return None,
        };
        return Some((Some(sig.last()?.slice), c));
    }
    None
}

fn parse_signed_int_slice(slice: &[Tok<'_>]) -> Option<i64> {
    if slice.len() == 1 {
        parse_luau_int(slice[0].slice)
    } else if slice.len() == 2 && slice[0].slice == "-" {
        parse_luau_int(slice[1].slice).and_then(i64::checked_neg)
    } else {
        None
    }
}

fn parse_signed_tok_int(tokens: &[Tok<'_>], idx: usize) -> Option<(i64, usize)> {
    if tokens[idx].slice == "-"
        && let Some((ni, nt)) = next_sig_with_idx(tokens, idx)
        && let Some(v) = parse_luau_int(nt.slice).and_then(i64::checked_neg)
    {
        return Some((v, ni));
    }
    parse_luau_int(tokens[idx].slice).map(|v| (v, idx))
}

fn find_preceding_int_init(tokens: &[Tok<'_>], while_idx: usize, var: &str) -> Option<i64> {
    let mut p = while_idx;
    while p > 0 {
        p -= 1;
        let t = tokens[p];
        if matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            continue;
        }
        if t.kind == TokKind::Word && !matches!(prev_sig_slice(tokens, p), Some("." | ":")) {
            if matches!(
                t.slice,
                "then" | "do" | "else" | "elseif" | "repeat" | "function" | "end" | "until"
            ) {
                return None;
            }
            if t.slice == var {
                let (_, eq_t) = next_sig_with_idx(tokens, p)?;
                if eq_t.slice != "=" {
                    return None;
                }
                let (eq_i, _) = next_sig_with_idx(tokens, p)?;
                let (vi, _) = next_sig_with_idx(tokens, eq_i)?;
                let (v, end_vi) = parse_signed_tok_int(tokens, vi)?;
                if next_sig_with_idx(tokens, end_vi)
                    .is_some_and(|(ai, at)| ai < while_idx && is_binary_op(at.slice))
                {
                    return None;
                }
                return Some(v);
            }
        }
    }
    None
}

fn find_preceding_bool_init(tokens: &[Tok<'_>], while_idx: usize, var: &str) -> Option<bool> {
    let mut p = while_idx;
    while p > 0 {
        p -= 1;
        let t = tokens[p];
        if matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            continue;
        }
        if t.kind == TokKind::Word && !matches!(prev_sig_slice(tokens, p), Some("." | ":")) {
            if matches!(
                t.slice,
                "then" | "do" | "else" | "elseif" | "repeat" | "function" | "end" | "until"
            ) {
                return None;
            }
            if t.slice == var {
                let (eq_i, eq_t) = next_sig_with_idx(tokens, p)?;
                if eq_t.slice != "=" {
                    return None;
                }
                let (_, vt) = next_sig_with_idx(tokens, eq_i)?;
                return match vt.slice {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                };
            }
        }
    }
    None
}

fn find_branch_stop(tokens: &[Tok<'_>], start: usize, limit: usize) -> Option<usize> {
    let (mut depth, mut tern, mut p, mut prev) = (1usize, 0usize, start, "");
    while p <= limit {
        let t = tokens[p];
        if t.kind == TokKind::Word && !matches!(prev, "." | ":") {
            match t.slice {
                "if" => {
                    if is_ternary_if_token(tokens, p)
                        || (tern > 0 && matches!(prev, "then" | "else"))
                    {
                        tern += 1;
                    } else {
                        depth += 1;
                    }
                }
                "do" | "function" => depth += 1,
                "elseif" if tern == 0 && depth == 1 => return Some(p),
                "else" => {
                    if tern > 0 {
                        tern -= 1;
                    } else if depth == 1 {
                        return Some(p);
                    }
                }
                "end" => {
                    if depth == 1 {
                        return Some(p);
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if !matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            prev = t.slice;
        }
        p += 1;
    }
    None
}

fn split_block_statements<'a>(slice: &'a [Tok<'a>]) -> Option<Vec<(usize, usize)>> {
    let mut stmts = Vec::new();
    let (mut p, mut depth, mut block_d, mut tern, mut cur_start, mut last_sig) =
        (0usize, 0usize, 0usize, 0usize, None, None::<usize>);

    while p < slice.len() {
        let t = slice[p];
        if matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            p += 1;
            continue;
        }
        if cur_start.is_none() {
            cur_start = Some(p);
        }
        let prev = last_sig.map(|li| slice[li].slice);
        let is_kw = t.kind == TokKind::Word && !matches!(prev, Some("." | ":"));

        if matches!(t.slice, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            if depth == 0 {
                return None;
            }
            depth -= 1;
        } else if depth == 0 {
            if t.slice == ";" && block_d == 0 {
                if let Some(cs) = cur_start.take()
                    && let Some(ls) = last_sig
                {
                    stmts.push((cs, ls));
                }
                last_sig = None;
                p += 1;
                continue;
            }
            if is_kw {
                match t.slice {
                    "if" => {
                        if is_ternary_if_token(slice, p)
                            || (tern > 0 && matches!(prev, Some("then" | "else")))
                        {
                            tern += 1;
                        } else {
                            if block_d == 0
                                && let Some(cs) = cur_start
                                && let Some(ls) = last_sig
                                && !fmt_can_continue_stmt(slice[ls], t)
                            {
                                stmts.push((cs, ls));
                                cur_start = Some(p);
                            }
                            block_d += 1;
                        }
                    }
                    "do" | "function" | "repeat" => {
                        if block_d == 0
                            && matches!(t.slice, "do" | "repeat")
                            && let Some(cs) = cur_start
                            && let Some(ls) = last_sig
                            && !fmt_can_continue_stmt(slice[ls], t)
                        {
                            stmts.push((cs, ls));
                            cur_start = Some(p);
                        }
                        block_d += 1;
                    }
                    "else" if tern > 0 => tern -= 1,
                    "end" | "until" => {
                        if block_d == 0 {
                            return None;
                        }
                        block_d -= 1;
                        last_sig = Some(p);
                        p += 1;
                        continue;
                    }
                    _ => {
                        if block_d == 0
                            && let Some(cs) = cur_start
                            && let Some(ls) = last_sig
                            && !fmt_can_continue_stmt(slice[ls], t)
                        {
                            stmts.push((cs, ls));
                            cur_start = Some(p);
                        }
                    }
                }
            } else if block_d == 0
                && let Some(cs) = cur_start
                && let Some(ls) = last_sig
                && !fmt_can_continue_stmt(slice[ls], t)
            {
                stmts.push((cs, ls));
                cur_start = Some(p);
            }
        }
        last_sig = Some(p);
        p += 1;
    }

    if block_d != 0 || depth != 0 {
        return None;
    }
    if let (Some(cs), Some(ls)) = (cur_start, last_sig) {
        stmts.push((cs, ls));
    }
    Some(stmts)
}

fn parse_simple_arm(
    slice: &[Tok<'_>],
    state_var: &str,
    guard_var: Option<&str>,
    default_target: Option<&StateTarget>,
    while_cond: WhileCond,
) -> Option<(String, StateTarget)> {
    let stmts = split_block_statements(slice)?;
    let (mut code, mut next_state, mut sets_guard_false, mut has_break) =
        (String::new(), None, false, false);

    for (s, e) in stmts {
        let sub = &slice[s..=e];
        let sig: Vec<Tok<'_>> = sub
            .iter()
            .copied()
            .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
            .collect();
        if sig.len() == 1 && sig[0].slice == "break" {
            has_break = true;
            continue;
        }
        if sig.len() >= 3 && sig[0].slice == state_var && sig[1].slice == "=" {
            next_state = Some(parse_signed_int_slice(&sig[2..])?);
            continue;
        }
        if let Some(gv) = guard_var
            && sig.len() == 3
            && sig[0].slice == gv
            && sig[1].slice == "="
        {
            match sig[2].slice {
                "false" => sets_guard_false = true,
                "true" => {}
                _ => return None,
            }
            continue;
        }
        if slice_mentions_ident(sub, state_var)
            || guard_var.is_some_and(|gv| slice_mentions_ident(sub, gv))
        {
            return None;
        }
        sub.iter().for_each(|t| code.push_str(t.slice));
        code.push('\n');
    }

    let target = if has_break
        || sets_guard_false
        || (guard_var.is_none() && next_state.is_some_and(|k| !while_cond.eval_int(k)))
    {
        StateTarget::Exit {
            trailing_code: String::new(),
            final_state: next_state,
            sets_guard_false,
        }
    } else if let Some(k) = next_state {
        StateTarget::State(k)
    } else {
        default_target?.clone()
    };
    Some((code, target))
}

fn resolve_exit_chain(
    target: &StateTarget,
    blocks: &HashMap<i64, StateBlock>,
    else_block: Option<&StateBlock>,
) -> Option<(String, Option<i64>, bool)> {
    match target {
        StateTarget::Exit {
            trailing_code,
            final_state,
            sets_guard_false,
        } => Some((trailing_code.clone(), *final_state, *sets_guard_false)),
        StateTarget::State(start) => {
            let (mut code, mut cur, mut seen) = (String::new(), *start, HashSet::new());
            for _ in 0..16 {
                if !seen.insert(cur) {
                    return None;
                }
                let blk = blocks.get(&cur).or(else_block)?;
                if !blk.prefix_code.trim().is_empty() {
                    code.push_str(blk.prefix_code.trim());
                    code.push('\n');
                }
                match &blk.term {
                    StateTerm::Exit {
                        final_state,
                        sets_guard_false,
                    } => {
                        return Some((code, (*final_state).or(Some(cur)), *sets_guard_false));
                    }
                    StateTerm::Goto(next) => cur = *next,
                    StateTerm::Branch { .. } => return None,
                }
            }
            None
        }
    }
}

fn follow_body_to_header(
    target: &StateTarget,
    header: i64,
    blocks: &HashMap<i64, StateBlock>,
    else_block: Option<&StateBlock>,
) -> Option<Vec<i64>> {
    let &StateTarget::State(mut cur) = target else {
        return None;
    };
    let (mut path, mut seen) = (Vec::new(), HashSet::new());
    for _ in 0..MAX_STATE_UNROLL_STEPS {
        if cur == header {
            return Some(path);
        }
        if !seen.insert(cur) {
            return None;
        }
        let blk = blocks.get(&cur).or(else_block)?;
        let StateTerm::Goto(next) = blk.term else {
            return None;
        };
        path.push(cur);
        cur = next;
    }
    None
}

fn emit_merged_states(bodies: &[&str], extra_later: &str) -> String {
    let mut out = String::new();
    for (idx, body) in bodies.iter().enumerate() {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            continue;
        }
        let b_toks: Vec<Tok<'_>> = Scanner::new(trimmed).collect();
        let locals = collect_decl_counts(&b_toks);
        let mut collides = false;
        if !locals.is_empty() {
            let rest_str: String = bodies[idx + 1..]
                .iter()
                .copied()
                .chain(std::iter::once(extra_later))
                .collect::<Vec<_>>()
                .join("\n");
            let r_toks: Vec<Tok<'_>> = Scanner::new(&rest_str).collect();
            for name in locals.keys() {
                if slice_mentions_ident(&r_toks, name) {
                    collides = true;
                    break;
                }
            }
        }
        if collides {
            out.push_str("do\n");
            out.push_str(trimmed);
            out.push_str("\nend\n");
        } else {
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out
}

fn negate_condition_clean(cond: &str) -> String {
    let toks: Vec<Tok<'_>> = Scanner::new(cond)
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .collect();
    if toks.len() >= 2 && toks[0].slice == "not" {
        let rest: String = cond[toks[0].slice.len()..].trim().to_owned();
        if rest.starts_with('(') && rest.ends_with(')') {
            return rest[1..rest.len() - 1].trim().to_owned();
        }
        return rest;
    }
    let (mut depth, mut top_cmp) = (0usize, None);
    for (i, t) in toks.iter().enumerate() {
        if matches!(t.slice, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && matches!(t.slice, "and" | "or") {
            top_cmp = None;
            break;
        } else if depth == 0 && matches!(t.slice, "==" | "~=" | "<" | "<=" | ">" | ">=") {
            if top_cmp.is_some() {
                top_cmp = None;
                break;
            }
            top_cmp = Some((i, t.slice));
        }
    }
    if let Some((idx, op)) = top_cmp {
        let inv = match op {
            "==" => "~=",
            "~=" => "==",
            "<" => ">=",
            "<=" => ">",
            ">" => "<=",
            ">=" => "<",
            _ => unreachable!(),
        };
        let lhs = toks[..idx]
            .iter()
            .map(|t| t.slice)
            .collect::<Vec<_>>()
            .join(" ");
        let rhs = toks[idx + 1..]
            .iter()
            .map(|t| t.slice)
            .collect::<Vec<_>>()
            .join(" ");
        return format!("{lhs} {inv} {rhs}");
    }
    format!("not ({cond})")
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_cfg_output(
    init_state: i64,
    blocks: &HashMap<i64, StateBlock>,
    else_block: Option<&StateBlock>,
    state_var: &str,
    guard_var: Option<&str>,
    used_state_after: bool,
    used_guard_after: bool,
) -> Option<String> {
    let (mut chain, mut seen, mut cur) = (Vec::new(), HashMap::new(), init_state);
    for _ in 0..MAX_STATE_UNROLL_STEPS {
        if let Some(&prev_pos) = seen.get(&cur) {
            if prev_pos == 0 {
                let bodies: Vec<&str> = chain
                    .iter()
                    .filter_map(|id| {
                        blocks
                            .get(id)
                            .or(else_block)
                            .map(|b| b.prefix_code.as_str())
                    })
                    .collect();
                let mut out = String::from("while true do\n");
                out.push_str(&emit_merged_states(&bodies, ""));
                out.push_str("end\n");
                return Some(out);
            }
            return None;
        }
        let blk = blocks.get(&cur).or(else_block)?;
        match &blk.term {
            StateTerm::Exit {
                final_state,
                sets_guard_false,
            } => {
                chain.push(cur);
                let bodies: Vec<&str> = chain
                    .iter()
                    .filter_map(|id| {
                        blocks
                            .get(id)
                            .or(else_block)
                            .map(|b| b.prefix_code.as_str())
                    })
                    .collect();
                let mut out = emit_merged_states(&bodies, "");
                if used_state_after && let Some(fs) = final_state {
                    let _ = writeln!(out, "{state_var} = {fs}");
                }
                if used_guard_after
                    && *sets_guard_false
                    && let Some(gv) = guard_var
                {
                    let _ = writeln!(out, "{gv} = false");
                }
                return Some(out);
            }
            StateTerm::Goto(next) => {
                seen.insert(cur, chain.len());
                chain.push(cur);
                cur = *next;
            }
            StateTerm::Branch {
                cond,
                then_code,
                then_target,
                else_code,
                else_target,
            } => {
                let branch_idx = chain.len();
                seen.insert(cur, branch_idx);
                chain.push(cur);

                let emit_post = |out: &mut String, exit_code: &str, fs: Option<i64>, gf: bool| {
                    if !exit_code.trim().is_empty() {
                        out.push_str(exit_code.trim());
                        out.push('\n');
                    }
                    if used_state_after && let Some(f) = fs {
                        let _ = writeln!(out, "{state_var} = {f}");
                    }
                    if used_guard_after
                        && gf
                        && let Some(gv) = guard_var
                    {
                        let _ = writeln!(out, "{gv} = false");
                    }
                };

                // Check Case C: Pre-tested `while <cond> do ... end`
                if blk.prefix_code.trim().is_empty()
                    && then_code.trim().is_empty()
                    && else_code.trim().is_empty()
                {
                    if let (Some(body_ids), Some((ex_code, fs, gf))) = (
                        follow_body_to_header(then_target, cur, blocks, else_block),
                        resolve_exit_chain(else_target, blocks, else_block),
                    ) {
                        let pre_bodies: Vec<&str> = chain[..branch_idx]
                            .iter()
                            .filter_map(|id| {
                                blocks
                                    .get(id)
                                    .or(else_block)
                                    .map(|b| b.prefix_code.as_str())
                            })
                            .collect();
                        let loop_bodies: Vec<&str> = body_ids
                            .iter()
                            .filter_map(|id| {
                                blocks
                                    .get(id)
                                    .or(else_block)
                                    .map(|b| b.prefix_code.as_str())
                            })
                            .collect();
                        let mut out = emit_merged_states(&pre_bodies, cond);
                        let _ = writeln!(out, "while {cond} do");
                        out.push_str(&emit_merged_states(&loop_bodies, cond));
                        out.push_str("end\n");
                        emit_post(&mut out, &ex_code, fs, gf);
                        return Some(out);
                    }
                    if let (Some(body_ids), Some((ex_code, fs, gf))) = (
                        follow_body_to_header(else_target, cur, blocks, else_block),
                        resolve_exit_chain(then_target, blocks, else_block),
                    ) {
                        let pre_bodies: Vec<&str> = chain[..branch_idx]
                            .iter()
                            .filter_map(|id| {
                                blocks
                                    .get(id)
                                    .or(else_block)
                                    .map(|b| b.prefix_code.as_str())
                            })
                            .collect();
                        let loop_bodies: Vec<&str> = body_ids
                            .iter()
                            .filter_map(|id| {
                                blocks
                                    .get(id)
                                    .or(else_block)
                                    .map(|b| b.prefix_code.as_str())
                            })
                            .collect();
                        let mut out = emit_merged_states(&pre_bodies, cond);
                        let _ = writeln!(out, "while {} do", negate_condition_clean(cond));
                        out.push_str(&emit_merged_states(&loop_bodies, cond));
                        out.push_str("end\n");
                        emit_post(&mut out, &ex_code, fs, gf);
                        return Some(out);
                    }
                }

                // Check Case A / B: Post-tested `repeat ... until` or `while true do ... break end`
                let then_loop = match then_target {
                    StateTarget::State(s) => seen.get(s).copied(),
                    StateTarget::Exit { .. } => None,
                };
                let else_loop = match else_target {
                    StateTarget::State(s) => seen.get(s).copied(),
                    StateTarget::Exit { .. } => None,
                };

                if let (Some(h_pos), Some((ex_code, fs, gf))) = (
                    else_loop,
                    resolve_exit_chain(then_target, blocks, else_block),
                ) {
                    let pre_bodies: Vec<&str> = chain[..h_pos]
                        .iter()
                        .filter_map(|id| {
                            blocks
                                .get(id)
                                .or(else_block)
                                .map(|b| b.prefix_code.as_str())
                        })
                        .collect();
                    let loop_bodies: Vec<&str> = chain[h_pos..]
                        .iter()
                        .filter_map(|id| {
                            blocks
                                .get(id)
                                .or(else_block)
                                .map(|b| b.prefix_code.as_str())
                        })
                        .collect();
                    let mut out = emit_merged_states(&pre_bodies, "");
                    if then_code.trim().is_empty() && else_code.trim().is_empty() {
                        out.push_str("repeat\n");
                        out.push_str(&emit_merged_states(&loop_bodies, cond));
                        let _ = writeln!(out, "until {cond}");
                        emit_post(&mut out, &ex_code, fs, gf);
                    } else {
                        out.push_str("while true do\n");
                        out.push_str(&emit_merged_states(&loop_bodies, cond));
                        let _ = writeln!(out, "if {cond} then");
                        if !then_code.trim().is_empty() {
                            out.push_str(then_code.trim());
                            out.push('\n');
                        }
                        emit_post(&mut out, &ex_code, fs, gf);
                        out.push_str("break\n");
                        if !else_code.trim().is_empty() {
                            out.push_str("else\n");
                            out.push_str(else_code.trim());
                            out.push('\n');
                        }
                        out.push_str("end\nend\n");
                    }
                    return Some(out);
                }

                if let (Some(h_pos), Some((ex_code, fs, gf))) = (
                    then_loop,
                    resolve_exit_chain(else_target, blocks, else_block),
                ) {
                    let pre_bodies: Vec<&str> = chain[..h_pos]
                        .iter()
                        .filter_map(|id| {
                            blocks
                                .get(id)
                                .or(else_block)
                                .map(|b| b.prefix_code.as_str())
                        })
                        .collect();
                    let loop_bodies: Vec<&str> = chain[h_pos..]
                        .iter()
                        .filter_map(|id| {
                            blocks
                                .get(id)
                                .or(else_block)
                                .map(|b| b.prefix_code.as_str())
                        })
                        .collect();
                    let mut out = emit_merged_states(&pre_bodies, "");
                    if then_code.trim().is_empty() && else_code.trim().is_empty() {
                        out.push_str("repeat\n");
                        out.push_str(&emit_merged_states(&loop_bodies, cond));
                        let _ = writeln!(out, "until {}", negate_condition_clean(cond));
                        emit_post(&mut out, &ex_code, fs, gf);
                    } else {
                        out.push_str("while true do\n");
                        out.push_str(&emit_merged_states(&loop_bodies, cond));
                        let _ = writeln!(out, "if {cond} then");
                        if !then_code.trim().is_empty() {
                            out.push_str(then_code.trim());
                            out.push('\n');
                        }
                        out.push_str("else\n");
                        if !else_code.trim().is_empty() {
                            out.push_str(else_code.trim());
                            out.push('\n');
                        }
                        emit_post(&mut out, &ex_code, fs, gf);
                        out.push_str("break\nend\nend\n");
                    }
                    return Some(out);
                }
                return None;
            }
        }
    }
    None
}

// ============================================================================
//  Layer 3: Pure-Function Sandbox Evaluation (Restricted mlua)
// ============================================================================

struct PureFnInfo<'a> {
    name: &'a str,
    def_start: usize,
    def_end: usize,
}

struct SnapshotItem {
    end_tok: usize,
    text: String,
}

fn evaluate_pure_functions_sandbox(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);

    let mut unsafe_vars: HashSet<&str> = HashSet::new();
    let (mut depth, mut tern) = (0usize, 0usize);
    for (idx, tok) in tokens.iter().enumerate() {
        let prev = prev_sig_slice(&tokens, idx);
        if tok.kind == TokKind::Word && !matches!(prev, Some("." | ":")) {
            match tok.slice {
                "if" => {
                    if is_ternary_if_token(&tokens, idx)
                        || (tern > 0 && matches!(prev, Some("then" | "else")))
                    {
                        tern += 1;
                    } else {
                        depth += 1;
                    }
                }
                "do" | "function" | "repeat" => depth += 1,
                "else" if tern > 0 => tern -= 1,
                "end" | "until" => depth = depth.saturating_sub(1),
                _ => {}
            }
            if depth > 0
                && !matches!(prev, Some("local" | "function" | "{" | "," | ";"))
                && let Some((ni, nx)) = next_sig_with_idx(&tokens, idx)
                && (matches!(
                    nx.slice,
                    "=" | "+=" | "-=" | "*=" | "/=" | "//=" | "%=" | "^=" | "..="
                ) || (nx.slice == "["
                    && find_matching_delim(&tokens, ni, "[", "]").is_some_and(|c| {
                        matches!(next_sig_slice(&tokens, c), Some("=" | "+=" | "-="))
                    })))
            {
                unsafe_vars.insert(tok.slice);
            }
        }
    }

    let mut snapshot_items: Vec<SnapshotItem> = Vec::new();
    let mut pure_const_vars: HashSet<&str> = HashSet::new();
    let mut pure_fns: Vec<PureFnInfo<'_>> = Vec::new();
    let mut pure_fn_names: HashSet<&str> = HashSet::new();

    let stmts = split_block_statements(&tokens).unwrap_or_default();
    for (s, e) in stmts {
        let sub = &tokens[s..=e];
        if let Some((fn_name, open_i)) = match_fn_decl_head(&tokens, s, e, &decls, &unsafe_vars)
            && let Some(close_i) = find_matching_delim(&tokens, open_i, "(", ")")
        {
            let bs = match next_sig_with_idx(&tokens, close_i) {
                Some((col, ct)) if ct.slice == ":" => skip_luau_return_type(&tokens, col),
                _ => close_i + 1,
            };
            if let Some((_, fn_end)) = find_matching_if_end(&tokens, bs)
                && fn_end == e
                && e.saturating_sub(s) <= 4096
            {
                let params = extract_fn_params(&tokens[open_i + 1..close_i]);
                if is_function_pure(
                    &tokens[bs..fn_end],
                    fn_name,
                    &params,
                    &pure_const_vars,
                    &pure_fn_names,
                ) {
                    pure_fn_names.insert(fn_name);
                    pure_fns.push(PureFnInfo {
                        name: fn_name,
                        def_start: s,
                        def_end: e,
                    });
                    snapshot_items.push(SnapshotItem {
                        end_tok: e,
                        text: sub.iter().map(|t| t.slice).collect(),
                    });
                    continue;
                }
            }
        }

        if let Some(var_name) = match_pure_top_var_stmt(sub, &decls, &unsafe_vars, &pure_const_vars)
        {
            pure_const_vars.insert(var_name);
            snapshot_items.push(SnapshotItem {
                end_tok: e,
                text: sub.iter().map(|t| t.slice).collect(),
            });
        }
    }

    if pure_fns.is_empty() {
        return (None, 0);
    }

    let fn_map: HashMap<&str, &PureFnInfo<'_>> = pure_fns.iter().map(|f| (f.name, f)).collect();
    let Ok((lua, env, deadline)) = create_restricted_sandbox() else {
        return (None, 0);
    };

    let (mut out, mut folds, mut idx) = (String::with_capacity(source.len()), 0usize, 0usize);
    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok.kind == TokKind::Word
            && !matches!(prev_sig_slice(&tokens, idx), Some("." | ":" | "function"))
            && let Some(&fi) = fn_map.get(tok.slice)
            && !(idx >= fi.def_start && idx <= fi.def_end)
            && fi.def_end < idx
            && is_value_position_call(&tokens, idx)
            && let Some((oi, ot)) = next_sig_with_idx(&tokens, idx)
            && ot.slice == "("
            && let Some(ci) = find_matching_delim(&tokens, oi, "(", ")")
            && args_are_pure(&tokens[oi + 1..ci], &pure_const_vars, &decls)
        {
            let call_expr: String = tokens[idx..=ci].iter().map(|t| t.slice).collect();
            let mut chunk = String::new();
            for item in &snapshot_items {
                if item.end_tok < idx {
                    chunk.push_str(&item.text);
                    chunk.push('\n');
                }
            }
            chunk.push_str("return ");
            chunk.push_str(&call_expr);

            if let Some(lit) = eval_chunk_in_sandbox(&lua, &env, &deadline, &chunk) {
                out.push_str(&lit);
                folds += 1;
                idx = ci + 1;
                continue;
            }
        }
        out.push_str(tok.slice);
        idx += 1;
    }
    if folds == 0 {
        (None, 0)
    } else {
        (Some(out), folds)
    }
}

fn match_fn_decl_head<'a>(
    tokens: &[Tok<'a>],
    s: usize,
    e: usize,
    decls: &HashMap<&str, usize>,
    unsafe_vars: &HashSet<&str>,
) -> Option<(&'a str, usize)> {
    let t0 = tokens[s];
    if t0.slice == "local" {
        let (n1, t1) = next_sig_with_idx(tokens, s)?;
        if t1.slice == "function" {
            let (ni, nt) = next_sig_with_idx(tokens, n1)?;
            let (oi, ot) = next_sig_with_idx(tokens, ni)?;
            if nt.kind == TokKind::Word
                && ot.slice == "("
                && oi <= e
                && !unsafe_vars.contains(nt.slice)
            {
                return Some((nt.slice, oi));
            }
        } else if t1.kind == TokKind::Word && !unsafe_vars.contains(t1.slice) {
            let (ei, et) = next_sig_with_idx(tokens, n1)?;
            let (fi, ft) = next_sig_with_idx(tokens, ei)?;
            let (oi, ot) = next_sig_with_idx(tokens, fi)?;
            if et.slice == "=" && ft.slice == "function" && ot.slice == "(" && oi <= e {
                return Some((t1.slice, oi));
            }
        }
    } else if t0.slice == "function" {
        let (ni, nt) = next_sig_with_idx(tokens, s)?;
        let (oi, ot) = next_sig_with_idx(tokens, ni)?;
        if nt.kind == TokKind::Word
            && ot.slice == "("
            && oi <= e
            && decls.get(nt.slice) == Some(&1)
            && !unsafe_vars.contains(nt.slice)
        {
            return Some((nt.slice, oi));
        }
    }
    None
}

fn match_pure_top_var_stmt<'a>(
    sub: &[Tok<'a>],
    decls: &HashMap<&str, usize>,
    unsafe_vars: &HashSet<&str>,
    pure_vars: &HashSet<&str>,
) -> Option<&'a str> {
    if sub.len() < 3 || sub.len() > 65_536 {
        return None;
    }
    let (var_name, rhs_start) = if sub[0].slice == "local" {
        let (ni, nt) = next_sig_with_idx(sub, 0)?;
        if nt.kind != TokKind::Word
            || decls.get(nt.slice) != Some(&1)
            || unsafe_vars.contains(nt.slice)
        {
            return None;
        }
        let (ei, et) = next_sig_with_idx(sub, ni)?;
        if et.slice != "=" {
            return None;
        }
        (nt.slice, ei + 1)
    } else if sub[0].kind == TokKind::Word && !unsafe_vars.contains(sub[0].slice) {
        let (ai, at) = next_sig_with_idx(sub, 0)?;
        if at.slice == "="
            && (decls.get(sub[0].slice) == Some(&1) || pure_vars.contains(sub[0].slice))
        {
            (sub[0].slice, ai + 1)
        } else if at.slice == "["
            && pure_vars.contains(sub[0].slice)
            && let Some(ci) = find_matching_delim(sub, ai, "[", "]")
            && let Some((ei, et)) = next_sig_with_idx(sub, ci)
            && et.slice == "="
        {
            (sub[0].slice, ei + 1)
        } else {
            return None;
        }
    } else {
        return None;
    };

    if rhs_start < sub.len() && is_pure_initializer(&sub[rhs_start..], decls) {
        Some(var_name)
    } else {
        None
    }
}

fn extract_fn_params<'a>(slice: &[Tok<'a>]) -> Vec<&'a str> {
    let (mut params, mut in_type, mut depth) = (Vec::new(), false, 0usize);
    for t in slice {
        if matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            continue;
        }
        if in_type {
            if matches!(t.slice, "(" | "{" | "<") {
                depth += 1;
            } else if matches!(t.slice, ")" | "}" | ">") && depth > 0 {
                depth -= 1;
            } else if depth == 0 && t.slice == "," {
                in_type = false;
            }
        } else if t.slice == ":" {
            in_type = true;
        } else if t.kind == TokKind::Word && t.slice != "..." {
            params.push(t.slice);
        }
    }
    params
}

fn is_function_pure(
    body: &[Tok<'_>],
    fn_name: &str,
    params: &[&str],
    const_vars: &HashSet<&str>,
    prior_fns: &HashSet<&str>,
) -> bool {
    let mut has_return = false;
    let mut locals: HashSet<&str> = params.iter().copied().collect();
    locals.insert(fn_name);
    let param_set: HashSet<&str> = params.iter().copied().collect();

    for (i, t) in body.iter().enumerate() {
        if t.kind != TokKind::Word {
            continue;
        }
        let prev = prev_sig_slice(body, i);
        if matches!(prev, Some("." | ":")) {
            if matches!(t.slice, "random" | "randomseed") {
                return false;
            }
            continue;
        }
        if matches!(prev, Some("{" | "," | ";")) && next_sig_slice(body, i) == Some("=") {
            continue;
        }
        if t.slice == "return" {
            has_return = true;
            continue;
        }
        if is_luau_keyword(t.slice) {
            if t.slice == "local"
                && let Some((ni, v)) = next_sig_with_idx(body, i)
            {
                if v.slice == "function"
                    && let Some((_, nm)) = next_sig_with_idx(body, ni)
                {
                    locals.insert(nm.slice);
                } else if v.kind == TokKind::Word {
                    locals.insert(v.slice);
                }
            } else if t.slice == "for" {
                let mut k = i + 1;
                while k < body.len() {
                    if !matches!(body[k].kind, TokKind::Whitespace | TokKind::Comment) {
                        if body[k].kind == TokKind::Word {
                            locals.insert(body[k].slice);
                        } else if body[k].slice != "," {
                            break;
                        }
                    }
                    k += 1;
                }
            }
            continue;
        }
        if prev == Some(",") {
            let mut b = i;
            while b > 0 {
                b -= 1;
                if matches!(body[b].kind, TokKind::Whitespace | TokKind::Comment) {
                    continue;
                }
                if body[b].slice == "local" {
                    locals.insert(t.slice);
                    break;
                }
                if body[b].slice != "," && body[b].kind != TokKind::Word {
                    break;
                }
            }
        }
        if param_set.contains(t.slice)
            && let Some((ni, nx)) = next_sig_with_idx(body, i)
            && (nx.slice == "="
                || (nx.slice == "["
                    && find_matching_delim(body, ni, "[", "]").is_some_and(|c| {
                        matches!(next_sig_slice(body, c), Some("=" | "+=" | "-="))
                    }))
                || (nx.slice == "."
                    && next_sig_with_idx(body, ni).is_some_and(|(fi, _)| {
                        matches!(next_sig_slice(body, fi), Some("=" | "+=" | "-="))
                    })))
        {
            return false;
        }
        if !(locals.contains(t.slice)
            || is_pure_stdlib_root(t.slice)
            || const_vars.contains(t.slice)
            || prior_fns.contains(t.slice))
        {
            return false;
        }
    }
    has_return
}

fn is_value_position_call(tokens: &[Tok<'_>], fn_idx: usize) -> bool {
    matches!(
        prev_sig_slice(tokens, fn_idx),
        Some(
            "=" | "("
                | "["
                | "{"
                | ","
                | "return"
                | "if"
                | "elseif"
                | "while"
                | "until"
                | "not"
                | "#"
                | "+"
                | "-"
                | "*"
                | "/"
                | "//"
                | "%"
                | "^"
                | ".."
                | "=="
                | "~="
                | "<"
                | "<="
                | ">"
                | ">="
                | "and"
                | "or"
                | "+="
                | "-="
                | "*="
                | "/="
                | "//="
                | "%="
                | "^="
                | "..="
                | "then"
                | "else"
        )
    )
}

fn args_are_pure(
    args: &[Tok<'_>],
    const_vars: &HashSet<&str>,
    decls: &HashMap<&str, usize>,
) -> bool {
    args.iter().enumerate().all(|(i, t)| {
        if t.kind != TokKind::Word {
            return true;
        }
        let prev = prev_sig_slice(args, i);
        matches!(prev, Some("." | ":"))
            || (matches!(prev, Some("{" | "," | ";")) && next_sig_slice(args, i) == Some("="))
            || matches!(t.slice, "true" | "false" | "nil")
            || const_vars.contains(t.slice)
            || (is_pure_stdlib_root(t.slice) && !decls.contains_key(t.slice))
    })
}

fn create_restricted_sandbox() -> mlua::Result<(Lua, Table, Arc<Mutex<Instant>>)> {
    let lua = Lua::new();
    let _ = lua.set_memory_limit(SANDBOX_MEMORY_BYTES);
    let deadline = Arc::new(Mutex::new(
        Instant::now() + Duration::from_millis(SANDBOX_TIMEOUT_MS),
    ));
    let dl = Arc::clone(&deadline);
    lua.set_interrupt(move |_| {
        if Instant::now() > *dl.lock() {
            return Err(mlua::Error::RuntimeError(
                "Sandbox eval quota reached".to_owned(),
            ));
        }
        Ok(VmState::Continue)
    });
    let g = lua.globals();
    let env = lua.create_table()?;
    for name in [
        "bit32", "string", "table", "math", "utf8", "tonumber", "tostring", "type", "typeof",
        "pairs", "ipairs", "next", "select", "unpack", "pcall", "xpcall", "rawget", "rawset",
        "rawequal", "rawlen", "assert",
    ] {
        if let Ok(v) = g.get::<Value>(name)
            && !v.is_nil()
        {
            env.set(name, v)?;
        }
    }
    for d in [
        "os",
        "io",
        "debug",
        "package",
        "require",
        "load",
        "loadstring",
        "dofile",
        "loadfile",
        "collectgarbage",
        "getfenv",
        "setfenv",
        "print",
        "warn",
    ] {
        let _ = g.set(d, Value::Nil);
    }
    Ok((lua, env, deadline))
}

fn eval_chunk_in_sandbox(
    lua: &Lua,
    env: &Table,
    deadline: &Arc<Mutex<Instant>>,
    chunk: &str,
) -> Option<String> {
    *deadline.lock() = Instant::now() + Duration::from_millis(SANDBOX_TIMEOUT_MS);
    let f = lua
        .load(chunk)
        .set_name("=PureSandbox")
        .into_function()
        .ok()?;
    let _ = f.set_environment(env.clone()).ok()?;
    let mv: MultiValue = f.call(()).ok()?;
    if mv.len() != 1 {
        return None;
    }
    match mv.into_iter().next()? {
        Value::Nil => Some("nil".to_owned()),
        Value::Boolean(b) => Some(b.to_string()),
        Value::Integer(n) => Some(n.to_string()),
        Value::Number(n) => format_luau_f64(n),
        Value::String(s) => {
            let bytes = s.as_bytes();
            (bytes.len() <= 4096)
                .then(|| std::str::from_utf8(&bytes).ok().map(quote_clean_string))
                .flatten()
        }
        _ => None,
    }
}

// ============================================================================
//  Dead Code Elimination (DCE)
// ============================================================================

fn eliminate_dead_locals(source: &str) -> (Option<String>, usize) {
    let (mut cur, mut total) = (source.to_owned(), 0usize);
    for _ in 0..8 {
        if let (Some(next), n) = eliminate_dead_locals_once(&cur) {
            cur = next;
            total += n;
        } else {
            break;
        }
    }
    if total == 0 {
        (None, 0)
    } else {
        (Some(cur), total)
    }
}

fn eliminate_dead_locals_once(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let decls = collect_decl_counts(&tokens);
    let mut refs: HashMap<&str, Vec<usize>> = HashMap::new();

    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Word
            && !matches!(prev_sig_slice(&tokens, idx), Some("." | ":"))
            && !(matches!(prev_sig_slice(&tokens, idx), Some("{" | "," | ";"))
                && next_sig_slice(&tokens, idx) == Some("="))
        {
            refs.entry(tok.slice).or_default().push(idx);
        }
    }

    let mut remove: Vec<(usize, usize)> = Vec::new();
    let mut write_only_locals: Vec<(&str, usize)> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        if tokens[i].kind == TokKind::Word
            && tokens[i].slice == "local"
            && !matches!(prev_sig_slice(&tokens, i), Some("." | ":"))
        {
            if let Some((fi, ft)) = next_sig_with_idx(&tokens, i)
                && ft.slice == "function"
                && let Some((ni, nt)) = next_sig_with_idx(&tokens, fi)
                && nt.kind == TokKind::Word
                && decls.get(nt.slice) == Some(&1)
                && let Some((oi, ot)) = next_sig_with_idx(&tokens, ni)
                && ot.slice == "("
                && let Some(ci) = find_matching_delim(&tokens, oi, "(", ")")
            {
                let bs = match next_sig_with_idx(&tokens, ci) {
                    Some((col, ct)) if ct.slice == ":" => skip_luau_return_type(&tokens, col),
                    _ => ci + 1,
                };
                if let Some((_, end_idx)) = find_matching_if_end(&tokens, bs) {
                    let used = refs
                        .get(nt.slice)
                        .is_some_and(|ps| ps.iter().any(|&p| p < i || p > end_idx));
                    if !used {
                        remove.push((i, end_idx));
                        i = end_idx + 1;
                        continue;
                    }
                }
            } else if let Some((ni, nt)) = next_sig_with_idx(&tokens, i)
                && nt.kind == TokKind::Word
                && decls.get(nt.slice) == Some(&1)
            {
                let nx = next_sig_with_idx(&tokens, ni);
                if let Some((ei, et)) = nx
                    && et.slice == "="
                    && let Some(stmt_end) = find_pure_local_stmt_end(&tokens, ei + 1, &decls)
                {
                    let used = refs
                        .get(nt.slice)
                        .is_some_and(|ps| ps.iter().any(|&p| p < i || p > stmt_end));
                    if !used {
                        remove.push((i, stmt_end));
                        i = stmt_end + 1;
                        continue;
                    }
                    write_only_locals.push((nt.slice, i));
                } else if nx.is_none_or(|(_, nxt)| {
                    !matches!(nxt.slice, "," | ":" | "(" | "=" | ".")
                        && !fmt_can_continue_stmt(nt, nxt)
                }) {
                    let used = refs
                        .get(nt.slice)
                        .is_some_and(|ps| ps.iter().any(|&p| p != ni));
                    if !used {
                        remove.push((i, ni));
                        i = ni + 1;
                        continue;
                    }
                    write_only_locals.push((nt.slice, i));
                }
            }
        }
        i += 1;
    }

    // Eliminate write-only pure locals (e.g. `local var_1 = {...}; var_1 = {...}; var_1[1] = ...`)
    for (var, local_idx) in write_only_locals {
        if let Some(ps) = refs.get(var) {
            let mut spans = Vec::with_capacity(ps.len());
            let mut ok = true;
            for &pos in ps {
                if prev_sig_slice(&tokens, pos) == Some("local") {
                    if let Some((ei, et)) = next_sig_with_idx(&tokens, pos)
                        && et.slice == "="
                        && let Some(end_i) = find_pure_local_stmt_end(&tokens, ei + 1, &decls)
                    {
                        spans.push((local_idx, end_i));
                        continue;
                    }
                    spans.push((local_idx, pos));
                } else if prev_sig_with_idx(&tokens, pos)
                    .is_none_or(|(_, pt)| !fmt_can_continue_stmt(pt, tokens[pos]))
                {
                    if let Some((ei, et)) = next_sig_with_idx(&tokens, pos)
                        && et.slice == "="
                        && let Some(end_i) = find_pure_local_stmt_end(&tokens, ei + 1, &decls)
                    {
                        spans.push((pos, end_i));
                        continue;
                    }
                    if let Some((bi, bt)) = next_sig_with_idx(&tokens, pos)
                        && bt.slice == "["
                        && let Some(cb) = find_matching_delim(&tokens, bi, "[", "]")
                        && is_pure_initializer(&tokens[bi + 1..cb], &decls)
                        && let Some((ei, et)) = next_sig_with_idx(&tokens, cb)
                        && et.slice == "="
                        && let Some(end_i) = find_pure_local_stmt_end(&tokens, ei + 1, &decls)
                    {
                        spans.push((pos, end_i));
                        continue;
                    }
                    ok = false;
                    break;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                remove.extend(spans);
            }
        }
    }

    if remove.is_empty() {
        return (None, 0);
    }
    remove.sort_by_key(|r| r.0);
    let mut clean: Vec<(usize, usize)> = Vec::with_capacity(remove.len());
    for (s, e) in remove {
        if clean.last().is_none_or(|&(_, pe)| s > pe) {
            clean.push((s, e));
        }
    }
    let (mut out, mut ri, mut ti) = (String::with_capacity(source.len()), 0usize, 0usize);
    while ti < tokens.len() {
        if ri < clean.len() && ti == clean[ri].0 {
            ti = clean[ri].1 + 1;
            ri += 1;
            if ti < tokens.len() && tokens[ti].slice == ";" {
                ti += 1;
            }
            continue;
        }
        out.push_str(tokens[ti].slice);
        ti += 1;
    }
    (Some(out), clean.len())
}

fn find_pure_local_stmt_end(
    tokens: &[Tok<'_>],
    rhs_start: usize,
    decls: &HashMap<&str, usize>,
) -> Option<usize> {
    let (mut p, mut depth, mut last_sig) = (rhs_start, 0usize, None);
    while p < tokens.len() {
        let t = tokens[p];
        if matches!(t.kind, TokKind::Whitespace | TokKind::Comment) {
            p += 1;
            continue;
        }
        if matches!(t.slice, "(" | "[" | "{") {
            depth += 1;
        } else if matches!(t.slice, ")" | "]" | "}") {
            if depth == 0 {
                break;
            }
            depth -= 1;
        } else if depth == 0 {
            if t.slice == ";" || matches!(t.slice, "else" | "elseif" | "end" | "until") {
                break;
            }
            if t.kind == TokKind::Word
                && t.slice == "function"
                && let Some((oi, ot)) = next_sig_with_idx(tokens, p)
                && ot.slice == "("
                && let Some(ci) = find_matching_delim(tokens, oi, "(", ")")
            {
                let bs = match next_sig_with_idx(tokens, ci) {
                    Some((col, ct)) if ct.slice == ":" => skip_luau_return_type(tokens, col),
                    _ => ci + 1,
                };
                if let Some((_, fn_end)) = find_matching_if_end(tokens, bs) {
                    last_sig = Some(fn_end);
                    p = fn_end + 1;
                    continue;
                }
            }
            if let Some(prev_i) = last_sig
                && !fmt_can_continue_stmt(tokens[prev_i], t)
            {
                break;
            }
        }
        last_sig = Some(p);
        p += 1;
    }
    let end_i = last_sig?;
    is_pure_initializer(&tokens[rhs_start..=end_i], decls).then_some(end_i)
}

fn is_pure_initializer(slice: &[Tok<'_>], decls: &HashMap<&str, usize>) -> bool {
    let mut i = 0usize;
    while i < slice.len() {
        let t = slice[i];
        if t.kind == TokKind::Word {
            let prev = prev_sig_slice(slice, i);
            if matches!(prev, Some("." | ":")) {
                if matches!(t.slice, "random" | "randomseed") {
                    return false;
                }
                i += 1;
                continue;
            }
            if matches!(prev, Some("{" | "," | ";")) && next_sig_slice(slice, i) == Some("=") {
                i += 1;
                continue;
            }
            if t.slice == "function" {
                if let Some((oi, _)) = next_sig_with_idx(slice, i)
                    && let Some(ci) = find_matching_delim(slice, oi, "(", ")")
                {
                    let bs = match next_sig_with_idx(slice, ci) {
                        Some((col, ct)) if ct.slice == ":" => skip_luau_return_type(slice, col),
                        _ => ci + 1,
                    };
                    if let Some((_, fn_end)) = find_matching_if_end(slice, bs) {
                        i = fn_end + 1;
                        continue;
                    }
                }
                return false;
            }
            if matches!(
                t.slice,
                "true" | "false" | "nil" | "and" | "or" | "not" | "if" | "then" | "else" | "elseif"
            ) {
                i += 1;
                continue;
            }
            if matches!(t.slice, "_ENV" | "_G") && !decls.contains_key(t.slice) {
                i += 1;
                continue;
            }
            if t.slice == "getfenv"
                && !decls.contains_key("getfenv")
                && let Some((oi, ot)) = next_sig_with_idx(slice, i)
                && ot.slice == "("
                && let Some(ci) = find_matching_delim(slice, oi, "(", ")")
                && is_zero_or_one_arg(&slice[oi + 1..ci])
            {
                i = ci + 1;
                continue;
            }
            if t.slice == "setmetatable"
                && !decls.contains_key("setmetatable")
                && let Some((oi, ot)) = next_sig_with_idx(slice, i)
                && ot.slice == "("
                && let Some(ci) = find_matching_delim(slice, oi, "(", ")")
            {
                let inner: Vec<Tok<'_>> = slice[oi + 1..ci]
                    .iter()
                    .copied()
                    .filter(|a| !matches!(a.kind, TokKind::Whitespace | TokKind::Comment))
                    .collect();
                let mut d = 0usize;
                let comma = inner.iter().position(|a| {
                    if matches!(a.slice, "(" | "[" | "{") {
                        d += 1;
                    } else if matches!(a.slice, ")" | "]" | "}") {
                        d = d.saturating_sub(1);
                    } else if d == 0 && a.slice == "," {
                        return true;
                    }
                    false
                });
                if let Some(cp) = comma
                    && cp == 2
                    && inner[0].slice == "{"
                    && inner[1].slice == "}"
                    && is_pure_initializer(&inner[cp + 1..], decls)
                {
                    i = ci + 1;
                    continue;
                }
            }
            if next_sig_slice(slice, i) == Some("(") && !is_pure_stdlib_root(t.slice) {
                return false;
            }
            if !is_safe_global_alias_root(t.slice) && decls.get(t.slice) != Some(&1) {
                return false;
            }
            if next_sig_slice(slice, i) == Some(":") {
                return false;
            }
        }
        i += 1;
    }
    true
}

// ============================================================================
//  Pass 1F: Semantic Type-Inferred Identifier Renaming
// ============================================================================

fn rename_obfuscated_identifiers(source: &str) -> (Option<String>, usize) {
    let tokens: Vec<Tok<'_>> = Scanner::new(source).collect();
    let mut mapping: HashMap<&str, String> = HashMap::new();
    let mut used: HashSet<String> = HashSet::new();
    let mut counters: HashMap<&'static str, usize> = HashMap::new();

    for tok in &tokens {
        if tok.kind == TokKind::Word && !is_obfuscated_ident(tok.slice) {
            used.insert(tok.slice.to_owned());
        }
    }
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind != TokKind::Word
            || !is_obfuscated_ident(tok.slice)
            || mapping.contains_key(tok.slice)
            || matches!(prev_sig_slice(&tokens, i), Some("." | ":"))
        {
            continue;
        }
        let base = infer_semantic_hint(&tokens, i);
        let name = loop {
            let n = counters.entry(base).or_insert(0);
            *n += 1;
            let cand = format!("{base}_{n}");
            if used.insert(cand.clone()) {
                break cand;
            }
        };
        mapping.insert(tok.slice, name);
    }
    if mapping.is_empty() {
        return (None, 0);
    }
    let mut out = String::with_capacity(source.len());
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Word
            && !matches!(prev_sig_slice(&tokens, i), Some("." | ":"))
            && let Some(clean) = mapping.get(tok.slice)
        {
            out.push_str(clean);
            continue;
        }
        out.push_str(tok.slice);
    }
    (Some(out), mapping.len())
}

fn is_obfuscated_ident(name: &str) -> bool {
    if name.starts_with("_0x")
        || (name.starts_with("L_") && name.len() >= 6)
        || (name.len() >= 4 && name.bytes().all(|b| b == b'_'))
    {
        return true;
    }
    if name.len() >= 6 {
        let il = name
            .bytes()
            .filter(|&b| matches!(b, b'l' | b'I' | b'1'))
            .count();
        let o0 = name
            .bytes()
            .filter(|&b| matches!(b, b'O' | b'0' | b'o'))
            .count();
        return il * 100 / name.len() >= 80 || o0 * 100 / name.len() >= 80;
    }
    false
}

fn infer_semantic_hint(tokens: &[Tok<'_>], idx: usize) -> &'static str {
    if next_sig_slice(tokens, idx) == Some("=") {
        let snippet: String = tokens
            .iter()
            .skip(idx + 1)
            .take(14)
            .map(|t| t.slice)
            .collect();
        if snippet.contains("GetService") {
            return if snippet.contains("Players") {
                "players"
            } else if snippet.contains("HttpService") {
                "http_service"
            } else if snippet.contains("ReplicatedStorage") {
                "rep_storage"
            } else if snippet.contains("RunService") {
                "run_service"
            } else {
                "service"
            };
        }
        if snippet.contains("LocalPlayer") {
            return "local_player";
        }
        if snippet.contains("RemoteEvent") || snippet.contains("FireServer") {
            return "remote";
        }
        if snippet.contains("Instance.new") {
            return "instance";
        }
        if snippet.contains("loadstring") {
            return "payload_fn";
        }
        if snippet.contains("http://") || snippet.contains("https://") {
            return "url";
        }
    }
    if prev_sig_slice(tokens, idx) == Some("function") {
        "fn"
    } else {
        "var"
    }
}

// ============================================================================
//  STAGE 2: Dynamic mlua Honeypot Unpacker
// ============================================================================

#[derive(Default)]
struct HoneypotCapture {
    unpacked_sources: Vec<String>,
    urls: Vec<String>,
    asset_ids: Vec<u64>,
    remotes: Vec<String>,
    strings: Vec<String>,
    env_tampered: bool,
    timed_out: bool,
}

#[derive(Clone)]
struct HoneypotProxy {
    path: String,
    capture: Arc<Mutex<HoneypotCapture>>,
}

impl HoneypotProxy {
    fn record_url(&self, s: &str) {
        let mut c = self.capture.lock();
        if c.urls.len() < MAX_CAPTURED_ITEMS && !c.urls.iter().any(|u| u == s) {
            c.urls.push(s.to_owned());
        }
    }

    fn record_remote(&self, msg: String) {
        let mut c = self.capture.lock();
        if c.remotes.len() < MAX_CAPTURED_ITEMS && !c.remotes.iter().any(|r| r == &msg) {
            c.remotes.push(msg);
        }
    }
}

impl UserData for HoneypotProxy {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            let k = format_val(&key);
            match k.as_str() {
                "Name" => return Ok(Value::String(lua.create_string(&this.path)?)),
                "ClassName" => return Ok(Value::String(lua.create_string("Instance")?)),
                "GetService" | "FindFirstChild" | "WaitForChild" => {
                    let (base, cap) = (this.path.clone(), Arc::clone(&this.capture));
                    let f = lua.create_function(move |lua, (_s, name): (Value, Value)| {
                        lua.create_userdata(Self {
                            path: format!("{base}.{}", format_val(&name)),
                            capture: Arc::clone(&cap),
                        })
                    })?;
                    return Ok(Value::Function(f));
                }
                "GetAsync" | "PostAsync" | "RequestAsync" | "HttpGet" | "HttpPost" => {
                    let (proxy, m_name) = (this.clone(), k);
                    let f = lua.create_function(move |lua, args: Variadic<Value>| {
                        for arg in args.iter() {
                            let s = format_val(arg);
                            if s.contains("http") || s.contains("discord") || s.contains("://") {
                                proxy.record_url(&s);
                            }
                            if let Value::Table(t) = arg
                                && let Ok(u) = t.get::<String>("Url")
                            {
                                proxy.record_url(&u);
                            }
                        }
                        proxy.record_remote(format!("{}:{}()", proxy.path, m_name));
                        Ok(Value::String(lua.create_string("{}")?))
                    })?;
                    return Ok(Value::Function(f));
                }
                "FireServer" | "InvokeServer" => {
                    let (proxy, m_name) = (this.clone(), k);
                    let f = lua.create_function(move |_, args: Variadic<Value>| {
                        let preview: Vec<String> =
                            args.iter().skip(1).take(6).map(format_val).collect();
                        proxy.record_remote(format!(
                            "{}:{}({})",
                            proxy.path,
                            m_name,
                            preview.join(", ")
                        ));
                        Ok(Value::Nil)
                    })?;
                    return Ok(Value::Function(f));
                }
                "Connect" | "Once" => {
                    let f = lua.create_function(|lua, _: Variadic<Value>| {
                        let conn = lua.create_table()?;
                        conn.set("Disconnect", lua.create_function(|_, _: Value| Ok(()))?)?;
                        Ok(conn)
                    })?;
                    return Ok(Value::Function(f));
                }
                _ => {}
            }
            Ok(Value::UserData(lua.create_userdata(Self {
                path: format!("{}.{k}", this.path),
                capture: Arc::clone(&this.capture),
            })?))
        });
        methods.add_meta_method(MetaMethod::NewIndex, |_, _, _: (Value, Value)| Ok(()));
        methods.add_meta_method(MetaMethod::Call, |lua, this, args: Variadic<Value>| {
            for arg in args.iter() {
                let s = format_val(arg);
                if s.contains("http") || s.contains("discord") {
                    this.record_url(&s);
                }
            }
            lua.create_userdata(this.clone())
        });
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.path.clone()));
    }
}

fn run_honeypot_unpacker(source: &str) -> HoneypotCapture {
    let capture = Arc::new(Mutex::new(HoneypotCapture::default()));
    let lua = Lua::new();
    let _ = lua.set_memory_limit(HONEYPOT_MEMORY_BYTES);
    let (start, cap_int) = (Instant::now(), Arc::clone(&capture));
    lua.set_interrupt(move |_| {
        if start.elapsed() > Duration::from_millis(HONEYPOT_TIMEOUT_MS) {
            cap_int.lock().timed_out = true;
            return Err(mlua::Error::RuntimeError(
                "Honeypot unpacker quota reached".to_owned(),
            ));
        }
        Ok(VmState::Continue)
    });
    if install_honeypot_globals(&lua, &capture).is_ok() {
        let _ = lua.load(source).set_name("=HoneypotTarget").exec();
    }
    let mut res = std::mem::take(&mut *capture.lock());
    for s in &res.strings {
        if (s.contains("http://") || s.contains("https://") || s.contains("discord.com/api"))
            && !res.urls.contains(s)
        {
            res.urls.push(s.clone());
        }
        if let Some(id) = extract_asset_id_from_str(s)
            && !res.asset_ids.contains(&id)
        {
            res.asset_ids.push(id);
        }
    }
    res
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn install_honeypot_globals(lua: &Lua, capture: &Arc<Mutex<HoneypotCapture>>) -> mlua::Result<()> {
    let g = lua.globals();
    for root in ["game", "workspace", "script"] {
        g.set(
            root,
            lua.create_userdata(HoneypotProxy {
                path: root.to_owned(),
                capture: Arc::clone(capture),
            })?,
        )?;
    }
    let inst_tbl = lua.create_table()?;
    let cap = Arc::clone(capture);
    inst_tbl.set(
        "new",
        lua.create_function(move |lua, cls: String| {
            lua.create_userdata(HoneypotProxy {
                path: format!("Instance<{cls}>"),
                capture: Arc::clone(&cap),
            })
        })?,
    )?;
    g.set("Instance", inst_tbl)?;

    let cap = Arc::clone(capture);
    g.set(
        "loadstring",
        lua.create_function(move |lua, (raw, name): (mlua::BString, Option<String>)| {
            let bytes = raw.as_slice();
            let text = if bytes
                .first()
                .is_some_and(|&v| (3..=14).contains(&v) && bytes.len() > 8)
            {
                decompiler::decompile_bytecode(bytes, TransportCodec::Lz4)
                    .and_then(|d| d.source_payload.decompress_utf8())
                    .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned())
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            };
            {
                let mut c = cap.lock();
                if c.unpacked_sources.len() < 32 && !text.trim().is_empty() {
                    c.unpacked_sources.push(text.clone());
                }
            }
            let chunk_name = name.unwrap_or_else(|| "=honeypot_load".to_owned());
            match lua.load(&text).set_name(&chunk_name).into_function() {
                Ok(f) => Ok((Value::Function(f), Value::Nil)),
                Err(e) => Ok((Value::Nil, Value::String(lua.create_string(e.to_string())?))),
            }
        })?,
    )?;

    let cap = Arc::clone(capture);
    g.set(
        "require",
        lua.create_function(move |lua, target: Value| {
            let uid = match &target {
                Value::Integer(id) if *id > 0 => Some(*id as u64),
                Value::Number(n) if *n > 0.0 && n.fract() == 0.0 => Some(*n as u64),
                Value::String(s) => {
                    let t = s.to_string_lossy();
                    extract_asset_id_from_str(&t).or_else(|| t.trim().parse::<u64>().ok())
                }
                _ => None,
            };
            if let Some(id) = uid {
                let mut c = cap.lock();
                if !c.asset_ids.contains(&id) {
                    c.asset_ids.push(id);
                }
            }
            lua.create_userdata(HoneypotProxy {
                path: "RequiredModule".to_owned(),
                capture: Arc::clone(&cap),
            })
        })?,
    )?;

    let cap = Arc::clone(capture);
    let req_fn = lua.create_function(move |lua, opts: Table| {
        if let Ok(url) = opts.get::<String>("Url") {
            let mut c = cap.lock();
            if c.urls.len() < MAX_CAPTURED_ITEMS && !c.urls.contains(&url) {
                c.urls.push(url);
            }
        }
        let resp = lua.create_table()?;
        resp.set("Success", true)?;
        resp.set("StatusCode", 200)?;
        resp.set("Body", "{}")?;
        Ok(resp)
    })?;
    g.set("request", req_fn.clone())?;
    g.set("http_request", req_fn)?;

    let (cap, g_clone) = (Arc::clone(capture), g.clone());
    g.set(
        "getfenv",
        lua.create_function(move |_, _: Variadic<Value>| {
            cap.lock().env_tampered = true;
            Ok(g_clone.clone())
        })?,
    )?;
    let cap = Arc::clone(capture);
    g.set(
        "setfenv",
        lua.create_function(move |_, (t, _): (Value, Value)| {
            cap.lock().env_tampered = true;
            Ok(t)
        })?,
    )?;
    let cap = Arc::clone(capture);
    g.set(
        "print",
        lua.create_function(move |_, args: Variadic<Value>| {
            let mut c = cap.lock();
            for arg in args {
                let s = format_val(&arg);
                if s.len() >= 4 && c.strings.len() < MAX_CAPTURED_ITEMS && !c.strings.contains(&s) {
                    c.strings.push(s);
                }
            }
            Ok(())
        })?,
    )?;
    g.set("warn", g.get::<Function>("print")?)?;

    let str_tbl: Table = g.get("string")?;
    let (orig_char, cap) = (str_tbl.get::<Function>("char")?, Arc::clone(capture));
    str_tbl.set(
        "char",
        lua.create_function(move |_, args: Variadic<Value>| {
            let res: String = orig_char.call(args)?;
            if res.len() >= 6 && res.is_ascii() {
                let mut c = cap.lock();
                if c.strings.len() < MAX_CAPTURED_ITEMS && !c.strings.contains(&res) {
                    c.strings.push(res.clone());
                }
            }
            Ok(res)
        })?,
    )?;

    let task_tbl = lua.create_table()?;
    task_tbl.set("wait", lua.create_function(|_, _: Option<f64>| Ok(0.016))?)?;
    task_tbl.set(
        "spawn",
        lua.create_function(|_, (f, args): (Function, Variadic<Value>)| {
            f.call::<MultiValue>(args)
        })?,
    )?;
    task_tbl.set("defer", task_tbl.get::<Function>("spawn")?)?;
    g.set("task", task_tbl)?;
    Ok(())
}

// ============================================================================
//  STAGE 3: Backdoor Audit & Risk Scoring
// ============================================================================

fn collect_static_audit_findings(source: &str, stats: &DeobfStats, out: &mut Vec<AuditFinding>) {
    if let Some(err) = full_moon::parse_fallible(source, LuaVersion::luau())
        .errors()
        .first()
    {
        out.push(AuditFinding {
            level: RiskLevel::Medium,
            rule: "AstSyntaxWarning",
            line: 1,
            detail: format!("Post-simplification AST diagnostic: {err}"),
        });
    }
    if stats.escapes_decoded > 8 || stats.states_unflattened > 0 || stats.vars_renamed > 4 {
        out.push(AuditFinding {
            level: RiskLevel::High,
            rule: "ObfuscationDetected",
            line: 1,
            detail: format!(
                "Obfuscation artifacts stripped ({} escapes, {} state machines, {} obfuscated identifiers).",
                stats.escapes_decoded, stats.states_unflattened, stats.vars_renamed
            ),
        });
    }
    for (idx, raw) in source.lines().enumerate() {
        let (line_no, line) = (idx + 1, raw.trim());
        let lower = line.to_ascii_lowercase();
        if lower.contains("discord.com/api/webhooks")
            || lower.contains("discordapp.com/api/webhooks")
            || lower.contains("api.telegram.org")
        {
            out.push(AuditFinding {
                level: RiskLevel::Critical,
                rule: "WebhookExfiltration",
                line: line_no,
                detail: "Hardcoded Discord/Telegram webhook URL detected in script.".to_owned(),
            });
        }
        if has_numeric_require(line) {
            out.push(AuditFinding {
                level: RiskLevel::Critical,
                rule: "HiddenAssetRequire",
                line: line_no,
                detail: "Numeric require(assetId) loads external closed-source Roblox module."
                    .to_owned(),
            });
        }
        if line.contains("loadstring(") {
            out.push(AuditFinding {
                level: RiskLevel::High,
                rule: "DynamicCodeExecution",
                line: line_no,
                detail: "Runtime loadstring() executes dynamically constructed code.".to_owned(),
            });
        }
        if line.contains("getfenv") || line.contains("setfenv") {
            out.push(AuditFinding {
                level: RiskLevel::High,
                rule: "EnvironmentTampering",
                line: line_no,
                detail: "getfenv/setfenv mutates function environments (common backdoor wrapper)."
                    .to_owned(),
            });
        }
        if line.contains("HttpService")
            || line.contains("PostAsync")
            || line.contains("RequestAsync")
            || line.contains("HttpGet")
        {
            out.push(AuditFinding {
                level: RiskLevel::High,
                rule: "OutboundHttpCall",
                line: line_no,
                detail: "External HTTP network request detected.".to_owned(),
            });
        }
        if line.contains("PromptPurchase") || line.contains("PromptGamePassPurchase") {
            out.push(AuditFinding {
                level: RiskLevel::High,
                rule: "RobuxPromptAbuse",
                line: line_no,
                detail: "MarketplaceService purchase prompt triggered by script.".to_owned(),
            });
        }
        if line.contains("TeleportToPlaceInstance") || line.contains(":Teleport(") {
            out.push(AuditFinding {
                level: RiskLevel::Medium,
                rule: "ForcedTeleport",
                line: line_no,
                detail: "TeleportService redirect detected.".to_owned(),
            });
        }
    }
}

fn collect_honeypot_findings(hp: &HoneypotCapture, out: &mut Vec<AuditFinding>) {
    for &id in &hp.asset_ids {
        out.push(AuditFinding {
            level: RiskLevel::Critical,
            rule: "HoneypotAssetRequire",
            line: 0,
            detail: format!("Runtime require({id}) intercepted inside Honeypot VM."),
        });
    }
    for url in &hp.urls {
        out.push(AuditFinding {
            level: RiskLevel::Critical,
            rule: "HoneypotCapturedUrl",
            line: 0,
            detail: format!("Runtime outbound URL decrypted & captured: {url}"),
        });
    }
    for remote in &hp.remotes {
        out.push(AuditFinding {
            level: RiskLevel::Medium,
            rule: "HoneypotRemoteCall",
            line: 0,
            detail: format!("Runtime call captured: {remote}"),
        });
    }
    if !hp.unpacked_sources.is_empty() {
        out.push(AuditFinding {
            level: RiskLevel::High,
            rule: "HoneypotUnpackedLoader",
            line: 0,
            detail: format!(
                "Intercepted {} dynamically unpacked loadstring() payload(s).",
                hp.unpacked_sources.len()
            ),
        });
    }
    if hp.env_tampered {
        out.push(AuditFinding {
            level: RiskLevel::High,
            rule: "HoneypotEnvTamper",
            line: 0,
            detail: "Script called getfenv/setfenv at runtime inside Honeypot VM.".to_owned(),
        });
    }
    if hp.timed_out {
        out.push(AuditFinding {
            level: RiskLevel::Info,
            rule: "HoneypotQuotaReached",
            line: 0,
            detail: "Dynamic unpacking hit 1200 ms safety deadline; partial telemetry captured."
                .to_owned(),
        });
    }
}

fn compute_risk_score(findings: &[AuditFinding]) -> u8 {
    let score: u32 = findings
        .iter()
        .map(|f| match f.level {
            RiskLevel::Critical => 35,
            RiskLevel::High => 20,
            RiskLevel::Medium => 10,
            RiskLevel::Info => 3,
        })
        .sum();
    u8::try_from(score.min(100)).unwrap_or(100)
}

fn has_numeric_require(line: &str) -> bool {
    line.find("require(")
        .and_then(|idx| line[idx + 8..].trim_start().chars().next())
        .is_some_and(|c| c.is_ascii_digit())
}

fn extract_asset_id_from_str(s: &str) -> Option<u64> {
    s.split_once("rbxassetid://").and_then(|(_, rest)| {
        rest.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .ok()
    })
}

fn format_val(v: &Value) -> String {
    match v {
        Value::Nil => "nil".to_owned(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(i) => i.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.to_string_lossy(),
        _ => "userdata".to_owned(),
    }
}

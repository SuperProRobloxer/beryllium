use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

use eframe::egui::{
    Color32, FontFamily, FontId, TextFormat,
    text::{LayoutJob, TextWrapping},
};

// Official Roblox Studio Dark Theme Script Editor Palette
const ROBLOX_TEXT: Color32 = Color32::from_rgb(204, 204, 204);
const ROBLOX_KEYWORD: Color32 = Color32::from_rgb(248, 109, 124);
const ROBLOX_FUNC: Color32 = Color32::from_rgb(253, 251, 172);
const ROBLOX_PROPERTY: Color32 = Color32::from_rgb(97, 161, 241);
const ROBLOX_BUILTIN: Color32 = Color32::from_rgb(132, 214, 247);
const ROBLOX_BOOL_NIL: Color32 = Color32::from_rgb(255, 198, 0);
const ROBLOX_STRING: Color32 = Color32::from_rgb(173, 241, 149);
const ROBLOX_NUMBER: Color32 = Color32::from_rgb(255, 198, 0);
const ROBLOX_COMMENT: Color32 = Color32::from_rgb(102, 115, 110);
const ROBLOX_OPERATOR: Color32 = Color32::from_rgb(204, 204, 204);

pub struct HighlightCache {
    last_hash: u64,
    last_width: f32,
    last_font_size: f32,
    cached_job: LayoutJob,
}

impl Default for HighlightCache {
    fn default() -> Self {
        Self {
            last_hash: 0,
            last_width: -1.0,
            last_font_size: -1.0,
            cached_job: LayoutJob::default(),
        }
    }
}

impl HighlightCache {
    pub fn highlight(&mut self, text: &str, wrap_width: f32, font_size: f32) -> LayoutJob {
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        let hash = hasher.finish();

        if hash == self.last_hash
            && (wrap_width - self.last_width).abs() < 0.5
            && (font_size - self.last_font_size).abs() < 0.1
            && !text.is_empty()
        {
            return self.cached_job.clone();
        }

        let job = build_roblox_luau_layout_job(text, wrap_width, font_size);
        self.last_hash = hash;
        self.last_width = wrap_width;
        self.last_font_size = font_size;
        self.cached_job = job.clone();
        job
    }
}

fn fmt(color: Color32, font_size: f32, italics: bool) -> TextFormat {
    TextFormat {
        font_id: FontId::new(font_size, FontFamily::Monospace),
        color,
        italics,
        ..Default::default()
    }
}

fn next_non_ws_byte(bytes: &[u8], mut idx: usize) -> Option<u8> {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    bytes.get(idx).copied()
}

fn build_roblox_luau_layout_job(text: &str, wrap_width: f32, font_size: f32) -> LayoutJob {
    let mut job = LayoutJob {
        wrap: TextWrapping {
            max_width: wrap_width,
            ..Default::default()
        },
        ..Default::default()
    };

    if text.is_empty() {
        return job;
    }

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut prev_sig_char: u8 = 0;
    let mut after_fn_kw = false;

    while i < len {
        // Comments
        if bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            job.append(&text[start..i], 0.0, fmt(ROBLOX_COMMENT, font_size, true));
            continue;
        }

        // Quoted or interpolated strings
        if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let quote = bytes[i];
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            job.append(&text[start..i], 0.0, fmt(ROBLOX_STRING, font_size, false));
            prev_sig_char = quote;
            after_fn_kw = false;
            continue;
        }

        // Numbers
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_hexdigit()
                    || matches!(bytes[i], b'.' | b'x' | b'X' | b'b' | b'B' | b'_'))
            {
                i += 1;
            }
            job.append(&text[start..i], 0.0, fmt(ROBLOX_NUMBER, font_size, false));
            prev_sig_char = b'0';
            after_fn_kw = false;
            continue;
        }

        // Identifiers, Roblox keywords, functions, methods & properties
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &text[start..i];
            let next_b = next_non_ws_byte(bytes, i);
            let is_call = matches!(next_b, Some(b'(' | b'{' | b'"' | b'\''));

            let color = if is_luau_keyword(word) {
                after_fn_kw = word == "function";
                ROBLOX_KEYWORD
            } else if matches!(word, "true" | "false" | "nil") {
                after_fn_kw = false;
                ROBLOX_BOOL_NIL
            } else if after_fn_kw {
                after_fn_kw = false;
                ROBLOX_FUNC
            } else if prev_sig_char == b':' {
                ROBLOX_FUNC
            } else if is_call {
                ROBLOX_FUNC
            } else if prev_sig_char == b'.' {
                ROBLOX_PROPERTY
            } else if is_roblox_builtin(word) {
                ROBLOX_BUILTIN
            } else {
                ROBLOX_TEXT
            };

            if !is_luau_keyword(word) {
                after_fn_kw = false;
            }
            prev_sig_char = b'a';
            job.append(word, 0.0, fmt(color, font_size, false));
            continue;
        }

        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
        let slice = &text[i..i + ch_len];
        let b = bytes[i];
        if !b.is_ascii_whitespace() {
            prev_sig_char = b;
        }
        job.append(slice, 0.0, fmt(ROBLOX_OPERATOR, font_size, false));
        i += ch_len;
    }

    job
}

fn is_luau_keyword(w: &str) -> bool {
    matches!(
        w,
        "and"
            | "break"
            | "continue"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "export"
            | "for"
            | "function"
            | "if"
            | "in"
            | "local"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "self"
            | "then"
            | "type"
            | "until"
            | "while"
    )
}

fn is_roblox_builtin(w: &str) -> bool {
    matches!(
        w,
        "game"
            | "workspace"
            | "script"
            | "shared"
            | "_G"
            | "Instance"
            | "Vector3"
            | "CFrame"
            | "Color3"
            | "Enum"
            | "task"
            | "print"
            | "warn"
            | "error"
            | "pcall"
            | "xpcall"
            | "assert"
            | "typeof"
            | "type"
            | "tonumber"
            | "tostring"
            | "pairs"
            | "ipairs"
            | "next"
            | "select"
            | "require"
            | "loadstring"
            | "getgenv"
            | "getrenv"
            | "hookfunction"
            | "hookmetamethod"
            | "newcclosure"
            | "cloneref"
            | "decompile"
            | "crypt"
            | "lz4compress"
            | "lz4decompress"
            | "Drawing"
            | "identifyexecutor"
            | "string"
            | "table"
            | "math"
            | "bit32"
            | "buffer"
            | "coroutine"
            | "debug"
    )
}

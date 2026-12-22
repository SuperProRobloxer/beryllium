use std::time::Instant;

use full_moon::LuaVersion;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Perf,
    Info,
}

impl DiagnosticSeverity {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Error => "ERR",
            Self::Warning => "WARN",
            Self::Perf => "PERF",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaticDiagnostic {
    pub line: usize,
    pub severity: DiagnosticSeverity,
    pub rule: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct AnalysisReport {
    pub diagnostics: Vec<StaticDiagnostic>,
    pub elapsed_micros: u128,
    pub error_count: usize,
    pub warning_count: usize,
    pub perf_count: usize,
}

#[must_use]
pub fn analyze_luau_source(source: &str) -> AnalysisReport {
    let start = Instant::now();
    let mut diagnostics = Vec::new();
    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut perf_count = 0usize;

    // 1. Real Luau AST parse check via full_moon
    let parsed = full_moon::parse_fallible(source, LuaVersion::luau());
    for err in parsed.errors() {
        error_count += 1;
        diagnostics.push(StaticDiagnostic {
            line: 1,
            severity: DiagnosticSeverity::Error,
            rule: "LuauSyntax",
            message: err.to_string(),
        });
    }

    // 2. Static security, deprecation & hot-loop performance heatmap
    let mut has_strict = false;
    let mut loop_depth = 0usize;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if line_no <= 3 && trimmed.starts_with("--!strict") {
            has_strict = true;
        }
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }

        if trimmed.starts_with("while ")
            || trimmed.starts_with("for ")
            || trimmed.starts_with("repeat")
            || trimmed.contains("RenderStepped")
            || trimmed.contains("Heartbeat")
            || trimmed.contains("Stepped:")
        {
            loop_depth += 1;
        }

        if trimmed.contains("getfenv") || trimmed.contains("setfenv") {
            warning_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Warning,
                rule: "SafeEnvDisable",
                message: "getfenv/setfenv disables Luau native fastcall & safeenv optimizations."
                    .to_owned(),
            });
        }

        if trimmed.contains("loadstring(") {
            warning_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Warning,
                rule: "DynamicLoad",
                message:
                    "Dynamic loadstring() detected; verify payload provenance before execution."
                        .to_owned(),
            });
        }

        if trimmed.contains("HttpService")
            || trimmed.contains("http_request")
            || trimmed.contains("request(")
        {
            warning_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Warning,
                rule: "NetworkBroker",
                message:
                    "Outbound HTTP call routed through Rust Capability Firewall & Webhook Guard."
                        .to_owned(),
            });
        }

        if has_numeric_require(trimmed) {
            warning_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Warning,
                rule: "AssetRequire",
                message:
                    "Numeric require(assetId) detected; inspect asset before running in Studio."
                        .to_owned(),
            });
        }

        if loop_depth > 0 && trimmed.contains(":GetService(") {
            perf_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Perf,
                rule: "HotGetService",
                message:
                    "Uncached :GetService() inside loop/frame callback; cache service at top level."
                        .to_owned(),
            });
        }

        if loop_depth > 0 && (trimmed.contains(" .. ") || trimmed.contains("..=")) {
            perf_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Perf,
                rule: "LoopConcatChurn",
                message:
                    "String concatenation inside loop; consider table.concat() to avoid heap churn."
                        .to_owned(),
            });
        }

        if loop_depth > 0 && trimmed.contains("Instance.new(") && trimmed.contains(',') {
            perf_count += 1;
            diagnostics.push(StaticDiagnostic {
                line: line_no,
                severity: DiagnosticSeverity::Perf,
                rule: "InstanceParentArg",
                message: "Setting Instance.new(..., parent) inside loop triggers early property replication.".to_owned(),
            });
        }

        if trimmed == "end" || trimmed.starts_with("end)") || trimmed.starts_with("until ") {
            loop_depth = loop_depth.saturating_sub(1);
        }
    }

    if !has_strict && !source.trim().is_empty() {
        diagnostics.push(StaticDiagnostic {
            line: 1,
            severity: DiagnosticSeverity::Info,
            rule: "StrictDirective",
            message: "Tip: Add '--!strict' on line 1 to enable strict Luau type checking."
                .to_owned(),
        });
    }

    AnalysisReport {
        diagnostics,
        elapsed_micros: start.elapsed().as_micros(),
        error_count,
        warning_count,
        perf_count,
    }
}

fn has_numeric_require(line: &str) -> bool {
    let Some(idx) = line.find("require(") else {
        return false;
    };
    let rest = line[idx + "require(".len()..].trim_start();
    rest.chars().next().is_some_and(|c| c.is_ascii_digit())
}

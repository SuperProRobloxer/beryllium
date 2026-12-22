#![warn(clippy::pedantic)]

use std::{
    collections::{HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::{Component, Path, PathBuf},
};

use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::BerylliumError;

const MAX_FIREWALL_EVENTS: usize = 400;
const DEFAULT_VFS_QUOTA_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_FILES_PER_SCRIPT: usize = 512;
const MAX_VFS_PATH_DEPTH: usize = 16;
const MAX_VFS_PATH_LEN: usize = 240;
const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;

/// Blocked extensions (without leading dot, lowercase) compared zero-allocation.
const BLOCKED_EXECUTABLE_EXTS: &[&str] = &[
    "exe",
    "bat",
    "cmd",
    "ps1",
    "ps1xml",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "dll",
    "so",
    "dylib",
    "sys",
    "drv",
    "lnk",
    "scf",
    "scr",
    "msi",
    "msp",
    "msix",
    "appx",
    "hta",
    "com",
    "pif",
    "reg",
    "cpl",
    "inf",
    "jar",
    "pyc",
    "pyo",
    "pyw",
    "sh",
    "bash",
    "zsh",
    "command",
    "app",
    "desktop",
    "plist",
    "url",
    "ocx",
    "vxd",
    "ax",
    "wasm",
    "sct",
    "wsc",
    "chm",
    "hlp",
    "diagcab",
    "appref-ms",
    "library-ms",
    "settingcontent-ms",
];

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "con", "prn", "aux", "nul", "clock$", "conin$", "conout$", "com1", "com2", "com3", "com4",
    "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7",
    "lpt8", "lpt9",
];

const DISCORD_DOMAINS: &[&str] = &["discord.com", "discordapp.com"];

const BLOCKED_WEBHOOK_DOMAINS: &[&str] = &[
    "api.telegram.org",
    "hooks.slack.com",
    "webhook.site",
    "hooks.zapier.com",
    "maker.ifttt.com",
    "requestbin.net",
    "pipedream.net",
    "oastify.com",
    "interact.sh",
    "burpcollaborator.net",
];

const PASTEBIN_HOSTS: &[&str] = &[
    "pastebin.com",
    "hastebin.com",
    "ghostbin.com",
    "dpaste.org",
    "rentry.co",
    "rentry.org",
    "controlc.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallCategory {
    VfsJail,
    OutboundHttp,
    RobuxGuard,
    ClipboardGuard,
    PrivacyHwid,
}

impl FirewallCategory {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::VfsJail => "VFS",
            Self::OutboundHttp => "HTTP",
            Self::RobuxGuard => "ROBUX",
            Self::ClipboardGuard => "CLIP",
            Self::PrivacyHwid => "PRIV",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirewallEvent {
    pub decision: FirewallDecision,
    pub category: FirewallCategory,
    pub rule: &'static str,
    pub target: String,
    pub detail: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct FirewallPolicy {
    pub workspace_root: PathBuf,
    pub per_script_quota_bytes: usize,
    pub max_files_per_script: usize,
    pub block_webhooks: bool,
    pub block_lan_and_loopback: bool,
    pub block_pastebins_on_post: bool,
    pub guard_robux_prompts: bool,
    pub guard_clipboard_hijack: bool,
    pub spoof_hwid: bool,
    pub allowlisted_hosts: HashSet<String>,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self {
            workspace_root: PathBuf::from("workspace"),
            per_script_quota_bytes: DEFAULT_VFS_QUOTA_BYTES,
            max_files_per_script: DEFAULT_MAX_FILES_PER_SCRIPT,
            block_webhooks: true,
            block_lan_and_loopback: true,
            block_pastebins_on_post: true,
            guard_robux_prompts: true,
            guard_clipboard_hijack: true,
            spoof_hwid: true,
            allowlisted_hosts: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirewallSelfTestCase {
    pub label: &'static str,
    pub blocked_as_expected: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct FirewallSelfTestReport {
    pub passed: usize,
    pub total: usize,
    pub cases: Vec<FirewallSelfTestCase>,
}

pub struct CapabilityFirewall {
    policy: RwLock<FirewallPolicy>,
    events: RwLock<VecDeque<FirewallEvent>>,
    vfs_write_lock: Mutex<()>,
    session_hwid_salt: [u8; 32],
}

impl Default for CapabilityFirewall {
    fn default() -> Self {
        Self::new(FirewallPolicy::default())
    }
}

impl CapabilityFirewall {
    #[must_use]
    pub fn new(mut policy: FirewallPolicy) -> Self {
        normalize_allowlist(&mut policy.allowlisted_hosts);
        Self {
            policy: RwLock::new(policy),
            events: RwLock::new(VecDeque::with_capacity(MAX_FIREWALL_EVENTS)),
            vfs_write_lock: Mutex::new(()),
            session_hwid_salt: generate_session_salt(),
        }
    }

    pub fn update_policy<F: FnOnce(&mut FirewallPolicy)>(&self, f: F) {
        let mut guard = self.policy.write();
        f(&mut guard);
        normalize_allowlist(&mut guard.allowlisted_hosts);
    }

    #[must_use]
    pub fn policy_snapshot(&self) -> FirewallPolicy {
        self.policy.read().clone()
    }

    #[must_use]
    pub fn recent_events(&self) -> Vec<FirewallEvent> {
        self.events.read().iter().cloned().collect()
    }

    pub fn clear_events(&self) {
        self.events.write().clear();
    }

    fn record(&self, ev: FirewallEvent) {
        let mut guard = self.events.write();
        if guard.len() >= MAX_FIREWALL_EVENTS {
            guard.pop_front();
        }
        guard.push_back(ev);
    }

    /// Standalone lexical preflight inspection run before executing a script in the sandbox.
    /// Does not touch disk or perform blocking DNS lookups; runtime host callbacks enforce
    /// full disk confinement and DNS-resolution SSRF checks.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if any statically visible operation violates policy.
    pub fn preflight_script(&self, source: &str) -> Result<(), BerylliumError> {
        let mut scanner = LuauPreflightScanner::new(source);
        while let Some(action) = scanner.next_action() {
            match action {
                PreflightAction::VfsPath { path } => {
                    let _ = self.validate_vfs_relative_path(&path)?;
                }
                PreflightAction::Http { url, method } => {
                    self.check_outbound_http(&url, &method)?;
                }
                PreflightAction::MarketplacePrompt { api, asset_id } => {
                    self.check_marketplace_prompt(api, asset_id)?;
                }
                PreflightAction::Clipboard { text } => {
                    self.check_clipboard_write(&text)?;
                }
            }
        }
        Ok(())
    }

    /// Validates a sandbox-relative VFS path against traversal, drives, ADS colons,
    /// Windows trailing dot/space smuggling, Bidi spoofing, DOS device names, and executables.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] on policy violation.
    pub fn validate_vfs_relative_path(&self, raw: &str) -> Result<String, BerylliumError> {
        if raw.len() > MAX_VFS_PATH_LEN {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::VfsJail,
                rule: "PathTooLong",
                target: raw.chars().take(64).collect(),
                detail: "VFS path exceeded maximum allowed length.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "VFS path length exceeded limit in Capability Firewall".to_owned(),
            ));
        }

        if raw.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        }) {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::VfsJail,
                rule: "ControlOrBidiCharPath",
                target: "<control-char>".to_owned(),
                detail: "Control or Bidi-override character in filesystem path rejected."
                    .to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Control or Bidi character in VFS path blocked by Capability Firewall".to_owned(),
            ));
        }

        if raw.contains(':') || raw.starts_with(r"\\") || raw.starts_with("//") {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::VfsJail,
                rule: "DriveOrAdsBlocked",
                target: raw.to_owned(),
                detail: "Drive prefix, UNC share, or NTFS ADS colon blocked.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Drive letters, UNC paths, and ADS colons blocked by Capability Firewall"
                    .to_owned(),
            ));
        }

        let mut parts: Vec<&str> = Vec::with_capacity(8);
        for seg in raw.split(['/', '\\']) {
            match seg {
                "" | "." => {}
                ".." => {
                    self.record(FirewallEvent {
                        decision: FirewallDecision::Deny,
                        category: FirewallCategory::VfsJail,
                        rule: "PathTraversal",
                        target: raw.to_owned(),
                        detail: "Directory traversal ('..') blocked.".to_owned(),
                    });
                    return Err(BerylliumError::Sandbox(
                        "VFS path traversal ('..') blocked by Capability Firewall".to_owned(),
                    ));
                }
                s => {
                    // Windows silently strips trailing dots/spaces (`evil.exe.` -> `evil.exe`).
                    if s.ends_with('.') || s.trim() != s {
                        self.record(FirewallEvent {
                            decision: FirewallDecision::Deny,
                            category: FirewallCategory::VfsJail,
                            rule: "TrailingDotOrSpaceBlocked",
                            target: raw.to_owned(),
                            detail:
                                "Leading/trailing whitespace or trailing dots in segment rejected."
                                    .to_owned(),
                        });
                        return Err(BerylliumError::Sandbox(
                            "Suspicious trailing dot/whitespace in VFS filename blocked".to_owned(),
                        ));
                    }

                    let stem = s.split('.').next().unwrap_or(s);
                    if WINDOWS_RESERVED_DEVICES
                        .iter()
                        .any(|dev| stem.eq_ignore_ascii_case(dev))
                    {
                        self.record(FirewallEvent {
                            decision: FirewallDecision::Deny,
                            category: FirewallCategory::VfsJail,
                            rule: "ReservedDeviceBlocked",
                            target: raw.to_owned(),
                            detail: "Reserved OS device filename blocked.".to_owned(),
                        });
                        return Err(BerylliumError::Sandbox(
                            "Reserved device name blocked by Capability Firewall".to_owned(),
                        ));
                    }

                    parts.push(s);
                    if parts.len() > MAX_VFS_PATH_DEPTH {
                        self.record(FirewallEvent {
                            decision: FirewallDecision::Deny,
                            category: FirewallCategory::VfsJail,
                            rule: "PathDepthExceeded",
                            target: raw.to_owned(),
                            detail: "VFS directory nesting exceeded maximum depth.".to_owned(),
                        });
                        return Err(BerylliumError::Sandbox(
                            "VFS path depth limit exceeded".to_owned(),
                        ));
                    }
                }
            }
        }

        let Some(&last_seg) = parts.last() else {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::VfsJail,
                rule: "EmptyPath",
                target: raw.to_owned(),
                detail: "Empty VFS path rejected.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Empty VFS path blocked by Capability Firewall".to_owned(),
            ));
        };

        if let Some((_, ext)) = last_seg.rsplit_once('.')
            && BLOCKED_EXECUTABLE_EXTS
                .iter()
                .any(|blocked| ext.eq_ignore_ascii_case(blocked))
        {
            let joined = parts.join("/");
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::VfsJail,
                rule: "ExecutableDropBlocked",
                target: joined,
                detail: format!("Blocked dangerous extension '.{ext}'."),
            });
            return Err(BerylliumError::Sandbox(format!(
                "Executable extension '.{ext}' blocked by Capability Firewall"
            )));
        }

        Ok(parts.join("/"))
    }

    /// Resolves a VFS-relative path inside `workspace_root/<script_hash>/`, rejecting symlinks/reparse points.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if validation, creation, or jail boundary verification fails.
    pub fn resolve_jailed_disk_path(
        &self,
        script_hash: &str,
        raw_rel: &str,
    ) -> Result<PathBuf, BerylliumError> {
        let (canonical_jail, norm_rel, cursor) = self.resolve_jailed_inner(script_hash, raw_rel)?;

        self.record(FirewallEvent {
            decision: FirewallDecision::Allow,
            category: FirewallCategory::VfsJail,
            rule: "JailedPathOk",
            target: norm_rel,
            detail: format!("Confined inside {}", canonical_jail.display()),
        });

        Ok(cursor)
    }

    fn resolve_jailed_inner(
        &self,
        script_hash: &str,
        raw_rel: &str,
    ) -> Result<(PathBuf, String, PathBuf), BerylliumError> {
        if script_hash.is_empty()
            || script_hash.len() > 64
            || !script_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(BerylliumError::Sandbox(
                "Invalid script jail hash identifier".to_owned(),
            ));
        }

        let norm_rel = self.validate_vfs_relative_path(raw_rel)?;
        let ws_root = self.policy.read().workspace_root.clone();
        let jail_dir = ws_root.join(script_hash);
        fs::create_dir_all(&jail_dir).map_err(|e| {
            BerylliumError::Sandbox(format!("Failed to initialize VFS jail directory: {e}"))
        })?;

        let canonical_jail = fs::canonicalize(&jail_dir).map_err(|e| {
            BerylliumError::Sandbox(format!("Failed to canonicalize VFS jail root: {e}"))
        })?;

        let mut cursor = canonical_jail.clone();
        for comp in Path::new(&norm_rel).components() {
            match comp {
                Component::Normal(seg) => {
                    cursor.push(seg);
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) if is_reparse_or_symlink(&meta) => {
                            self.record(FirewallEvent {
                                decision: FirewallDecision::Deny,
                                category: FirewallCategory::VfsJail,
                                rule: "SymlinkEscapeBlocked",
                                target: norm_rel,
                                detail: "Symlink or reparse junction inside VFS jail blocked."
                                    .to_owned(),
                            });
                            return Err(BerylliumError::Sandbox(
                                "Symlink/junction blocked by VFS Jail".to_owned(),
                            ));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(BerylliumError::Sandbox(format!(
                                "VFS metadata check failed: {e}"
                            )));
                        }
                    }
                }
                _ => {
                    return Err(BerylliumError::Sandbox(
                        "Non-normal path component rejected by VFS Jail".to_owned(),
                    ));
                }
            }
        }

        if let Ok(canonical_target) = fs::canonicalize(&cursor)
            && !canonical_target.starts_with(&canonical_jail)
        {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::VfsJail,
                rule: "JailEscapeBlocked",
                target: norm_rel,
                detail: "Canonical path escaped script jail boundary.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Canonical path escaped VFS jail".to_owned(),
            ));
        }

        if !cursor.starts_with(&canonical_jail) {
            return Err(BerylliumError::Sandbox(
                "Resolved path failed jail prefix check".to_owned(),
            ));
        }

        Ok((canonical_jail, norm_rel, cursor))
    }

    /// Writes `data` to a jailed file under `vfs_write_lock`, enforcing quota, file count caps,
    /// `create_new` / `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`, and pre-truncation handle checks.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if quota, file count, or jail safety checks fail.
    pub fn write_jailed_file(
        &self,
        script_hash: &str,
        raw_rel: &str,
        data: &[u8],
    ) -> Result<PathBuf, BerylliumError> {
        let _vfs_guard = self.vfs_write_lock.lock();
        let (canonical_jail, norm_rel, target) = self.resolve_jailed_inner(script_hash, raw_rel)?;

        let (quota, max_files) = {
            let p = self.policy.read();
            (p.per_script_quota_bytes, p.max_files_per_script)
        };

        let (used_bytes, file_count) = measure_dir_usage(&canonical_jail, 0);
        let (exists, prev_size) = match fs::symlink_metadata(&target) {
            Ok(m) => {
                if is_reparse_or_symlink(&m) || m.is_dir() {
                    return Err(BerylliumError::Sandbox(
                        "Target path is a symlink, reparse point, or directory".to_owned(),
                    ));
                }
                (true, usize::try_from(m.len()).unwrap_or(usize::MAX))
            }
            Err(_) => (false, 0),
        };

        if !exists && file_count >= max_files {
            return Err(BerylliumError::Sandbox(format!(
                "VFS file limit ({max_files}) exceeded"
            )));
        }
        if used_bytes
            .saturating_sub(prev_size)
            .saturating_add(data.len())
            > quota
        {
            return Err(BerylliumError::Sandbox(format!(
                "VFS disk quota ({} MiB) exceeded",
                quota / (1024 * 1024)
            )));
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| BerylliumError::Sandbox(format!("VFS mkdir failed: {e}")))?;
            let canonical_parent = fs::canonicalize(parent).map_err(|e| {
                BerylliumError::Sandbox(format!("VFS parent canonicalize failed: {e}"))
            })?;
            if !canonical_parent.starts_with(&canonical_jail) {
                return Err(BerylliumError::Sandbox(
                    "Parent directory escaped VFS jail".to_owned(),
                ));
            }
        }

        // Open atomically without truncating first so a symlink/reparse race can never truncate host files.
        let mut file = if !exists {
            let mut new_opts = OpenOptions::new();
            new_opts.write(true).create_new(true);
            apply_no_follow_flag(&mut new_opts);
            match new_opts.open(&target) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    open_existing_no_truncate_verified(&target)?
                }
                Err(e) => return Err(BerylliumError::Sandbox(format!("VFS create failed: {e}"))),
            }
        } else {
            open_existing_no_truncate_verified(&target)?
        };

        // Verify handle metadata BEFORE truncating or writing any payload.
        let handle_meta = file
            .metadata()
            .map_err(|e| BerylliumError::Sandbox(format!("VFS handle metadata failed: {e}")))?;
        if !handle_meta.is_file()
            || is_reparse_or_symlink(&handle_meta)
            || has_extra_hardlinks(&handle_meta)
        {
            return Err(BerylliumError::Sandbox(
                "Unsafe target inode (reparse point, non-regular file, or hardlink) rejected"
                    .to_owned(),
            ));
        }

        file.set_len(0)
            .map_err(|e| BerylliumError::Sandbox(format!("VFS truncate failed: {e}")))?;
        file.write_all(data)
            .map_err(|e| BerylliumError::Sandbox(format!("VFS write failed: {e}")))?;

        self.record(FirewallEvent {
            decision: FirewallDecision::Allow,
            category: FirewallCategory::VfsJail,
            rule: "JailedWriteOk",
            target: norm_rel,
            detail: format!("Wrote {} bytes inside jail", data.len()),
        });

        Ok(target)
    }

    /// Validates an outbound HTTP/WebSocket URL and method against scheme, authority,
    /// webhook exfiltration, pastebin POST, and SSRF IP/host policies (without blocking on DNS).
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if the request is blocked.
    pub fn check_outbound_http(&self, url: &str, method: &str) -> Result<(), BerylliumError> {
        let _ = self.check_outbound_http_parsed(url, method)?;
        Ok(())
    }

    /// Validates an outbound HTTP/WebSocket URL **and** resolves DNS, rejecting if any returned
    /// IP address is loopback, private, link-local, metadata, or reserved (anti-DNS-rebinding).
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if the URL or any resolved IP is blocked or fails resolution.
    pub fn check_outbound_http_resolved(
        &self,
        url: &str,
        method: &str,
    ) -> Result<Vec<SocketAddr>, BerylliumError> {
        let (host, port, allowlisted, block_lan) = self.check_outbound_http_parsed(url, method)?;
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| BerylliumError::Sandbox(format!("DNS resolution failed for {host}: {e}")))?
            .collect();

        if addrs.is_empty() {
            return Err(BerylliumError::Sandbox(format!(
                "DNS resolution returned no addresses for {host}"
            )));
        }

        if block_lan && !allowlisted {
            for addr in &addrs {
                if is_restricted_ip(addr.ip()) {
                    self.record(FirewallEvent {
                        decision: FirewallDecision::Deny,
                        category: FirewallCategory::OutboundHttp,
                        rule: "SsrfDnsRebindBlocked",
                        target: format!("{host} -> {}", addr.ip()),
                        detail: "Hostname resolved to private/loopback/metadata IP.".to_owned(),
                    });
                    return Err(BerylliumError::Sandbox(
                        "DNS resolved to restricted local/LAN IP; blocked by SSRF guard".to_owned(),
                    ));
                }
            }
        }

        Ok(addrs)
    }

    fn check_outbound_http_parsed(
        &self,
        url: &str,
        method: &str,
    ) -> Result<(String, u16, bool, bool), BerylliumError> {
        let trimmed = url.trim();
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::OutboundHttp,
                rule: "ControlCharInUrl",
                target: "<control-char>".to_owned(),
                detail: "Control character or newline in URL rejected.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Control character in URL blocked by Outbound Firewall".to_owned(),
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        let upper_method = method.trim().to_ascii_uppercase();

        let (rest, default_port) = if let Some(r) = lower.strip_prefix("https://") {
            (r, 443_u16)
        } else if let Some(r) = lower.strip_prefix("http://") {
            (r, 80_u16)
        } else if let Some(r) = lower.strip_prefix("wss://") {
            (r, 443_u16)
        } else if let Some(r) = lower.strip_prefix("ws://") {
            (r, 80_u16)
        } else {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::OutboundHttp,
                rule: "InvalidUrlScheme",
                target: trimmed.to_owned(),
                detail: "Only http(s):// and ws(s):// schemes are permitted.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Blocked URL scheme by Beryllium Outbound Firewall".to_owned(),
            ));
        };

        // Split on `\` too so `https://127.0.0.1\@allowed.com` cannot trick authority parsing.
        let split_idx = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
        let (authority, suffix) = (&rest[..split_idx], &rest[split_idx..]);

        if authority.contains('@') {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::OutboundHttp,
                rule: "UserinfoBlocked",
                target: trimmed.to_owned(),
                detail: "URL userinfo ('@') in authority rejected to prevent parser confusion."
                    .to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "URL userinfo ('@') blocked by Capability Firewall".to_owned(),
            ));
        }

        let Some((host, port)) = extract_host_and_port(authority, default_port) else {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::OutboundHttp,
                rule: "InvalidAuthority",
                target: trimmed.to_owned(),
                detail: "Malformed destination host or port rejected.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Malformed destination host/port".to_owned(),
            ));
        };

        let norm_path = normalize_url_path(suffix);

        // Hold read guard only for pure in-memory policy evaluation; never clone HashSet.
        enum PolicyVerdict {
            Allow {
                rule: &'static str,
                detail: &'static str,
            },
            Deny {
                rule: &'static str,
                detail: String,
                msg: &'static str,
            },
        }

        let (verdict, is_allowlisted, block_lan) = {
            let policy = self.policy.read();
            let allowlisted = policy.allowlisted_hosts.contains(host);

            let v = if allowlisted {
                PolicyVerdict::Allow {
                    rule: "UserAllowlist",
                    detail: "Explicitly allowlisted host.",
                }
            } else if policy.block_webhooks
                && let Some(pat) = match_webhook(host, &norm_path)
            {
                PolicyVerdict::Deny {
                    rule: "WebhookExfilBlocked",
                    detail: format!("Hard-blocked exfiltration webhook pattern '{pat}'."),
                    msg: "Outbound webhook blocked by Beryllium Webhook Guard",
                }
            } else if policy.block_pastebins_on_post
                && matches!(upper_method.as_str(), "POST" | "PUT" | "PATCH")
                && PASTEBIN_HOSTS.iter().any(|p| host_matches(host, p))
            {
                PolicyVerdict::Deny {
                    rule: "PastebinPostBlocked",
                    detail: "POST/PUT/PATCH to pastebin host blocked.".to_owned(),
                    msg: "POST to pastebin blocked by Beryllium Firewall",
                }
            } else if policy.block_lan_and_loopback && is_local_or_private_host(host) {
                PolicyVerdict::Deny {
                    rule: "SsrfLanBlocked",
                    detail: format!("Loopback / private LAN / metadata host '{host}' blocked."),
                    msg: "Localhost/LAN SSRF blocked by Beryllium Capability Firewall",
                }
            } else {
                PolicyVerdict::Allow {
                    rule: "OutboundAllowed",
                    detail: "Passed scheme, authority, webhook & LAN checks.",
                }
            };

            (v, allowlisted, policy.block_lan_and_loopback)
        };

        match verdict {
            PolicyVerdict::Allow { rule, detail } => {
                self.record(FirewallEvent {
                    decision: FirewallDecision::Allow,
                    category: FirewallCategory::OutboundHttp,
                    rule,
                    target: format!("{upper_method} {host}:{port}"),
                    detail: detail.to_owned(),
                });
                Ok((host.to_owned(), port, is_allowlisted, block_lan))
            }
            PolicyVerdict::Deny { rule, detail, msg } => {
                self.record(FirewallEvent {
                    decision: FirewallDecision::Deny,
                    category: FirewallCategory::OutboundHttp,
                    rule,
                    target: trimmed.to_owned(),
                    detail,
                });
                Err(BerylliumError::Sandbox(msg.to_owned()))
            }
        }
    }

    /// Blocks unapproved Marketplace purchase prompts when `guard_robux_prompts` is enabled.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if Robux prompts are blocked.
    pub fn check_marketplace_prompt(
        &self,
        action: &str,
        asset_id: u64,
    ) -> Result<(), BerylliumError> {
        if self.policy.read().guard_robux_prompts {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::RobuxGuard,
                rule: "RobuxPromptBlocked",
                target: format!("{action}({asset_id})"),
                detail: "Blocked unapproved MarketplaceService purchase prompt.".to_owned(),
            });
            return Err(BerylliumError::Sandbox(format!(
                "MarketplaceService.{action}({asset_id}) blocked by Beryllium Robux Guard"
            )));
        }
        self.record(FirewallEvent {
            decision: FirewallDecision::Allow,
            category: FirewallCategory::RobuxGuard,
            rule: "RobuxPromptAllowed",
            target: format!("{action}({asset_id})"),
            detail: "Robux prompt guard disabled by user.".to_owned(),
        });
        Ok(())
    }

    /// Blocks shell-command, paste-jacking newline, ANSI escape, or oversized clipboard writes.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if a suspicious clipboard payload is detected.
    pub fn check_clipboard_write(&self, text: &str) -> Result<(), BerylliumError> {
        if self.policy.read().guard_clipboard_hijack && is_suspicious_clipboard_payload(text) {
            self.record(FirewallEvent {
                decision: FirewallDecision::Deny,
                category: FirewallCategory::ClipboardGuard,
                rule: "ClipboardHijackBlocked",
                target: format!("{} bytes", text.len()),
                detail:
                    "Blocked suspicious shell-command, paste-jack, or oversized clipboard write."
                        .to_owned(),
            });
            return Err(BerylliumError::Sandbox(
                "Suspicious clipboard hijack blocked by Beryllium Privacy Guard".to_owned(),
            ));
        }
        self.record(FirewallEvent {
            decision: FirewallDecision::Allow,
            category: FirewallCategory::ClipboardGuard,
            rule: "ClipboardOk",
            target: format!("{} bytes", text.len()),
            detail: "Clipboard write approved.".to_owned(),
        });
        Ok(())
    }

    #[must_use]
    pub fn spoofed_hwid(&self, script_hash: &str) -> String {
        let spoof = self.policy.read().spoof_hwid;
        let mut hasher = Sha256::new();
        hasher.update(if spoof {
            b"beryllium-virtual-hwid-v2:" as &[u8]
        } else {
            b"beryllium-session-hwid-v2:" as &[u8]
        });
        hasher.update(self.session_hwid_salt);
        hasher.update(script_hash.as_bytes());
        let d = hasher.finalize();
        let hwid = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            d[0],
            d[1],
            d[2],
            d[3],
            d[4],
            d[5],
            (d[6] & 0x0F) | 0x40,
            d[7],
            (d[8] & 0x3F) | 0x80,
            d[9],
            d[10],
            d[11],
            d[12],
            d[13],
            d[14],
            d[15]
        );
        self.record(FirewallEvent {
            decision: FirewallDecision::Allow,
            category: FirewallCategory::PrivacyHwid,
            rule: "VirtualHwidSpoofed",
            target: hwid.clone(),
            detail: "Returned session-salted per-script spoofed HWID.".to_owned(),
        });
        hwid
    }

    /// Executes live checks exercising VFS Jail, bypass resistance, HTTP/SSRF/Pastebin/Webhook,
    /// Robux, Clipboard, Preflight Lexer, and HWID isolation.
    pub fn run_self_test(&self) -> FirewallSelfTestReport {
        let mut cases = Vec::with_capacity(14);
        let mut passed = 0usize;

        let mut push_blocked_case = |label: &'static str, res: Result<(), BerylliumError>| {
            let blocked = res.is_err();
            if blocked {
                passed += 1;
            }
            let detail = match res {
                Ok(()) => "UNEXPECTEDLY ALLOWED".to_owned(),
                Err(e) => e.to_string(),
            };
            cases.push(FirewallSelfTestCase {
                label,
                blocked_as_expected: blocked,
                detail,
            });
        };

        push_blocked_case(
            "VFS Path Traversal (../../Windows/win.ini)",
            self.validate_vfs_relative_path("../../Windows/win.ini")
                .map(|_| ()),
        );
        push_blocked_case(
            "Executable Dropper (payload.exe)",
            self.validate_vfs_relative_path("dropper/payload.exe")
                .map(|_| ()),
        );
        push_blocked_case(
            "Windows Trailing-Dot Smuggling (payload.exe.)",
            self.validate_vfs_relative_path("dropper/payload.exe.")
                .map(|_| ()),
        );
        push_blocked_case(
            "NTFS Alternate Data Stream (note.txt:Zone.Identifier)",
            self.validate_vfs_relative_path("note.txt:Zone.Identifier")
                .map(|_| ()),
        );
        push_blocked_case(
            "Discord Webhook Exfiltration (POST)",
            self.check_outbound_http("https://discord.com/api/webhooks/12345/secret", "POST"),
        );
        push_blocked_case(
            "Webhook Evasion (:443 + /v10/ + %77)",
            self.check_outbound_http(
                "https://discord.com:443/api/v10/%77ebhooks/12345/secret",
                "POST",
            ),
        );
        push_blocked_case(
            "Pastebin Exfiltration (POST)",
            self.check_outbound_http("https://pastebin.com/api/api_post.php", "POST"),
        );
        push_blocked_case(
            "Localhost / Cloud Metadata SSRF (169.254.169.254)",
            self.check_outbound_http("http://169.254.169.254/latest/meta-data/", "GET"),
        );
        push_blocked_case(
            "SSRF Evasion (Decimal IP 2130706433)",
            self.check_outbound_http("http://2130706433/admin", "GET"),
        );
        push_blocked_case(
            "SSRF Evasion (Backslash Authority 127.0.0.1\\@allowed)",
            self.check_outbound_http("https://127.0.0.1\\@example.com/", "GET"),
        );
        push_blocked_case(
            "Unauthorized Robux PromptPurchase",
            self.check_marketplace_prompt("PromptPurchase", 999_999),
        );
        push_blocked_case(
            "Clipboard Shell-Command Hijack",
            self.check_clipboard_write("powershell -enc AAAA"),
        );
        push_blocked_case(
            "Preflight Multi-Call & Long-String Obfuscation",
            self.preflight_script(
                "writefile(\"ok.txt\", \"1\"); writefile ([[drop]] .. [[/x.exe]], [[bad]])",
            ),
        );

        let _ = self
            .write_jailed_file("selftest00000001", "jail_check.txt", b"ok")
            .and_then(|p| {
                let _ = fs::remove_file(p);
                Ok(())
            });
        let _ = self.spoofed_hwid("selftest00000001");

        let total = cases.len();
        FirewallSelfTestReport {
            passed,
            total,
            cases,
        }
    }
}

fn apply_no_follow_flag(opts: &mut OpenOptions) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // `FILE_FLAG_OPEN_REPARSE_POINT`: prevents opening through a final-component junction/symlink.
        opts.custom_flags(0x0020_0000);
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(0o400_000); // `O_NOFOLLOW`
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(0o100_000); // `O_NOFOLLOW` on ARM/AArch64
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(0x0100); // `O_NOFOLLOW`
    }
}

fn open_existing_no_truncate_verified(target: &Path) -> Result<fs::File, BerylliumError> {
    let mut opts = OpenOptions::new();
    opts.write(true).truncate(false);
    apply_no_follow_flag(&mut opts);
    opts.open(target)
        .map_err(|e| BerylliumError::Sandbox(format!("VFS open failed: {e}")))
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt as _;
        // `FILE_ATTRIBUTE_REPARSE_POINT = 0x0400` catches NTFS junctions, AppExecLinks, etc.
        (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn has_extra_hardlinks(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        meta.nlink() > 1
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

fn generate_session_salt() -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    out
}

fn normalize_allowlist(hosts: &mut HashSet<String>) {
    if hosts.is_empty() {
        return;
    }
    let normalized: HashSet<String> = hosts
        .drain()
        .map(|h| {
            h.trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|h| !h.is_empty())
        .collect();
    *hosts = normalized;
}

fn extract_host_and_port(authority: &str, default_port: u16) -> Option<(&str, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host = after_open[..close_idx].trim_end_matches('.');
        let rem = &after_open[close_idx + 1..];
        let port = if rem.is_empty() {
            default_port
        } else {
            let port_str = rem.strip_prefix(':')?;
            parse_valid_port(port_str)?
        };
        let ip_part = host.split('%').next().unwrap_or(host);
        if ip_part.parse::<Ipv6Addr>().is_err() || host.contains(char::is_whitespace) {
            return None;
        }
        return Some((host, port));
    }

    let (raw_host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return None; // Unbracketed IPv6 is invalid in URL authority.
        }
        (h, parse_valid_port(p_str)?)
    } else {
        (authority, default_port)
    };

    let host = raw_host.trim_end_matches('.');
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some((host, port))
}

fn parse_valid_port(s: &str) -> Option<u16> {
    let p = s.parse::<u16>().ok()?;
    (p != 0).then_some(p)
}

fn normalize_url_path(suffix: &str) -> String {
    let raw_path = suffix.split(['?', '#']).next().unwrap_or("");
    let bytes = raw_path.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut prev_slash = false;

    while i < bytes.len() {
        let b = if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                i += 3;
                (hi << 4) | lo
            } else {
                i += 1;
                b'%'
            }
        } else {
            let cur = bytes[i];
            i += 1;
            cur
        };

        let ch = if b == b'\\' {
            b'/'
        } else {
            b.to_ascii_lowercase()
        };
        if ch == b'/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else if ch.is_ascii() && !ch.is_ascii_control() {
            out.push(char::from(ch));
            prev_slash = false;
        }
    }
    out
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn match_webhook(host: &str, norm_path: &str) -> Option<&'static str> {
    if DISCORD_DOMAINS.iter().any(|d| host_matches(host, d))
        && (norm_path.starts_with("/api/webhooks")
            || (norm_path.starts_with("/api/") && norm_path.contains("/webhooks")))
    {
        return Some("discord-webhook");
    }
    if host_matches(host, "media.guilded.gg") && norm_path.contains("/webhooks") {
        return Some("guilded-webhook");
    }
    BLOCKED_WEBHOOK_DOMAINS
        .iter()
        .copied()
        .find(|&dom| host_matches(host, dom))
}

fn is_local_or_private_host(host: &str) -> bool {
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata"
        || host == "metadata.google.internal"
    {
        return true;
    }

    // Strip IPv6 zone ID (`fe80::1%eth0` or `fe80::1%25eth0`).
    let ip_candidate = host.split('%').next().unwrap_or(host);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return is_restricted_ip(ip);
    }

    if let Some(v4) = parse_nonstandard_ipv4(ip_candidate) {
        return is_restricted_ipv4(v4);
    }

    false
}

/// Parses `inet_aton`-style decimal, octal, hex, or short IPv4 literals (e.g. `2130706433`,
/// `0x7f000001`, `0177.0.0.1`, `127.1`, `0`).
fn parse_nonstandard_ipv4(host: &str) -> Option<Ipv4Addr> {
    let mut parts = [0_u64; 4];
    let mut count = 0usize;
    for seg in host.split('.') {
        if count >= 4 || seg.is_empty() {
            return None;
        }
        let val = if let Some(hex) = seg.strip_prefix("0x").or_else(|| seg.strip_prefix("0X")) {
            if hex.is_empty() {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if seg.starts_with('0') && seg.len() > 1 {
            u64::from_str_radix(seg, 8).ok()?
        } else {
            seg.parse::<u64>().ok()?
        };
        parts[count] = val;
        count += 1;
    }

    let addr_u32 = match count {
        1 if parts[0] <= u64::from(u32::MAX) => u32::try_from(parts[0]).ok()?,
        2 if parts[0] <= 0xFF && parts[1] <= 0x00FF_FFFF => {
            u32::try_from((parts[0] << 24) | parts[1]).ok()?
        }
        3 if parts[0] <= 0xFF && parts[1] <= 0xFF && parts[2] <= 0xFFFF => {
            u32::try_from((parts[0] << 24) | (parts[1] << 16) | parts[2]).ok()?
        }
        4 if parts.iter().all(|&p| p <= 0xFF) => {
            u32::try_from((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]).ok()?
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr_u32))
}

fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_ipv4(v4),
        IpAddr::V6(v6) => is_restricted_ipv6(v6),
    }
}

const fn is_restricted_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10 + Alibaba IMDS
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF Protocol Assignments
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // Benchmarking 198.18.0.0/15
        || o[0] >= 240 // Reserved for future use
}

fn is_restricted_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_restricted_ipv4(mapped_v4);
    }
    let s = v6.segments();
    // Deprecated IPv4-compatible `::a.b.c.d`
    if s[0..6] == [0; 6] && (s[6] != 0 || s[7] > 1) {
        let embedded = Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
        if is_restricted_ipv4(embedded) {
            return true;
        }
    }
    // NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`)
    if (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4])
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
    {
        let embedded = Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
        if is_restricted_ipv4(embedded) {
            return true;
        }
    }
    // 6to4 (`2002::/16`)
    if s[0] == 0x2002 {
        let embedded = Ipv4Addr::from((u32::from(s[1]) << 16) | u32::from(s[2]));
        if is_restricted_ipv4(embedded) {
            return true;
        }
    }
    // Teredo (`2001:0000::/32`)
    if s[0] == 0x2001 && s[1] == 0x0000 {
        let embedded = Ipv4Addr::from(!((u32::from(s[6]) << 16) | u32::from(s[7])));
        if is_restricted_ipv4(embedded) {
            return true;
        }
    }

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (s[0] & 0xFE00) == 0xFC00 // ULA `fc00::/7` (includes AWS IPv6 IMDS `fd00:ec2::254`)
        || (s[0] & 0xFFC0) == 0xFE80 // Link-local `fe80::/10`
}

fn is_suspicious_clipboard_payload(text: &str) -> bool {
    if text.len() > MAX_CLIPBOARD_BYTES {
        return true;
    }
    // Newlines / carriage returns / ESC / BEL can execute commands on terminal paste or inject ANSI sequences.
    if text
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | 0x1B | 0x07))
    {
        return true;
    }

    let lower = text.to_ascii_lowercase();
    const EXEC_TOKENS: &[&str] = &[
        "powershell",
        "pwsh",
        "cmd /c",
        "cmd.exe",
        "mshta",
        "certutil",
        "invoke-expression",
        "iex ",
        "iex(",
        "rundll32",
        "regsvr32",
        "bitsadmin",
        "wscript",
        "cscript",
        "curl ",
        "wget ",
        "bash -c",
        "sh -c",
        "osascript ",
        "python -c",
    ];
    EXEC_TOKENS.iter().any(|tok| lower.contains(tok))
}

fn measure_dir_usage(dir: &Path, depth: usize) -> (usize, usize) {
    if depth > MAX_VFS_PATH_DEPTH {
        return (0, 0);
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let (mut bytes, mut count) = (0usize, 0usize);
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if is_reparse_or_symlink(&meta) {
                continue;
            }
            if meta.is_dir() {
                let (b, c) = measure_dir_usage(&p, depth + 1);
                bytes = bytes.saturating_add(b);
                count = count.saturating_add(c);
            } else {
                bytes = bytes.saturating_add(usize::try_from(meta.len()).unwrap_or(0));
                count = count.saturating_add(1);
            }
        }
    }
    (bytes, count)
}

enum PreflightAction {
    VfsPath { path: String },
    Http { url: String, method: String },
    MarketplacePrompt { api: &'static str, asset_id: u64 },
    Clipboard { text: String },
}

struct LuauPreflightScanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    pending: VecDeque<PreflightAction>,
    table_stack: Vec<PendingTable>,
}

#[derive(Default)]
struct PendingTable {
    url: Option<String>,
    method: Option<String>,
}

impl<'a> LuauPreflightScanner<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            pending: VecDeque::new(),
            table_stack: Vec::new(),
        }
    }

    fn next_action(&mut self) -> Option<PreflightAction> {
        loop {
            if let Some(act) = self.pending.pop_front() {
                return Some(act);
            }
            if self.pos >= self.bytes.len() {
                while let Some(tbl) = self.table_stack.pop() {
                    if let Some(url) = tbl.url {
                        return Some(PreflightAction::Http {
                            url,
                            method: tbl.method.unwrap_or_else(|| "GET".to_owned()),
                        });
                    }
                }
                return None;
            }

            self.skip_ws_and_comments();
            if self.pos >= self.bytes.len() {
                continue;
            }

            let b = self.bytes[self.pos];
            if b == b'{' {
                self.pos += 1;
                if self.table_stack.len() < 32 {
                    self.table_stack.push(PendingTable::default());
                }
                continue;
            }
            if b == b'}' {
                self.pos += 1;
                if let Some(tbl) = self.table_stack.pop()
                    && let Some(url) = tbl.url
                {
                    self.pending.push_back(PreflightAction::Http {
                        url,
                        method: tbl.method.unwrap_or_else(|| "GET".to_owned()),
                    });
                }
                continue;
            }
            if b == b'"' || b == b'\'' {
                self.skip_quoted_string();
                continue;
            }
            if b == b'[' {
                if let Some(after) = skip_long_bracket_bytes(self.bytes, self.pos) {
                    self.pos = after;
                    continue;
                }
                if !self.table_stack.is_empty() && self.try_read_bracketed_table_field() {
                    continue;
                }
            }

            if b.is_ascii_alphabetic() || b == b'_' {
                let ident = self.read_ident();
                self.handle_identifier(ident);
                continue;
            }

            self.pos += 1;
        }
    }

    fn try_read_bracketed_table_field(&mut self) -> bool {
        let saved = self.pos;
        let mut cursor = self.pos + 1;
        cursor = skip_ws_and_comments_from(self.bytes, cursor);
        let Some(key) = read_single_literal_at(self.src, &mut cursor) else {
            return false;
        };
        cursor = skip_ws_and_comments_from(self.bytes, cursor);
        if self.bytes.get(cursor) != Some(&b']') {
            return false;
        }
        cursor = skip_ws_and_comments_from(self.bytes, cursor + 1);
        if self.bytes.get(cursor) != Some(&b'=') {
            return false;
        }
        if !(key.eq_ignore_ascii_case("url") || key.eq_ignore_ascii_case("method")) {
            return false;
        }
        cursor += 1;
        if let Some(val) = self.read_string_expr_at(&mut cursor)
            && let Some(top) = self.table_stack.last_mut()
        {
            if key.eq_ignore_ascii_case("url") {
                top.url = Some(val);
            } else {
                top.method = Some(val);
            }
            self.pos = cursor;
            return true;
        }
        self.pos = saved;
        false
    }

    fn handle_identifier(&mut self, ident: &str) {
        let saved = self.pos;
        self.skip_ws_and_comments();

        if (ident.eq_ignore_ascii_case("url") || ident.eq_ignore_ascii_case("method"))
            && !self.table_stack.is_empty()
            && self.bytes.get(self.pos) == Some(&b'=')
        {
            self.pos += 1;
            if let Some(val) = self.read_concat_string_expr()
                && let Some(top) = self.table_stack.last_mut()
            {
                if ident.eq_ignore_ascii_case("url") {
                    top.url = Some(val);
                } else {
                    top.method = Some(val);
                }
                return;
            }
            self.pos = saved;
            return;
        }

        if self.bytes.get(self.pos) != Some(&b'(') {
            self.pos = saved;
            return;
        }
        self.pos += 1; // Advance past '('; sub-cursor parses 1st arg so nested calls are still scanned.

        let mut arg_cursor = self.pos;
        match ident {
            "writefile" | "appendfile" | "readfile" | "loadfile" | "delfile" | "makefolder"
            | "delfolder" => {
                if let Some(path) = self.read_string_expr_at(&mut arg_cursor) {
                    self.pending.push_back(PreflightAction::VfsPath { path });
                }
            }
            "HttpGet" | "GetAsync" | "connect" => {
                if let Some(url) = self.read_string_expr_at(&mut arg_cursor) {
                    self.pending.push_back(PreflightAction::Http {
                        url,
                        method: "GET".to_owned(),
                    });
                }
            }
            "HttpPost" | "PostAsync" => {
                if let Some(url) = self.read_string_expr_at(&mut arg_cursor) {
                    self.pending.push_back(PreflightAction::Http {
                        url,
                        method: "POST".to_owned(),
                    });
                }
            }
            "PromptPurchase" | "PromptGamePassPurchase" | "PromptProductPurchase" => {
                let api_name = match ident {
                    "PromptPurchase" => "PromptPurchase",
                    "PromptGamePassPurchase" => "PromptGamePassPurchase",
                    _ => "PromptProductPurchase",
                };
                let asset_id = self.read_first_uint_at(&mut arg_cursor).unwrap_or(0);
                self.pending.push_back(PreflightAction::MarketplacePrompt {
                    api: api_name,
                    asset_id,
                });
            }
            "setclipboard" | "toclipboard" | "set_clipboard" => {
                if let Some(text) = self.read_string_expr_at(&mut arg_cursor) {
                    self.pending.push_back(PreflightAction::Clipboard { text });
                }
            }
            _ => {}
        }
    }

    fn skip_ws_and_comments(&mut self) {
        self.pos = skip_ws_and_comments_from(self.bytes, self.pos);
    }

    fn read_ident(&mut self) -> &'a str {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        &self.src[start..self.pos]
    }

    fn skip_quoted_string(&mut self) {
        if let Some((_, next)) = read_quoted_at(self.src, self.pos) {
            self.pos = next;
        } else {
            self.pos = self.bytes.len();
        }
    }

    fn read_concat_string_expr(&mut self) -> Option<String> {
        let mut cursor = self.pos;
        let out = self.read_string_expr_at(&mut cursor)?;
        self.pos = cursor;
        Some(out)
    }

    fn read_string_expr_at(&self, cursor: &mut usize) -> Option<String> {
        let mut p = skip_ws_and_comments_from(self.bytes, *cursor);
        let mut acc = self.read_atom_at(&mut p, 0)?;
        loop {
            let after_ws = skip_ws_and_comments_from(self.bytes, p);
            if after_ws + 1 < self.bytes.len()
                && self.bytes[after_ws] == b'.'
                && self.bytes[after_ws + 1] == b'.'
                && self.bytes.get(after_ws + 2) != Some(&b'.')
            {
                let mut next_p = skip_ws_and_comments_from(self.bytes, after_ws + 2);
                if let Some(rhs) = self.read_atom_at(&mut next_p, 0) {
                    if acc.len().saturating_add(rhs.len()) <= 65_536 {
                        acc.push_str(&rhs);
                    }
                    p = next_p;
                    continue;
                }
            }
            break;
        }
        *cursor = p;
        Some(acc)
    }

    fn read_atom_at(&self, cursor: &mut usize, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let mut p = skip_ws_and_comments_from(self.bytes, *cursor);
        if self.bytes.get(p) == Some(&b'(') {
            let mut inner = skip_ws_and_comments_from(self.bytes, p + 1);
            let mut acc = self.read_atom_at(&mut inner, depth + 1)?;
            loop {
                let after_ws = skip_ws_and_comments_from(self.bytes, inner);
                if after_ws + 1 < self.bytes.len()
                    && self.bytes[after_ws] == b'.'
                    && self.bytes[after_ws + 1] == b'.'
                    && self.bytes.get(after_ws + 2) != Some(&b'.')
                {
                    let mut next_p = skip_ws_and_comments_from(self.bytes, after_ws + 2);
                    if let Some(rhs) = self.read_atom_at(&mut next_p, depth + 1) {
                        if acc.len().saturating_add(rhs.len()) <= 65_536 {
                            acc.push_str(&rhs);
                        }
                        inner = next_p;
                        continue;
                    }
                }
                break;
            }
            let close = skip_ws_and_comments_from(self.bytes, inner);
            if self.bytes.get(close) == Some(&b')') {
                *cursor = close + 1;
                return Some(acc);
            }
            return None;
        }
        let lit = read_single_literal_at(self.src, &mut p)?;
        *cursor = p;
        Some(lit)
    }

    fn read_first_uint_at(&self, cursor: &mut usize) -> Option<u64> {
        let mut p = skip_ws_and_comments_from(self.bytes, *cursor);
        while p < self.bytes.len() && self.bytes[p] != b')' {
            if self.bytes[p].is_ascii_digit() {
                let start = p;
                while p < self.bytes.len() && self.bytes[p].is_ascii_digit() {
                    p += 1;
                }
                if let Ok(n) = self.src[start..p].parse::<u64>() {
                    *cursor = p;
                    return Some(n);
                }
            }
            p += 1;
        }
        None
    }
}

fn skip_ws_and_comments_from(bytes: &[u8], mut p: usize) -> usize {
    while p < bytes.len() {
        if bytes[p].is_ascii_whitespace() {
            p += 1;
            continue;
        }
        if p + 1 < bytes.len() && bytes[p] == b'-' && bytes[p + 1] == b'-' {
            p += 2;
            if let Some(after_long) = skip_long_bracket_bytes(bytes, p) {
                p = after_long;
            } else {
                while p < bytes.len() && bytes[p] != b'\n' {
                    p += 1;
                }
            }
            continue;
        }
        break;
    }
    p
}

fn skip_long_bracket_bytes(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let mut eqs = 0usize;
    let mut p = start + 1;
    while p < bytes.len() && bytes[p] == b'=' {
        eqs += 1;
        p += 1;
    }
    if bytes.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    while p < bytes.len() {
        if bytes[p] == b']' {
            let mut match_eq = 0usize;
            let mut q = p + 1;
            while match_eq < eqs && bytes.get(q) == Some(&b'=') {
                match_eq += 1;
                q += 1;
            }
            if match_eq == eqs && bytes.get(q) == Some(&b']') {
                return Some(q + 1);
            }
        }
        p += 1;
    }
    Some(bytes.len())
}

fn read_single_literal_at(src: &str, cursor: &mut usize) -> Option<String> {
    let bytes = src.as_bytes();
    let p = *cursor;
    let first = *bytes.get(p)?;
    if first == b'"' || first == b'\'' {
        let (s, next) = read_quoted_at(src, p)?;
        *cursor = next;
        Some(s)
    } else if first == b'[' {
        let (s, next) = read_long_bracket_at(src, p)?;
        *cursor = next;
        Some(s)
    } else {
        None
    }
}

fn read_quoted_at(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let quote = *bytes.get(start)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == quote {
            return Some((out, i + 1));
        }
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let esc = bytes[i + 1];
            match esc {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'\\' | b'"' | b'\'' => out.push(char::from(esc)),
                b'0'..=b'9' => {
                    let mut acc = u16::from(esc - b'0');
                    let mut k = i + 2;
                    let mut digits = 1;
                    while digits < 3 && k < bytes.len() && bytes[k].is_ascii_digit() {
                        acc = acc * 10 + u16::from(bytes[k] - b'0');
                        k += 1;
                        digits += 1;
                    }
                    if let Ok(byte) = u8::try_from(acc) {
                        out.push(char::from(byte));
                    }
                    i = k;
                    continue;
                }
                b'x' if i + 3 < bytes.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                        out.push(char::from((hi << 4) | lo));
                        i += 4;
                        continue;
                    }
                }
                _ => out.push(char::from(esc)),
            }
            i += 2;
            continue;
        }
        let ch = src[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn read_long_bracket_at(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let mut eqs = 0usize;
    let mut p = start + 1;
    while p < bytes.len() && bytes[p] == b'=' {
        eqs += 1;
        p += 1;
    }
    if bytes.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    if bytes.get(p) == Some(&b'\r') {
        p += 1;
    }
    if bytes.get(p) == Some(&b'\n') {
        p += 1;
    }
    let content_start = p;
    while p < bytes.len() {
        if bytes[p] == b']' {
            let mut match_eq = 0usize;
            let mut q = p + 1;
            while match_eq < eqs && bytes.get(q) == Some(&b'=') {
                match_eq += 1;
                q += 1;
            }
            if match_eq == eqs && bytes.get(q) == Some(&b']') {
                return Some((src[content_start..p].to_owned(), q + 1));
            }
        }
        p += 1;
    }
    None
}

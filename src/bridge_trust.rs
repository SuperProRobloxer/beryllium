use std::{
    collections::HashSet,
    fmt::Write as _,
    fs::File,
    io::Read,
    path::Path,
    sync::Arc,
};

use beryllium_plug::{CompactHeader, GateVerdict, PlugFrame, PlugGate};
use goblin::Object;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};

use crate::{
    bridge_inspector::BridgeInspector,
    error::BerylliumError,
    friction_gate::{ExecutionPermit, FrictionGate, FrictionTrigger},
};

const MAX_BINARY_INSPECT_BYTES: usize = 64 * 1024 * 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

const PACKER_SECTION_MARKERS: &[(&str, &str)] = &[
    (".vmp", "VMProtect"),
    ("vmp0", "VMProtect"),
    ("vmp1", "VMProtect"),
    (".themida", "Themida"),
    ("themida", "Themida"),
    ("upx", "UPX"),
    (".enigma", "Enigma"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".packed", "GenericPacker"),
];

/// Section 8 Tiered Bridge Trust classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeTrustTier {
    /// Signed/bundled official Beryllium bridge matching official CI SHA-256.
    Tier1Official,
    /// Low entropy (< 7.2), unpacked, verified GPL-3.0 open-source bridge.
    Tier2VerifiedOpenSource,
    /// High entropy (> 7.2), commercial packer detected, missing attestation, or non-GPL.
    Tier3ObfuscatedOrUnverified,
}

/// Binary inspection metadata extracted via `goblin` + `sha2` before loading a bridge DLL/SO/DYLIB.
#[derive(Debug, Clone)]
pub struct BinaryTrustReport {
    pub sha256_hex: String,
    pub format: &'static str,
    pub is_64bit: bool,
    pub is_shared_lib: bool,
    pub import_count: usize,
    pub export_count: usize,
    pub max_section_entropy: f64,
    pub detected_packers: Vec<String>,
    pub has_gpl_attestation: bool,
    pub tier: BridgeTrustTier,
}

/// Host-side policy governing which transports, peers, and native bridge binaries are trusted.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    pub allowed_schemes: HashSet<String>,
    pub loopback_only: bool,
    pub require_friction_for_unknown_peers: bool,
    /// Tier 1 official bundled bridge SHA-256 hex digests.
    pub official_binary_hashes: HashSet<String>,
    /// Tier 2 verified community GPL-3.0 bridge SHA-256 hex digests.
    pub verified_gpl_hashes: HashSet<String>,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        let schemes = [
            "pipe",
            "pipe+connect",
            "shm",
            "shm+connect",
            "tcp",
            "tcp+connect",
            "udp",
            "unix",
            "unix+connect",
            "http",
            "ws",
            "stdio",
            "mem",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        Self {
            allowed_schemes: schemes,
            loopback_only: true,
            require_friction_for_unknown_peers: false,
            official_binary_hashes: HashSet::new(),
            verified_gpl_hashes: HashSet::new(),
        }
    }
}

/// Evaluates URI endpoints, Tier 1/2/3 native binaries, and live byte traffic.
pub struct BridgeTrust {
    policy: RwLock<TrustPolicy>,
    friction: Arc<FrictionGate>,
    inspector: Arc<BridgeInspector>,
}

impl BridgeTrust {
    /// Creates a new [`BridgeTrust`] gate wired to [`FrictionGate`] and [`BridgeInspector`].
    #[must_use]
    pub fn new(
        policy: TrustPolicy,
        friction: Arc<FrictionGate>,
        inspector: Arc<BridgeInspector>,
    ) -> Self {
        Self {
            policy: RwLock::new(policy),
            friction,
            inspector,
        }
    }

    /// Replaces the active [`TrustPolicy`] atomically.
    pub fn set_policy(&self, policy: TrustPolicy) {
        *self.policy.write() = policy;
    }

    /// Validates an endpoint URI before binding or dialing.
    ///
    /// # Errors
    /// Returns [`BerylliumError::BridgeTrust`] if the scheme or host violates [`TrustPolicy`].
    pub fn validate_uri(&self, uri: &str) -> Result<(), BerylliumError> {
        let Some((scheme, rest)) = uri.split_once("://") else {
            return Err(BerylliumError::BridgeTrust(
                "endpoint URI missing '://'".to_owned(),
            ));
        };

        let policy = self.policy.read();
        if !policy.allowed_schemes.contains(scheme) {
            return Err(BerylliumError::BridgeTrust(format!(
                "transport scheme '{scheme}' is disabled by trust policy"
            )));
        }

        if policy.loopback_only && matches!(scheme, "tcp" | "tcp+connect" | "udp" | "http" | "ws") {
            let host_port = rest.split('?').next().unwrap_or(rest);
            if !is_loopback_target(host_port) {
                return Err(BerylliumError::BridgeTrust(format!(
                    "non-loopback endpoint '{host_port}' blocked while loopback_only=true"
                )));
            }
        }
        Ok(())
    }

    /// Inspects a native DLL/SO/DYLIB via `sha2` + `goblin` section entropy & packer scan,
    /// classifying it into Tier 1, Tier 2, or Tier 3.
    ///
    /// Tier 3 binaries require a valid [`ExecutionPermit`] from [`FrictionGate`] (Stage 1 + Stage 2)
    /// before launching—and still run inside the non-overridable OS-kernel sandbox.
    ///
    /// # Errors
    /// Returns [`BerylliumError::BridgeTrust`] if reading, parsing, or Tier 3 friction clearance fails.
    pub fn verify_native_binary(&self, path: &Path) -> Result<BinaryTrustReport, BerylliumError> {
        let report = self.inspect_native_binary(path)?;

        if report.tier == BridgeTrustTier::Tier3ObfuscatedOrUnverified {
            let trigger = FrictionTrigger::Tier3Bridge {
                bridge_name: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown-bridge")
                    .to_owned(),
                binary_sha256: report.sha256_hex.clone(),
                max_entropy: format!("{:.2}", report.max_section_entropy),
                detected_packers: report.detected_packers.clone(),
                missing_gpl_attestation: !report.has_gpl_attestation,
            };

            let (ticket_id, permit_opt) = self.friction.request_clearance(trigger);
            if permit_opt.is_none() {
                return Err(BerylliumError::BridgeTrust(format!(
                    "Tier 3 bridge requires Two-Stage Friction Gate clearance (ticket #{ticket_id})"
                )));
            }
        }

        Ok(report)
    }

    /// Inspects a binary and returns its [`BinaryTrustReport`] without throwing on Tier 3.
    ///
    /// # Errors
    /// Returns [`BerylliumError::BridgeTrust`] if the file cannot be read or parsed.
    pub fn inspect_native_binary(&self, path: &Path) -> Result<BinaryTrustReport, BerylliumError> {
        let mut file = File::open(path).map_err(|e| {
            BerylliumError::BridgeTrust(format!("cannot open bridge binary {}: {e}", path.display()))
        })?;
        let meta = file.metadata().map_err(|e| {
            BerylliumError::BridgeTrust(format!("cannot stat bridge binary: {e}"))
        })?;
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if file_len > MAX_BINARY_INSPECT_BYTES {
            return Err(BerylliumError::BridgeTrust(format!(
                "bridge binary exceeds 64 MiB safety cap ({file_len} bytes)"
            )));
        }

        let mut bytes = Vec::with_capacity(file_len);
        file.read_to_end(&mut bytes).map_err(|e| {
            BerylliumError::BridgeTrust(format!("failed reading bridge binary: {e}"))
        })?;

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let mut sha256_hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(sha256_hex, "{b:02x}");
        }

        let parsed = Object::parse(&bytes).map_err(|e| {
            BerylliumError::BridgeTrust(format!("unrecognized executable/DLL binary format: {e}"))
        })?;

        let mut max_section_entropy = 0.0_f64;
        let mut detected_packers = Vec::new();

        let (format, is_64bit, is_shared_lib, import_count, export_count) = match parsed {
            Object::PE(pe) => {
                for sec in &pe.sections {
                    let name = sec.name().unwrap_or("");
                    record_packer_if_matched(name, &mut detected_packers);
                    let start = sec.pointer_to_raw_data as usize;
                    let size = sec.size_of_raw_data as usize;
                    if let Some(slice) = start.checked_add(size).and_then(|end| bytes.get(start..end))
                    {
                        max_section_entropy = max_section_entropy.max(shannon_entropy(slice));
                    }
                }
                (
                    "PE",
                    pe.is_64,
                    pe.is_lib,
                    pe.imports.len(),
                    pe.exports.len(),
                )
            }
            Object::Elf(elf) => {
                for sec in &elf.section_headers {
                    if let Some(name) = elf.shdr_strtab.get_at(sec.sh_name) {
                        record_packer_if_matched(name, &mut detected_packers);
                    }
                    let start = usize::try_from(sec.sh_offset).unwrap_or(usize::MAX);
                    let size = usize::try_from(sec.sh_size).unwrap_or(usize::MAX);
                    if let Some(slice) = start.checked_add(size).and_then(|end| bytes.get(start..end))
                    {
                        max_section_entropy = max_section_entropy.max(shannon_entropy(slice));
                    }
                }
                (
                    "ELF",
                    elf.is_64,
                    elf.is_lib,
                    elf.dynsyms.len(),
                    elf.syms.len(),
                )
            }
            Object::Mach(mach) => match mach {
                goblin::mach::Mach::Binary(bin) => {
                    for seg in &bin.segments {
                        if let Ok(sections) = seg.sections() {
                            for (sec, data) in sections {
                                if let Ok(name) = sec.name() {
                                    record_packer_if_matched(name, &mut detected_packers);
                                }
                                max_section_entropy =
                                    max_section_entropy.max(shannon_entropy(data));
                            }
                        }
                    }
                    ("Mach-O", bin.is_64, bin.header.filetype == 6, 0, 0)
                }
                goblin::mach::Mach::Fat(_) => ("Mach-O", true, true, 0, 0),
            },
            _ => {
                return Err(BerylliumError::BridgeTrust(
                    "unsupported binary object format".to_owned(),
                ));
            }
        };

        let policy = self.policy.read();
        let is_tier1 = policy
            .official_binary_hashes
            .iter()
            .any(|h| constant_time_eq(h.as_bytes(), sha256_hex.as_bytes()));
        let has_gpl_attestation = is_tier1
            || policy
                .verified_gpl_hashes
                .iter()
                .any(|h| constant_time_eq(h.as_bytes(), sha256_hex.as_bytes()));
        drop(policy);

        let high_entropy = max_section_entropy > HIGH_ENTROPY_THRESHOLD;
        let tier = if is_tier1 {
            BridgeTrustTier::Tier1Official
        } else if has_gpl_attestation && !high_entropy && detected_packers.is_empty() {
            BridgeTrustTier::Tier2VerifiedOpenSource
        } else {
            BridgeTrustTier::Tier3ObfuscatedOrUnverified
        };

        Ok(BinaryTrustReport {
            sha256_hex,
            format,
            is_64bit,
            is_shared_lib,
            import_count,
            export_count,
            max_section_entropy,
            detected_packers,
            has_gpl_attestation,
            tier,
        })
    }

    /// Requests Two-Stage Friction Gate clearance for an untrusted/obfuscated Luau payload.
    #[must_use]
    pub fn request_luau_clearance(
        &self,
        script_name: &str,
        script_bytes: &[u8],
        findings: Vec<String>,
    ) -> (u64, Option<ExecutionPermit>) {
        let mut hasher = Sha256::new();
        hasher.update(script_bytes);
        let digest = hasher.finalize();
        let mut sha256_hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(sha256_hex, "{b:02x}");
        }

        self.friction
            .request_clearance(FrictionTrigger::UnverifiedLuau {
                script_name: script_name.to_owned(),
                script_sha256: sha256_hex,
                findings,
            })
    }
}

impl PlugGate for BridgeTrust {
    fn on_connect(&self, peer_label: &str) -> GateVerdict {
        let require_friction = self.policy.read().require_friction_for_unknown_peers;
        if require_friction && !self.friction.is_session_allowed(peer_label) {
            let (ticket_id, permit_opt) =
                self.friction
                    .request_clearance(FrictionTrigger::UntrustedEndpoint {
                        peer_label: peer_label.to_owned(),
                        reason: "Incoming bridge connection requires Two-Stage Friction Gate clearance"
                            .to_owned(),
                    });
            if permit_opt.is_none() {
                return GateVerdict::Deny(format!(
                    "awaiting Two-Stage Friction Gate clearance (ticket #{ticket_id})"
                ));
            }
        }
        GateVerdict::Allow
    }

    fn on_rx(&self, peer_label: &str, frame: &PlugFrame) -> GateVerdict {
        self.inspector.record_rx(peer_label, frame);
        GateVerdict::Allow
    }

    fn on_tx(&self, header: CompactHeader, payload: &[u8]) -> GateVerdict {
        self.inspector.record_tx("local-host", header, payload);
        GateVerdict::Allow
    }
}

fn record_packer_if_matched(section_name: &str, out: &mut Vec<String>) {
    let lower = section_name.to_ascii_lowercase();
    for &(needle, packer_name) in PACKER_SECTION_MARKERS {
        if lower.contains(needle) && !out.iter().any(|p| p == packer_name) {
            out.push(packer_name.to_owned());
        }
    }
}

#[must_use]
#[allow(clippy::cast_precision_loss)]
fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for count in counts {
        if count > 0 {
            let prob = (count as f64) / total;
            entropy -= prob * prob.log2();
        }
    }
    entropy
}

/// Constant-time byte comparison to prevent timing side-channels on token/hash checks.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[must_use]
fn is_loopback_target(host_port: &str) -> bool {
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}
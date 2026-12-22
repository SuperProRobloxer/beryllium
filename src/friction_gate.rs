use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use parking_lot::Mutex;

/// Exact prompt shown in Stage 1 (Risk Disclosure Modal).
pub const STAGE1_PROMPT: &str =
    "Beryllium cannot identify this code's security, or this code is unsafe. Are you sure you want to run this code?";

/// Exact prompt shown in Stage 2 (Deliberate Phrase Confirmation).
pub const STAGE2_PROMPT: &str =
    "Running unverified code may result in damages to your computer. Please type in I understand if you wish to run this code.";

/// Verbatim confirmation phrase required to unlock Stage 2.
pub const REQUIRED_CONFIRMATION_PHRASE: &str = "I understand";

const MAX_PENDING_GATES: usize = 64;

/// What triggered the Two-Stage Friction Gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrictionTrigger {
    /// Unverified, obfuscated, or suspicious Luau script.
    UnverifiedLuau {
        script_name: String,
        script_sha256: String,
        findings: Vec<String>,
    },
    /// Tier 3 obfuscated, packed, or non-GPL native bridge binary.
    Tier3Bridge {
        bridge_name: String,
        binary_sha256: String,
        max_entropy: String,
        detected_packers: Vec<String>,
        missing_gpl_attestation: bool,
    },
    /// Unknown or unapproved bridge endpoint connection.
    UntrustedEndpoint {
        peer_label: String,
        reason: String,
    },
}

impl FrictionTrigger {
    /// Stable deduplication key for session-scoped approvals.
    #[must_use]
    pub fn target_key(&self) -> String {
        match self {
            Self::UnverifiedLuau { script_sha256, .. } => format!("luau:{script_sha256}"),
            Self::Tier3Bridge { binary_sha256, .. } => format!("bridge:{binary_sha256}"),
            Self::UntrustedEndpoint { peer_label, .. } => format!("peer:{peer_label}"),
        }
    }

    /// Short display title for the modal header.
    #[must_use]
    pub fn title(&self) -> &'static str {
        match self {
            Self::UnverifiedLuau { .. } => "Unverified or Unsafe Luau Code",
            Self::Tier3Bridge { .. } => "Tier 3 Unverified / Packed Bridge",
            Self::UntrustedEndpoint { .. } => "Untrusted Bridge Endpoint",
        }
    }

    /// Human-readable diagnostic bullets displayed inside Stage 1.
    #[must_use]
    pub fn summary_lines(&self) -> Vec<String> {
        match self {
            Self::UnverifiedLuau {
                script_name,
                script_sha256,
                findings,
            } => {
                let mut lines = Vec::with_capacity(findings.len() + 2);
                lines.push(format!("Script: {script_name}"));
                lines.push(format!("SHA-256: {script_sha256}"));
                lines.extend(findings.iter().cloned());
                lines
            }
            Self::Tier3Bridge {
                bridge_name,
                binary_sha256,
                max_entropy,
                detected_packers,
                missing_gpl_attestation,
            } => {
                let mut lines = Vec::with_capacity(5);
                lines.push(format!("Bridge Binary: {bridge_name}"));
                lines.push(format!("SHA-256: {binary_sha256}"));
                lines.push(format!("Peak Section Entropy: {max_entropy}"));
                if !detected_packers.is_empty() {
                    lines.push(format!(
                        "Packer Signatures: {}",
                        detected_packers.join(", ")
                    ));
                }
                if *missing_gpl_attestation {
                    lines.push("Missing verified GPL-3.0 source/CI attestation".to_owned());
                }
                lines
            }
            Self::UntrustedEndpoint { peer_label, reason } => {
                vec![format!("Peer: {peer_label}"), format!("Reason: {reason}")]
            }
        }
    }
}

/// Which button the UI must focus by default when opening Stage 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultFocusButton {
    Cancel,
}

/// Current stage of a friction gate session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrictionStage {
    /// Stage 1: Risk Disclosure Modal (Cancel focused by default, OK secondary).
    Stage1RiskDisclosure,
    /// Stage 2: Paste-disabled phrase confirmation ("I understand").
    Stage2PhraseConfirmation,
    /// Gate passed; execution permitted strictly under OS-kernel sandbox + blocklists.
    Unlocked,
    /// Cancelled or denied by user.
    Denied,
}

/// Non-overridable execution permit produced only after Stage 1 and Stage 2 succeed.
///
/// The OS-kernel sandbox and firewall blocklists remain forcibly enabled even when unlocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPermit {
    pub ticket_id: u64,
    pub target_key: String,
    kernel_sandbox_enforced: bool,
    blocklist_enforced: bool,
    pub granted_at: Instant,
}

impl ExecutionPermit {
    /// Always `true`: passing the friction gate never disables OS-kernel isolation.
    #[must_use]
    pub const fn kernel_sandbox_enforced(&self) -> bool {
        self.kernel_sandbox_enforced
    }

    /// Always `true`: passing the friction gate never disables hardcoded webhook/VFS blocklists.
    #[must_use]
    pub const fn blocklist_enforced(&self) -> bool {
        self.blocklist_enforced
    }
}

/// Result of attempting to edit the Stage 2 confirmation input field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhraseEditOutcome {
    Accepted,
    RejectedPasteDetected,
    Cleared,
}

/// Paste-disabled text buffer enforcing character-by-character manual entry of `"I understand"`.
#[derive(Debug, Clone, Default)]
pub struct PasteGuardedInput {
    text: String,
    manual_keystrokes: usize,
    paste_attempts: u32,
    last_error: Option<&'static str>,
}

impl PasteGuardedInput {
    /// Creates an empty paste-guarded buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current text inside the input box.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Number of blocked paste attempts.
    #[must_use]
    pub const fn paste_attempts(&self) -> u32 {
        self.paste_attempts
    }

    /// Optional UI status hint (e.g., `"Paste is disabled. Type 'I understand' manually."`).
    #[must_use]
    pub const fn last_error(&self) -> Option<&'static str> {
        self.last_error
    }

    /// Explicitly notifies the guard that the UI toolkit intercepted a Paste / `Ctrl+V` event.
    pub fn notify_paste_blocked(&mut self) {
        self.paste_attempts = self.paste_attempts.saturating_add(1);
        self.text.clear();
        self.manual_keystrokes = 0;
        self.last_error = Some("Paste is disabled. Please type \"I understand\" manually.");
    }

    /// Applies a text update from any UI toolkit (`egui`, `Slint`, etc.) while rejecting bulk pastes.
    ///
    /// If the incoming string grew by more than 1 Unicode scalar in a single frame/event, it is
    /// treated as a programmatic/clipboard paste, rejected, and the field is reset.
    pub fn apply_text_update(&mut self, next_text: &str) -> PhraseEditOutcome {
        if next_text == self.text {
            return PhraseEditOutcome::Accepted;
        }
        if next_text.is_empty() {
            self.text.clear();
            self.manual_keystrokes = 0;
            self.last_error = None;
            return PhraseEditOutcome::Cleared;
        }

        let prev_chars = self.text.chars().count();
        let next_chars = next_text.chars().count();

        if next_chars > prev_chars.saturating_add(1) {
            self.notify_paste_blocked();
            return PhraseEditOutcome::RejectedPasteDetected;
        }

        // Backspace or single-character edit:
        if next_chars > prev_chars {
            self.manual_keystrokes = self.manual_keystrokes.saturating_add(1);
        } else {
            self.manual_keystrokes = self.manual_keystrokes.min(next_chars);
        }

        self.text.clear();
        self.text.push_str(next_text);
        self.last_error = None;
        PhraseEditOutcome::Accepted
    }

    /// Appends a single manually typed character.
    pub fn push_typed_char(&mut self, ch: char) {
        if !ch.is_control() {
            self.text.push(ch);
            self.manual_keystrokes = self.manual_keystrokes.saturating_add(1);
            self.last_error = None;
        }
    }

    /// Removes the last character (backspace).
    pub fn backspace(&mut self) {
        self.text.pop();
        self.manual_keystrokes = self.manual_keystrokes.min(self.text.chars().count());
    }

    /// Returns `true` only if the text matches `"I understand"` verbatim and was typed manually.
    #[must_use]
    pub fn is_valid_confirmation(&self) -> bool {
        self.text == REQUIRED_CONFIRMATION_PHRASE
            && self.manual_keystrokes >= REQUIRED_CONFIRMATION_PHRASE.chars().count()
    }
}

/// Snapshot rendered by the GUI modal (`eframe`, `Slint`, or `Tauri`).
#[derive(Debug, Clone)]
pub struct FrictionModalView {
    pub ticket_id: u64,
    pub stage: FrictionStage,
    pub title: &'static str,
    pub prompt: &'static str,
    pub default_focus: DefaultFocusButton,
    pub details: Vec<String>,
    pub phrase_text: String,
    pub phrase_error: Option<&'static str>,
    pub can_unlock: bool,
    pub sandbox_notice: &'static str,
}

#[derive(Debug)]
struct GateSession {
    ticket_id: u64,
    trigger: FrictionTrigger,
    stage: FrictionStage,
    phrase_input: PasteGuardedInput,
    permit: Option<ExecutionPermit>,
    created_at: Instant,
}

impl GateSession {
    fn to_view(&self) -> FrictionModalView {
        let prompt = match self.stage {
            FrictionStage::Stage1RiskDisclosure => STAGE1_PROMPT,
            FrictionStage::Stage2PhraseConfirmation
            | FrictionStage::Unlocked
            | FrictionStage::Denied => STAGE2_PROMPT,
        };
        FrictionModalView {
            ticket_id: self.ticket_id,
            stage: self.stage,
            title: self.trigger.title(),
            prompt,
            default_focus: DefaultFocusButton::Cancel,
            details: self.trigger.summary_lines(),
            phrase_text: self.phrase_input.text().to_owned(),
            phrase_error: self.phrase_input.last_error(),
            can_unlock: self.stage == FrictionStage::Stage2PhraseConfirmation
                && self.phrase_input.is_valid_confirmation(),
            sandbox_notice: "OS-kernel sandbox and hardcoded firewall blocklists remain enforced.",
        }
    }
}

/// Coordinates Two-Stage Friction Gate sessions across background workers and the GUI thread.
pub struct FrictionGate {
    next_ticket_id: AtomicU64,
    active_order: Mutex<VecDeque<u64>>,
    sessions: Mutex<HashMap<u64, GateSession>>,
    session_permits: Mutex<HashMap<String, ExecutionPermit>>,
    blocked_targets: Mutex<HashSet<String>>,
}

impl FrictionGate {
    /// Creates a new [`FrictionGate`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_ticket_id: AtomicU64::new(1),
            active_order: Mutex::new(VecDeque::with_capacity(MAX_PENDING_GATES)),
            sessions: Mutex::new(HashMap::new()),
            session_permits: Mutex::new(HashMap::new()),
            blocked_targets: Mutex::new(HashSet::new()),
        }
    }

    /// Checks whether `target_key` already holds an active session [`ExecutionPermit`].
    #[must_use]
    pub fn permit_for_target(&self, target_key: &str) -> Option<ExecutionPermit> {
        self.session_permits.lock().get(target_key).cloned()
    }

    /// Checks whether a peer label was explicitly approved for this session.
    #[must_use]
    pub fn is_session_allowed(&self, peer_label: &str) -> bool {
        let key = format!("peer:{peer_label}");
        self.session_permits.lock().contains_key(&key)
    }

    /// Revokes an existing session permit for `target_key`.
    pub fn revoke_target(&self, target_key: &str) {
        self.session_permits.lock().remove(target_key);
    }

    /// Opens (or returns existing pending) Stage 1 friction session for `trigger` and returns its ticket ID.
    ///
    /// If `trigger` already holds a valid [`ExecutionPermit`], returns `(ticket_id, Some(permit))`.
    pub fn request_clearance(&self, trigger: FrictionTrigger) -> (u64, Option<ExecutionPermit>) {
        let key = trigger.target_key();
        if let Some(permit) = self.session_permits.lock().get(&key).cloned() {
            return (permit.ticket_id, Some(permit));
        }

        let mut sessions = self.sessions.lock();
        if let Some(existing) = sessions.values().find(|s| {
            s.trigger.target_key() == key
                && matches!(
                    s.stage,
                    FrictionStage::Stage1RiskDisclosure | FrictionStage::Stage2PhraseConfirmation
                )
        }) {
            return (existing.ticket_id, None);
        }

        let ticket_id = self.next_ticket_id.fetch_add(1, Ordering::Relaxed);
        let session = GateSession {
            ticket_id,
            trigger,
            stage: FrictionStage::Stage1RiskDisclosure,
            phrase_input: PasteGuardedInput::new(),
            permit: None,
            created_at: Instant::now(),
        };

        let mut order = self.active_order.lock();
        if order.len() >= MAX_PENDING_GATES
            && let Some(oldest) = order.pop_front()
        {
            sessions.remove(&oldest);
        }
        order.push_back(ticket_id);
        sessions.insert(ticket_id, session);
        (ticket_id, None)
    }

    /// Returns the front-most pending modal view for the UI to render.
    #[must_use]
    pub fn active_modal(&self) -> Option<FrictionModalView> {
        let order = self.active_order.lock();
        let sessions = self.sessions.lock();
        order
            .iter()
            .filter_map(|id| sessions.get(id))
            .find(|s| {
                matches!(
                    s.stage,
                    FrictionStage::Stage1RiskDisclosure | FrictionStage::Stage2PhraseConfirmation
                )
            })
            .map(GateSession::to_view)
    }

    /// Stage 1 -> Stage 2 transition ("OK" clicked in Risk Disclosure modal).
    ///
    /// Returns `true` if transitioned from Stage 1 to Stage 2.
    pub fn accept_stage1(&self, ticket_id: u64) -> bool {
        let mut sessions = self.sessions.lock();
        if let Some(s) = sessions.get_mut(&ticket_id)
            && s.stage == FrictionStage::Stage1RiskDisclosure
        {
            s.stage = FrictionStage::Stage2PhraseConfirmation;
            return true;
        }
        false
    }

    /// Updates Stage 2 phrase input from the UI while enforcing paste protection.
    pub fn update_stage2_input(&self, ticket_id: u64, next_text: &str) -> PhraseEditOutcome {
        let mut sessions = self.sessions.lock();
        if let Some(s) = sessions.get_mut(&ticket_id)
            && s.stage == FrictionStage::Stage2PhraseConfirmation
        {
            return s.phrase_input.apply_text_update(next_text);
        }
        PhraseEditOutcome::Cleared
    }

    /// Notifies Stage 2 that the UI blocked a clipboard paste (`Ctrl+V` / context paste).
    pub fn notify_stage2_paste_blocked(&self, ticket_id: u64) {
        let mut sessions = self.sessions.lock();
        if let Some(s) = sessions.get_mut(&ticket_id)
            && s.stage == FrictionStage::Stage2PhraseConfirmation
        {
            s.phrase_input.notify_paste_blocked();
        }
    }

    /// Attempts to complete Stage 2 and issue a sandbox-enforced [`ExecutionPermit`].
    ///
    /// Succeeds **only** if the session is in Stage 2 and `"I understand"` was typed manually.
    pub fn confirm_stage2(&self, ticket_id: u64, remember_for_session: bool) -> Option<ExecutionPermit> {
        let mut sessions = self.sessions.lock();
        let session = sessions.get_mut(&ticket_id)?;
        if session.stage != FrictionStage::Stage2PhraseConfirmation {
            return None;
        }
        if !session.phrase_input.is_valid_confirmation() {
            return None;
        }

        let target_key = session.trigger.target_key();
        let permit = ExecutionPermit {
            ticket_id,
            target_key: target_key.clone(),
            kernel_sandbox_enforced: true,
            blocklist_enforced: true,
            granted_at: Instant::now(),
        };
        session.stage = FrictionStage::Unlocked;
        session.permit = Some(permit.clone());

        if remember_for_session {
            self.session_permits.lock().insert(target_key, permit.clone());
        }
        Some(permit)
    }

    /// Cancels/denies either Stage 1 or Stage 2 (Cancel is default in Stage 1).
    pub fn cancel(&self, ticket_id: u64) {
        let mut sessions = self.sessions.lock();
        if let Some(s) = sessions.get_mut(&ticket_id) {
            s.stage = FrictionStage::Denied;
            self.blocked_targets.lock().insert(s.trigger.target_key());
        }
    }

    /// Returns the current stage of `ticket_id`.
    #[must_use]
    pub fn stage_of(&self, ticket_id: u64) -> FrictionStage {
        self.sessions
            .lock()
            .get(&ticket_id)
            .map_or(FrictionStage::Denied, |s| s.stage)
    }

    /// Returns the issued [`ExecutionPermit`] if `ticket_id` completed Stage 1 & Stage 2.
    #[must_use]
    pub fn permit_for_ticket(&self, ticket_id: u64) -> Option<ExecutionPermit> {
        self.sessions
            .lock()
            .get(&ticket_id)
            .and_then(|s| s.permit.clone())
    }

    /// Age of a ticket in milliseconds (for UI diagnostics).
    #[must_use]
    pub fn ticket_age_ms(&self, ticket_id: u64) -> Option<u128> {
        self.sessions
            .lock()
            .get(&ticket_id)
            .map(|s| s.created_at.elapsed().as_millis())
    }
}

impl Default for FrictionGate {
    fn default() -> Self {
        Self::new()
    }
}
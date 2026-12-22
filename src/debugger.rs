use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use mlua::{Lua, Table, Value, VmState};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};

use crate::{error::BerylliumError, ghost_run::GhostVal};

const MAX_REMOTE_SPY_RECORDS: usize = 512;
const MAX_INSPECT_DEPTH: usize = 4;
const MAX_INSPECT_CHILDREN: usize = 64;

/// Execution stepping mode for [`DebuggerController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebugRunState {
    Running,
    Paused,
    StepInto,
    StepOver,
    StepOut,
    Stopped,
}

/// Action sent from the UI or Studio bridge when paused at a breakpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebugAction {
    Continue,
    Pause,
    StepInto,
    StepOver,
    StepOut,
    Abort,
}

/// Source-line breakpoint registered in [`DebuggerController`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breakpoint {
    pub id: u64,
    pub source_hint: String,
    pub line: usize,
    pub enabled: bool,
    pub hit_count: u64,
}

/// Single stack frame captured when execution pauses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallFrameInfo {
    pub level: usize,
    pub function_name: String,
    pub short_src: String,
    pub line: Option<usize>,
    pub what: String,
    pub num_params: u8,
    pub num_upvalues: u8,
    pub is_vararg: bool,
}

/// Collapsible tree node representing a variable, table, upvalue, or metatable entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugValueNode {
    pub name: String,
    pub type_name: String,
    pub value: GhostVal,
    pub is_metatable: bool,
    pub children: Vec<DebugValueNode>,
}

impl DebugValueNode {
    /// Recursively builds a collapsible inspection tree from an [`mlua::Value`].
    #[must_use]
    pub fn from_lua(name: impl Into<String>, val: &Value) -> Self {
        Self::from_lua_depth(name.into(), val, false, 0)
    }

    fn from_lua_depth(name: String, val: &Value, is_metatable: bool, depth: usize) -> Self {
        let mut children = Vec::new();
        if let Value::Table(tbl) = val
            && depth < MAX_INSPECT_DEPTH
        {
            for (idx, pair) in tbl.pairs::<Value, Value>().enumerate() {
                if idx >= MAX_INSPECT_CHILDREN {
                    break;
                }
                if let Ok((k, v)) = pair {
                    let key_label = match k {
                        Value::String(s) => s.to_string_lossy(),
                        Value::Integer(i) => i.to_string(),
                        Value::Number(n) => n.to_string(),
                        Value::Boolean(b) => b.to_string(),
                        other => format!("<{}>", other.type_name()),
                    };
                    children.push(Self::from_lua_depth(key_label, &v, false, depth + 1));
                }
            }
            if let Some(mt) = tbl.metatable() {
                children.push(Self::from_lua_depth(
                    "__metatable".to_owned(),
                    &Value::Table(mt),
                    true,
                    depth + 1,
                ));
            }
        }

        Self {
            name,
            type_name: val.type_name().to_owned(),
            value: GhostVal::from_lua(val),
            is_metatable,
            children,
        }
    }
}

/// Live variable edit queued by the UI while paused at a breakpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingVarEdit {
    pub scope: String,
    pub key: String,
    pub new_value: GhostVal,
}

/// Full paused debugger snapshot (also serializable over `BE_CH_DEBUGGER`, `channel = 3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerSnapshot {
    pub state: DebugRunState,
    pub active_line: Option<usize>,
    pub call_stack: Vec<CallFrameInfo>,
    pub getgenv_tree: Vec<DebugValueNode>,
    pub globals_tree: Vec<DebugValueNode>,
    pub locals_tree: Vec<DebugValueNode>,
}

impl DebuggerSnapshot {
    /// Serializes snapshot bytes for `BE_CH_DEBUGGER` (`channel = 3`).
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if serialization fails.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, BerylliumError> {
        serde_json::to_vec(self)
            .map_err(|e| BerylliumError::Sandbox(format!("debugger snapshot encode failed: {e}")))
    }

    /// Parses a [`DebuggerSnapshot`] sent by `studio-bridge`.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if deserialization fails.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BerylliumError> {
        serde_json::from_slice(bytes)
            .map_err(|e| BerylliumError::Sandbox(format!("debugger snapshot decode failed: {e}")))
    }
}

/// Wire command sent to Studio bridge on `BE_CH_DEBUGGER` (`channel = 3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DebuggerWireCmd {
    SetBreakpoint { source_hint: String, line: usize },
    RemoveBreakpoint { line: usize },
    Action(DebugAction),
    EditVar(PendingVarEdit),
}

impl DebuggerWireCmd {
    /// Serializes a debugger command to JSON bytes.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if serialization fails.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, BerylliumError> {
        serde_json::to_vec(self)
            .map_err(|e| BerylliumError::Sandbox(format!("debugger cmd encode failed: {e}")))
    }
}

struct PauseCoord {
    state: DebugRunState,
    step_target_depth: usize,
    last_line_seen: Option<usize>,
    abort_requested: bool,
    pending_edits: Vec<PendingVarEdit>,
    latest_snapshot: Option<DebuggerSnapshot>,
}

/// Coordinates breakpoints, stepping, pause/resume, and live variable edits.
pub struct DebuggerController {
    next_bp_id: AtomicU64,
    breakpoints: Mutex<BTreeMap<usize, Breakpoint>>,
    coord: Mutex<PauseCoord>,
    wake_cv: Condvar,
}

impl DebuggerController {
    /// Creates a new [`DebuggerController`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_bp_id: AtomicU64::new(1),
            breakpoints: Mutex::new(BTreeMap::new()),
            coord: Mutex::new(PauseCoord {
                state: DebugRunState::Stopped,
                step_target_depth: 0,
                last_line_seen: None,
                abort_requested: false,
                pending_edits: Vec::new(),
                latest_snapshot: None,
            }),
            wake_cv: Condvar::new(),
        }
    }

    /// Adds or toggles a breakpoint on `line`.
    pub fn toggle_breakpoint(&self, source_hint: &str, line: usize) -> bool {
        let mut bps = self.breakpoints.lock();
        if bps.remove(&line).is_some() {
            return false;
        }
        let id = self.next_bp_id.fetch_add(1, Ordering::Relaxed);
        bps.insert(
            line,
            Breakpoint {
                id,
                source_hint: source_hint.to_owned(),
                line,
                enabled: true,
                hit_count: 0,
            },
        );
        true
    }

    /// Sets explicit enabled state on a breakpoint.
    pub fn set_breakpoint(&self, source_hint: &str, line: usize, enabled: bool) {
        let mut bps = self.breakpoints.lock();
        if let Some(bp) = bps.get_mut(&line) {
            bp.enabled = enabled;
        } else {
            let id = self.next_bp_id.fetch_add(1, Ordering::Relaxed);
            bps.insert(
                line,
                Breakpoint {
                    id,
                    source_hint: source_hint.to_owned(),
                    line,
                    enabled,
                    hit_count: 0,
                },
            );
        }
    }

    /// Returns a snapshot of all registered breakpoints.
    #[must_use]
    pub fn breakpoints(&self) -> Vec<Breakpoint> {
        self.breakpoints.lock().values().cloned().collect()
    }

    /// Dispatches a control action (`Continue`, `StepInto`, `StepOver`, `StepOut`, `Pause`, `Abort`).
    pub fn send_action(&self, action: DebugAction) {
        let mut guard = self.coord.lock();
        let current_depth = guard
            .latest_snapshot
            .as_ref()
            .map_or(1, |s| s.call_stack.len());
        match action {
            DebugAction::Continue => {
                guard.state = DebugRunState::Running;
            }
            DebugAction::Pause => {
                guard.state = DebugRunState::Paused;
            }
            DebugAction::StepInto => {
                guard.state = DebugRunState::StepInto;
            }
            DebugAction::StepOver => {
                guard.step_target_depth = current_depth;
                guard.state = DebugRunState::StepOver;
            }
            DebugAction::StepOut => {
                guard.step_target_depth = current_depth.saturating_sub(1);
                guard.state = DebugRunState::StepOut;
            }
            DebugAction::Abort => {
                guard.abort_requested = true;
                guard.state = DebugRunState::Stopped;
            }
        }
        self.wake_cv.notify_all();
    }

    /// Queues a live mid-execution variable edit to be applied when execution resumes.
    pub fn queue_var_edit(&self, scope: &str, key: &str, new_value: GhostVal) {
        self.coord.lock().pending_edits.push(PendingVarEdit {
            scope: scope.to_owned(),
            key: key.to_owned(),
            new_value,
        });
    }

    /// Returns the latest paused/running [`DebuggerSnapshot`].
    #[must_use]
    pub fn latest_snapshot(&self) -> Option<DebuggerSnapshot> {
        self.coord.lock().latest_snapshot.clone()
    }

    /// Updates the snapshot from an external Studio bridge frame (`BE_CH_DEBUGGER`).
    pub fn ingest_remote_snapshot(&self, snap: DebuggerSnapshot) {
        let mut guard = self.coord.lock();
        guard.state = snap.state;
        guard.latest_snapshot = Some(snap);
    }

    /// Current debugger run state.
    #[must_use]
    pub fn run_state(&self) -> DebugRunState {
        self.coord.lock().state
    }
}

impl Default for DebuggerController {
    fn default() -> Self {
        Self::new()
    }
}

/// Executes `source` inside a sandboxed `mlua` Luau VM with live breakpoint & step interruption.
///
/// # Errors
/// Returns [`BerylliumError::Sandbox`] if execution or VM setup fails.
pub fn debug_run_luau(
    source: &str,
    chunk_name: &str,
    controller: &Arc<DebuggerController>,
    remote_spy: &Arc<RemoteSpyLog>,
    timeout: Duration,
) -> Result<(), BerylliumError> {
    let lua = Lua::new();
    lua.set_memory_limit(64 * 1024 * 1024)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    lua.sandbox(true)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    let getgenv_tbl = lua
        .create_table()
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    let genv_fn_tbl = getgenv_tbl.clone();
    let getgenv_fn = lua
        .create_function(move |_, ()| Ok(genv_fn_tbl.clone()))
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    lua.globals()
        .set("getgenv", getgenv_fn)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    install_remote_spy_hook(&lua, remote_spy)?;

    {
        let mut guard = controller.coord.lock();
        guard.state = DebugRunState::Running;
        guard.last_line_seen = None;
        guard.abort_requested = false;
        guard.latest_snapshot = None;
    }

    let ctrl_cb = Arc::clone(controller);
    let genv_cb = getgenv_tbl.clone();
    let timed_out = Arc::new(AtomicBool::new(false));
    let timed_out_cb = Arc::clone(&timed_out);
    let started = Instant::now();

    lua.set_interrupt(move |vm| {
        if started.elapsed() >= timeout {
            timed_out_cb.store(true, Ordering::Release);
            return Err(mlua::Error::RuntimeError(
                "Debugger sandbox timeout exceeded".to_owned(),
            ));
        }

        let current_line = vm.inspect_stack(0, |dbg| dbg.current_line()).flatten();
        let stack = capture_call_stack(vm);
        let depth = stack.len();

        let should_pause = {
            let mut coord = ctrl_cb.coord.lock();
            if coord.abort_requested {
                return Err(mlua::Error::RuntimeError("Debug session aborted".to_owned()));
            }
            apply_pending_edits(vm, &genv_cb, &mut coord.pending_edits);

            let line_changed = current_line.is_some() && current_line != coord.last_line_seen;
            if current_line.is_some() {
                coord.last_line_seen = current_line;
            }

            let bp_hit = if line_changed && let Some(ln) = current_line {
                let mut bps = ctrl_cb.breakpoints.lock();
                if let Some(bp) = bps.get_mut(&ln)
                    && bp.enabled
                {
                    bp.hit_count = bp.hit_count.saturating_add(1);
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let step_hit = match coord.state {
                DebugRunState::Paused => true,
                DebugRunState::StepInto => line_changed,
                DebugRunState::StepOver => line_changed && depth <= coord.step_target_depth,
                DebugRunState::StepOut => line_changed && depth <= coord.step_target_depth,
                DebugRunState::Running | DebugRunState::Stopped => false,
            };

            bp_hit || step_hit
        };

        if should_pause {
            let snap = DebuggerSnapshot {
                state: DebugRunState::Paused,
                active_line: current_line,
                call_stack: stack,
                getgenv_tree: capture_table_nodes(&genv_cb),
                globals_tree: capture_table_nodes(&vm.globals()),
                locals_tree: Vec::new(),
            };

            let mut coord = ctrl_cb.coord.lock();
            coord.state = DebugRunState::Paused;
            coord.latest_snapshot = Some(snap);

            while coord.state == DebugRunState::Paused && !coord.abort_requested {
                ctrl_cb.wake_cv.wait_for(&mut coord, Duration::from_millis(50));
                apply_pending_edits(vm, &genv_cb, &mut coord.pending_edits);
            }
            if coord.abort_requested {
                return Err(mlua::Error::RuntimeError("Debug session aborted".to_owned()));
            }
        }

        Ok(VmState::Continue)
    });

    let res = lua.load(source).set_name(chunk_name).exec();
    lua.remove_interrupt();
    controller.coord.lock().state = DebugRunState::Stopped;

    res.map_err(|e| BerylliumError::Sandbox(e.to_string()))
}

fn capture_call_stack(lua: &Lua) -> Vec<CallFrameInfo> {
    let mut stack = Vec::new();
    for level in 0..32 {
        let frame_opt = lua.inspect_stack(level, |dbg| {
            let names = dbg.names();
            let src = dbg.source();
            let stk = dbg.stack();
            CallFrameInfo {
                level,
                function_name: names
                    .name
                    .map_or_else(|| "<anonymous>".to_owned(), |c| c.into_owned()),
                short_src: src
                    .short_src
                    .map_or_else(|| "?".to_owned(), |c| c.into_owned()),
                line: dbg.current_line(),
                what: src.what.to_owned(),
                num_params: stk.num_params,
                num_upvalues: stk.num_upvalues,
                is_vararg: stk.is_vararg,
            }
        });
        match frame_opt {
            Some(frame) => stack.push(frame),
            None => break,
        }
    }
    stack
}

fn capture_table_nodes(table: &Table) -> Vec<DebugValueNode> {
    let mut out = Vec::new();
    for (idx, pair) in table.pairs::<Value, Value>().enumerate() {
        if idx >= MAX_INSPECT_CHILDREN {
            break;
        }
        if let Ok((k, v)) = pair {
            let name = match k {
                Value::String(s) => s.to_string_lossy(),
                Value::Integer(i) => i.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Boolean(b) => b.to_string(),
                other => format!("<{}>", other.type_name()),
            };
            out.push(DebugValueNode::from_lua(name, &v));
        }
    }
    out
}

fn apply_pending_edits(lua: &Lua, genv: &Table, edits: &mut Vec<PendingVarEdit>) {
    if edits.is_empty() {
        return;
    }
    for edit in edits.drain(..) {
        if let Ok(lua_val) = ghost_val_to_lua(lua, &edit.new_value) {
            if edit.scope == "getgenv" {
                let _ = genv.set(edit.key, lua_val);
            } else {
                let _ = lua.globals().set(edit.key, lua_val);
            }
        }
    }
}

fn ghost_val_to_lua(lua: &Lua, val: &GhostVal) -> mlua::Result<Value> {
    match val {
        GhostVal::Nil => Ok(Value::Nil),
        GhostVal::Bool(b) => Ok(Value::Boolean(*b)),
        GhostVal::Int(i) => Ok(Value::Integer(*i)),
        GhostVal::Number(n) => Ok(Value::Number(*n)),
        GhostVal::String(s) => Ok(Value::String(lua.create_string(s)?)),
        GhostVal::Table(map) => {
            let tbl = lua.create_table()?;
            for (k, v) in map {
                tbl.set(k.as_str(), ghost_val_to_lua(lua, v)?)?;
            }
            Ok(Value::Table(tbl))
        }
        GhostVal::Opaque(_) => Ok(Value::Nil),
    }
}

// ============================================================================
// Network & RemoteEvent Traffic Profiler ("Remote Spy 2.0")
// ============================================================================

/// Remote invocation method profiled by Remote Spy 2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteCallKind {
    FireServer,
    InvokeServer,
    FireClient,
    OnClientEvent,
}

impl RemoteCallKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FireServer => "FireServer",
            Self::InvokeServer => "InvokeServer",
            Self::FireClient => "FireClient",
            Self::OnClientEvent => "OnClientEvent",
        }
    }
}

/// Captured RemoteEvent / RemoteFunction call with stack trace and arguments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCallRecord {
    pub seq: u64,
    pub elapsed_ms: u64,
    pub remote_path: String,
    pub kind: RemoteCallKind,
    pub args: Vec<GhostVal>,
    pub call_stack: Vec<String>,
    pub blocked: bool,
}

impl RemoteCallRecord {
    /// Serializes the record to JSON bytes for `BE_CH_REMOTE_SPY` (`channel = 4`) or Replay.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if serialization fails.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, BerylliumError> {
        serde_json::to_vec(self)
            .map_err(|e| BerylliumError::Sandbox(format!("remote spy encode failed: {e}")))
    }

    /// Parses a [`RemoteCallRecord`] received from `studio-bridge`.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if deserialization fails.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BerylliumError> {
        serde_json::from_slice(bytes)
            .map_err(|e| BerylliumError::Sandbox(format!("remote spy decode failed: {e}")))
    }

    /// Generates an editable Luau snippet to replay/resend this remote call.
    #[must_use]
    pub fn to_replay_luau(&self) -> String {
        let mut args_src = Vec::with_capacity(self.args.len());
        for a in &self.args {
            args_src.push(ghost_val_to_luau_literal(a));
        }
        format!(
            "-- Replay Remote Spy #{}\nlocal remote = {}\nremote:{}({})",
            self.seq,
            self.remote_path,
            self.kind.label(),
            args_src.join(", ")
        )
    }
}

/// Searchable bounded profiler for `FireServer` / `InvokeServer` traffic.
pub struct RemoteSpyLog {
    started: Instant,
    next_seq: AtomicU64,
    records: Mutex<VecDeque<RemoteCallRecord>>,
}

impl RemoteSpyLog {
    /// Creates a new [`RemoteSpyLog`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            next_seq: AtomicU64::new(1),
            records: Mutex::new(VecDeque::with_capacity(MAX_REMOTE_SPY_RECORDS)),
        }
    }

    /// Appends a captured remote invocation.
    pub fn record(
        &self,
        remote_path: impl Into<String>,
        kind: RemoteCallKind,
        args: Vec<GhostVal>,
        call_stack: Vec<String>,
        blocked: bool,
    ) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let entry = RemoteCallRecord {
            seq,
            elapsed_ms,
            remote_path: remote_path.into(),
            kind,
            args,
            call_stack,
            blocked,
        };
        let mut guard = self.records.lock();
        if guard.len() >= MAX_REMOTE_SPY_RECORDS {
            guard.pop_front();
        }
        guard.push_back(entry);
        seq
    }

    /// Ingests a remote record received from `studio-bridge` (`BE_CH_REMOTE_SPY`).
    pub fn ingest_remote(&self, rec: RemoteCallRecord) {
        let mut guard = self.records.lock();
        if guard.len() >= MAX_REMOTE_SPY_RECORDS {
            guard.pop_front();
        }
        guard.push_back(rec);
    }

    /// Searches captured remote calls by case-insensitive path or method substring.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<RemoteCallRecord> {
        let q = query.trim().to_ascii_lowercase();
        let guard = self.records.lock();
        if q.is_empty() {
            return guard.iter().cloned().collect();
        }
        guard
            .iter()
            .filter(|r| {
                r.remote_path.to_ascii_lowercase().contains(&q)
                    || r.kind.label().to_ascii_lowercase().contains(&q)
            })
            .cloned()
            .collect()
    }

    /// Clears captured traffic.
    pub fn clear(&self) {
        self.records.lock().clear();
    }
}

impl Default for RemoteSpyLog {
    fn default() -> Self {
        Self::new()
    }
}

fn install_remote_spy_hook(lua: &Lua, spy: &Arc<RemoteSpyLog>) -> Result<(), BerylliumError> {
    let spy_fire = Arc::clone(spy);
    let spy_invoke = Arc::clone(spy);

    let tbl = lua
        .create_table()
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    let fire_fn = lua
        .create_function(move |vm, (path, args): (String, mlua::Variadic<Value>)| {
            let captured: Vec<GhostVal> = args.iter().map(GhostVal::from_lua).collect();
            let stack = capture_call_stack(vm)
                .into_iter()
                .map(|f| format!("{}:{} ({})", f.short_src, f.line.unwrap_or(0), f.function_name))
                .collect();
            let seq = spy_fire.record(path, RemoteCallKind::FireServer, captured, stack, false);
            Ok(seq)
        })
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    let invoke_fn = lua
        .create_function(move |vm, (path, args): (String, mlua::Variadic<Value>)| {
            let captured: Vec<GhostVal> = args.iter().map(GhostVal::from_lua).collect();
            let stack = capture_call_stack(vm)
                .into_iter()
                .map(|f| format!("{}:{} ({})", f.short_src, f.line.unwrap_or(0), f.function_name))
                .collect();
            let seq =
                spy_invoke.record(path, RemoteCallKind::InvokeServer, captured, stack, false);
            Ok(seq)
        })
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    tbl.set("FireServer", fire_fn)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    tbl.set("InvokeServer", invoke_fn)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    lua.globals()
        .set("__beryllium_remote_spy", tbl)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    Ok(())
}

fn ghost_val_to_luau_literal(val: &GhostVal) -> String {
    match val {
        GhostVal::Nil => "nil".to_owned(),
        GhostVal::Bool(b) => b.to_string(),
        GhostVal::Int(i) => i.to_string(),
        GhostVal::Number(n) => format!("{n}"),
        GhostVal::String(s) => format!("{s:?}"),
        GhostVal::Table(map) => {
            let items: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("[{k:?}] = {}", ghost_val_to_luau_literal(v)))
                .collect();
            format!("{{ {} }}", items.join(", "))
        }
        GhostVal::Opaque(ty) => format!("nil --[[ {ty} ]]"),
    }
}
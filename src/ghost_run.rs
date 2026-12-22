use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use mlua::{Lua, Table, Value, VmState};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::BerylliumError;

const MAX_TIMELINE_FRAMES: usize = 128;
const MAX_TABLE_DEPTH: usize = 4;
const MAX_TABLE_ENTRIES: usize = 64;
const SANDBOX_MEM_LIMIT_BYTES: usize = 64 * 1024 * 1024;

/// Serializable representation of a Luau / DataModel property value for snapshots and diffs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GhostVal {
    Nil,
    Bool(bool),
    Int(i64),
    Number(f64),
    String(String),
    Table(BTreeMap<String, GhostVal>),
    Opaque(String),
}

impl GhostVal {
    /// Captures an `mlua::Value` safely with bounded recursion depth.
    #[must_use]
    pub fn from_lua(val: &Value) -> Self {
        Self::from_lua_depth(val, 0)
    }

    fn from_lua_depth(val: &Value, depth: usize) -> Self {
        match val {
            Value::Nil => Self::Nil,
            Value::Boolean(b) => Self::Bool(*b),
            Value::Integer(i) => Self::Int(*i),
            Value::Number(n) => Self::Number(*n),
            Value::String(s) => Self::String(s.to_string_lossy()),
            Value::Table(t) => {
                if depth >= MAX_TABLE_DEPTH {
                    return Self::Opaque("table<max-depth>".to_owned());
                }
                Self::Table(capture_table(t, depth + 1))
            }
            other => Self::Opaque(other.type_name().to_owned()),
        }
    }

    /// Formats a concise display string for UI diff drawers and scrubbers.
    #[must_use]
    pub fn display_short(&self) -> String {
        match self {
            Self::Nil => "nil".to_owned(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Number(n) => format!("{n:.4}"),
            Self::String(s) => format!("{s:?}"),
            Self::Table(map) => format!("table({} keys)", map.len()),
            Self::Opaque(ty) => format!("<{ty}>"),
        }
    }
}

fn capture_table(table: &Table, depth: usize) -> BTreeMap<String, GhostVal> {
    let mut out = BTreeMap::new();
    for (idx, pair) in table.pairs::<Value, Value>().enumerate() {
        if idx >= MAX_TABLE_ENTRIES {
            break;
        }
        if let Ok((k, v)) = pair {
            let key_str = match k {
                Value::String(s) => s.to_string_lossy(),
                Value::Integer(i) => i.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Boolean(b) => b.to_string(),
                other => format!("<{}>", other.type_name()),
            };
            out.insert(key_str, GhostVal::from_lua_depth(&v, depth));
        }
    }
    out
}

/// Snapshot of a single mocked or Studio-mirrored `Instance` in the DataModel hierarchy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GhostInstance {
    pub id: u64,
    pub class_name: String,
    pub name: String,
    pub parent_id: Option<u64>,
    pub properties: BTreeMap<String, GhostVal>,
}

/// Record of an active `RunService` / event connection spawned during execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnedConnection {
    pub id: u64,
    pub signal_name: String,
    pub active: bool,
}

/// Record of a `RemoteEvent` / `RemoteFunction` invocation captured during Ghost-Run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GhostRemoteCall {
    pub seq: u64,
    pub remote_path: String,
    pub method: String,
    pub args: Vec<GhostVal>,
}

/// Point-in-time snapshot of the DataModel hierarchy, `getgenv()`, and connections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldSnapshot {
    pub instances: BTreeMap<u64, GhostInstance>,
    pub getgenv: BTreeMap<String, GhostVal>,
    pub connections: BTreeMap<u64, SpawnedConnection>,
}

/// Category of a [`DiffEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffKind {
    Instance,
    Parent,
    Property,
    GetGenv,
}

impl DiffKind {
    /// Short display tag for UI drawers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "Instance",
            Self::Parent => "Parent",
            Self::Property => "Property",
            Self::GetGenv => "getgenv",
        }
    }
}

/// Git-style diff entry produced by comparing two [`WorldSnapshot`] states.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DiffEntry {
    /// `+ Created` instance or `getgenv()` key.
    Created {
        kind: DiffKind,
        path: String,
        summary: String,
    },
    /// `~ Modified` property or `getgenv()` value.
    Modified {
        kind: DiffKind,
        path: String,
        before: String,
        after: String,
    },
    /// `- Deleted` instance or `getgenv()` key.
    Deleted {
        kind: DiffKind,
        path: String,
        previous: String,
    },
}

/// Complete Ghost-Run state diff ready for UI rendering or wire transport (`BE_CH_GHOST_DIFF`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostDiff {
    pub entries: Vec<DiffEntry>,
    pub remote_calls: Vec<GhostRemoteCall>,
    pub spawned_connections: Vec<SpawnedConnection>,
    pub created_count: usize,
    pub modified_count: usize,
    pub deleted_count: usize,
}

impl GhostDiff {
    /// Serializes the diff to compact JSON bytes for `BE_CH_GHOST_DIFF` (`channel = 5`).
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if serialization fails.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, BerylliumError> {
        serde_json::to_vec(self)
            .map_err(|e| BerylliumError::Sandbox(format!("ghost diff encode failed: {e}")))
    }

    /// Parses a [`GhostDiff`] received from `BE_CH_GHOST_DIFF`.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if deserialization fails.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BerylliumError> {
        serde_json::from_slice(bytes)
            .map_err(|e| BerylliumError::Sandbox(format!("ghost diff decode failed: {e}")))
    }
}

/// Stateful Ghost-Run workspace supporting preflight snapshots, diffs, and 1-click instant revert.
pub struct GhostWorld {
    next_id: AtomicU64,
    next_remote_seq: AtomicU64,
    world_rev: AtomicU64,
    current: Mutex<WorldSnapshot>,
    baseline: Mutex<Option<WorldSnapshot>>,
    remote_calls: Mutex<Vec<GhostRemoteCall>>,
}

impl GhostWorld {
    /// Creates a new [`GhostWorld`] pre-populated with standard Roblox DataModel root services.
    #[must_use]
    pub fn new() -> Self {
        let mut instances = BTreeMap::new();
        for (id, class_name) in [
            (1_u64, "DataModel"),
            (2, "Workspace"),
            (3, "Players"),
            (4, "ReplicatedStorage"),
            (5, "ServerScriptService"),
            (6, "RunService"),
            (7, "Lighting"),
        ] {
            let parent_id = if id == 1 { None } else { Some(1) };
            let mut properties = BTreeMap::new();
            properties.insert("Name".to_owned(), GhostVal::String(class_name.to_owned()));
            instances.insert(
                id,
                GhostInstance {
                    id,
                    class_name: class_name.to_owned(),
                    name: class_name.to_owned(),
                    parent_id,
                    properties,
                },
            );
        }

        Self {
            next_id: AtomicU64::new(100),
            next_remote_seq: AtomicU64::new(1),
            world_rev: AtomicU64::new(1),
            current: Mutex::new(WorldSnapshot {
                instances,
                getgenv: BTreeMap::new(),
                connections: BTreeMap::new(),
            }),
            baseline: Mutex::new(None),
            remote_calls: Mutex::new(Vec::new()),
        }
    }

    /// Monotonically incremented revision counter for fast O(1) mutation checks.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.world_rev.load(Ordering::Acquire)
    }

    /// Captures the pre-execution baseline snapshot before running a script.
    pub fn begin_ghost_run(&self) -> WorldSnapshot {
        let snap = self.current.lock().clone();
        *self.baseline.lock() = Some(snap.clone());
        self.remote_calls.lock().clear();
        snap
    }

    /// Creates a new `Instance` inside the live Ghost-Run DataModel and returns its ID.
    pub fn spawn_instance(
        &self,
        class_name: &str,
        name: &str,
        parent_id: Option<u64>,
        mut properties: BTreeMap<String, GhostVal>,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        properties
            .entry("Name".to_owned())
            .or_insert_with(|| GhostVal::String(name.to_owned()));
        self.current.lock().instances.insert(
            id,
            GhostInstance {
                id,
                class_name: class_name.to_owned(),
                name: name.to_owned(),
                parent_id,
                properties,
            },
        );
        self.world_rev.fetch_add(1, Ordering::Release);
        id
    }

    /// Mutates or adds a property on an existing instance.
    pub fn set_instance_property(&self, instance_id: u64, key: &str, val: GhostVal) -> bool {
        let mut guard = self.current.lock();
        if let Some(inst) = guard.instances.get_mut(&instance_id) {
            if key == "Name"
                && let GhostVal::String(ref s) = val
            {
                inst.name.clone_from(s);
            }
            inst.properties.insert(key.to_owned(), val);
            self.world_rev.fetch_add(1, Ordering::Release);
            return true;
        }
        false
    }

    /// Destroys an instance (and recursively any children parented to it).
    pub fn destroy_instance(&self, instance_id: u64) -> usize {
        let mut guard = self.current.lock();
        let mut to_remove = vec![instance_id];
        let mut idx = 0_usize;
        while idx < to_remove.len() {
            let pid = to_remove[idx];
            idx += 1;
            for (&cid, inst) in &guard.instances {
                if inst.parent_id == Some(pid) && !to_remove.contains(&cid) {
                    to_remove.push(cid);
                }
            }
        }
        let mut removed = 0_usize;
        for id in to_remove {
            if guard.instances.remove(&id).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.world_rev.fetch_add(1, Ordering::Release);
        }
        removed
    }

    /// Sets or removes a `getgenv()` entry (only increments revision if value actually changed).
    pub fn set_genv(&self, key: &str, val: GhostVal) {
        let mut guard = self.current.lock();
        let changed = if val == GhostVal::Nil {
            guard.getgenv.remove(key).is_some()
        } else if guard.getgenv.get(key) == Some(&val) {
            false
        } else {
            guard.getgenv.insert(key.to_owned(), val);
            true
        };
        if changed {
            self.world_rev.fetch_add(1, Ordering::Release);
        }
    }

    /// Registers a `RunService` / signal connection spawned by the script.
    pub fn register_connection(&self, signal_name: &str) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.current.lock().connections.insert(
            id,
            SpawnedConnection {
                id,
                signal_name: signal_name.to_owned(),
                active: true,
            },
        );
        self.world_rev.fetch_add(1, Ordering::Release);
        id
    }

    /// Disconnects a previously registered connection.
    pub fn disconnect_connection(&self, conn_id: u64) -> bool {
        let mut guard = self.current.lock();
        if let Some(conn) = guard.connections.get_mut(&conn_id) {
            conn.active = false;
            self.world_rev.fetch_add(1, Ordering::Release);
            return true;
        }
        false
    }

    /// Records a `FireServer` / `InvokeServer` remote call for the Ghost-Run diff drawer.
    pub fn record_remote_call(&self, remote_path: &str, method: &str, args: Vec<GhostVal>) {
        let seq = self.next_remote_seq.fetch_add(1, Ordering::Relaxed);
        self.remote_calls.lock().push(GhostRemoteCall {
            seq,
            remote_path: remote_path.to_owned(),
            method: method.to_owned(),
            args,
        });
        self.world_rev.fetch_add(1, Ordering::Release);
    }

    /// Computes the Git-style [`GhostDiff`] comparing the current world against the last baseline.
    #[must_use]
    pub fn compute_diff(&self) -> GhostDiff {
        let current = self.current.lock().clone();
        let baseline = self
            .baseline
            .lock()
            .clone()
            .unwrap_or_else(|| current.clone());
        let remotes = self.remote_calls.lock().clone();
        diff_snapshots(&baseline, &current, remotes)
    }

    /// **One-Click Instant Revert:** disconnects spawned `RunService` loops, deletes created
    /// instances, restores deleted/modified instances, and resets `getgenv()` to baseline.
    pub fn revert_to_baseline(&self) -> Option<GhostDiff> {
        let baseline = self.baseline.lock().take()?;
        let current = self.current.lock().clone();
        let remotes = std::mem::take(&mut *self.remote_calls.lock());
        let diff = diff_snapshots(&baseline, &current, remotes);

        *self.current.lock() = baseline;
        self.world_rev.fetch_add(1, Ordering::Release);
        Some(diff)
    }

    /// Returns a snapshot of the current [`WorldSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> WorldSnapshot {
        self.current.lock().clone()
    }
}

impl Default for GhostWorld {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes a structured diff between `before` and `after` snapshots.
#[must_use]
pub fn diff_snapshots(
    before: &WorldSnapshot,
    after: &WorldSnapshot,
    remote_calls: Vec<GhostRemoteCall>,
) -> GhostDiff {
    let mut entries = Vec::new();
    let mut created_count = 0_usize;
    let mut modified_count = 0_usize;
    let mut deleted_count = 0_usize;

    let all_ids: BTreeSet<u64> = before
        .instances
        .keys()
        .chain(after.instances.keys())
        .copied()
        .collect();

    for id in all_ids {
        match (before.instances.get(&id), after.instances.get(&id)) {
            (None, Some(new_inst)) => {
                created_count += 1;
                entries.push(DiffEntry::Created {
                    kind: DiffKind::Instance,
                    path: format!("{} ({}) #{}", new_inst.name, new_inst.class_name, id),
                    summary: format!("{} prop(s)", new_inst.properties.len()),
                });
            }
            (Some(old_inst), None) => {
                deleted_count += 1;
                entries.push(DiffEntry::Deleted {
                    kind: DiffKind::Instance,
                    path: format!("{} ({}) #{}", old_inst.name, old_inst.class_name, id),
                    previous: format!("{} prop(s)", old_inst.properties.len()),
                });
            }
            (Some(old_inst), Some(new_inst)) => {
                if old_inst.parent_id != new_inst.parent_id {
                    modified_count += 1;
                    entries.push(DiffEntry::Modified {
                        kind: DiffKind::Parent,
                        path: format!("{}#{}", new_inst.name, id),
                        before: format!("{:?}", old_inst.parent_id),
                        after: format!("{:?}", new_inst.parent_id),
                    });
                }
                let prop_keys: BTreeSet<&str> = old_inst
                    .properties
                    .keys()
                    .chain(new_inst.properties.keys())
                    .map(String::as_str)
                    .collect();
                for k in prop_keys {
                    match (old_inst.properties.get(k), new_inst.properties.get(k)) {
                        (None, Some(v)) => {
                            created_count += 1;
                            entries.push(DiffEntry::Created {
                                kind: DiffKind::Property,
                                path: format!("{}.{k}", new_inst.name),
                                summary: v.display_short(),
                            });
                        }
                        (Some(v), None) => {
                            deleted_count += 1;
                            entries.push(DiffEntry::Deleted {
                                kind: DiffKind::Property,
                                path: format!("{}.{k}", old_inst.name),
                                previous: v.display_short(),
                            });
                        }
                        (Some(ov), Some(nv)) if ov != nv => {
                            modified_count += 1;
                            entries.push(DiffEntry::Modified {
                                kind: DiffKind::Property,
                                path: format!("{}.{k}", new_inst.name),
                                before: ov.display_short(),
                                after: nv.display_short(),
                            });
                        }
                        _ => {}
                    }
                }
            }
            (None, None) => {}
        }
    }

    let genv_keys: BTreeSet<&str> = before
        .getgenv
        .keys()
        .chain(after.getgenv.keys())
        .map(String::as_str)
        .collect();

    for key in genv_keys {
        match (before.getgenv.get(key), after.getgenv.get(key)) {
            (None, Some(v)) => {
                created_count += 1;
                entries.push(DiffEntry::Created {
                    kind: DiffKind::GetGenv,
                    path: format!("getgenv().{key}"),
                    summary: v.display_short(),
                });
            }
            (Some(v), None) => {
                deleted_count += 1;
                entries.push(DiffEntry::Deleted {
                    kind: DiffKind::GetGenv,
                    path: format!("getgenv().{key}"),
                    previous: v.display_short(),
                });
            }
            (Some(ov), Some(nv)) if ov != nv => {
                modified_count += 1;
                entries.push(DiffEntry::Modified {
                    kind: DiffKind::GetGenv,
                    path: format!("getgenv().{key}"),
                    before: ov.display_short(),
                    after: nv.display_short(),
                });
            }
            _ => {}
        }
    }

    let spawned_connections: Vec<SpawnedConnection> = after
        .connections
        .iter()
        .filter(|(id, _)| !before.connections.contains_key(id))
        .map(|(_, conn)| conn.clone())
        .collect();

    GhostDiff {
        entries,
        remote_calls,
        spawned_connections,
        created_count,
        modified_count,
        deleted_count,
    }
}

// ============================================================================
// Time-Travel Execution Scrubber (Sandbox Mode)
// ============================================================================

/// Single captured safepoint along a Luau script's execution timeline.
#[derive(Debug, Clone)]
pub struct TimelineFrame {
    pub step: usize,
    pub line: Option<usize>,
    pub elapsed_micros: u64,
    pub globals_snapshot: BTreeMap<String, GhostVal>,
    pub world_snapshot: WorldSnapshot,
    pub changed_keys: Vec<String>,
}

/// Interactive timeline recorded during sandbox execution for backward/forward scrubbing.
#[derive(Debug, Clone)]
pub struct TimeTravelTimeline {
    frames: Vec<TimelineFrame>,
    cursor: usize,
    pub exec_error: Option<String>,
    pub final_diff: GhostDiff,
}

impl TimeTravelTimeline {
    /// Total number of recorded execution snapshots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns `true` if no snapshots were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Current scrubber index.
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Returns the currently selected [`TimelineFrame`].
    #[must_use]
    pub fn current_frame(&self) -> Option<&TimelineFrame> {
        self.frames.get(self.cursor)
    }

    /// Returns all recorded frames.
    #[must_use]
    pub fn frames(&self) -> &[TimelineFrame] {
        &self.frames
    }

    /// Scrubs directly to `step_idx` (clamped to valid range).
    pub fn scrub_to(&mut self, step_idx: usize) -> Option<&TimelineFrame> {
        if self.frames.is_empty() {
            return None;
        }
        self.cursor = step_idx.min(self.frames.len() - 1);
        self.frames.get(self.cursor)
    }

    /// Steps one frame backward in execution history.
    pub fn step_back(&mut self) -> Option<&TimelineFrame> {
        self.cursor = self.cursor.saturating_sub(1);
        self.current_frame()
    }

    /// Steps one frame forward in execution history.
    pub fn step_forward(&mut self) -> Option<&TimelineFrame> {
        if !self.frames.is_empty() && self.cursor + 1 < self.frames.len() {
            self.cursor += 1;
        }
        self.current_frame()
    }
}

/// Executes `source` in a fresh sandboxed `mlua` Luau VM, recording up to `128` time-travel
/// snapshots and producing a [`TimeTravelTimeline`] + [`GhostDiff`].
///
/// # Errors
/// Returns [`BerylliumError::Sandbox`] if the Luau VM fails to initialize.
pub fn run_with_time_travel(
    source: &str,
    world: &Arc<GhostWorld>,
    timeout: Duration,
) -> Result<TimeTravelTimeline, BerylliumError> {
    let lua = Lua::new();
    lua.set_memory_limit(SANDBOX_MEM_LIMIT_BYTES)
        .map_err(|e| BerylliumError::Sandbox(format!("failed to set VM memory limit: {e}")))?;
    lua.sandbox(true)
        .map_err(|e| BerylliumError::Sandbox(format!("failed to enable Luau sandbox: {e}")))?;

    let baseline = world.begin_ghost_run();
    let getgenv_tbl = install_ghost_sandbox_globals(&lua, world)?;

    let frames = Arc::new(Mutex::new(Vec::<TimelineFrame>::with_capacity(32)));
    let frames_cb = Arc::clone(&frames);
    let world_cb = Arc::clone(world);
    let genv_cb = getgenv_tbl.clone();
    let timed_out = Arc::new(AtomicBool::new(false));
    let timed_out_cb = Arc::clone(&timed_out);
    let last_world_rev = AtomicU64::new(0);
    let started = Instant::now();

    lua.set_interrupt(move |vm| {
        if started.elapsed() >= timeout {
            timed_out_cb.store(true, Ordering::Release);
            return Err(mlua::Error::RuntimeError(
                "Ghost-Run execution timeout exceeded".to_owned(),
            ));
        }

        sync_getgenv(&genv_cb, &world_cb);

        let mut guard = frames_cb.lock();
        if guard.len() < MAX_TIMELINE_FRAMES {
            let line = vm.inspect_stack(0, |dbg| dbg.current_line()).flatten();
            let globals_snapshot = capture_user_globals(vm, &genv_cb);
            let cur_rev = world_cb.revision();
            let world_changed = cur_rev != last_world_rev.load(Ordering::Relaxed);
            let changed_keys = match guard.last() {
                Some(prev) => diff_key_names(&prev.globals_snapshot, &globals_snapshot),
                None => globals_snapshot.keys().cloned().collect(),
            };

            if guard.is_empty() || world_changed || !changed_keys.is_empty() {
                last_world_rev.store(cur_rev, Ordering::Relaxed);
                let step = guard.len();
                let world_snapshot = if world_changed || guard.is_empty() {
                    world_cb.snapshot()
                } else if let Some(prev) = guard.last() {
                    prev.world_snapshot.clone()
                } else {
                    world_cb.snapshot()
                };
                guard.push(TimelineFrame {
                    step,
                    line,
                    elapsed_micros: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                    globals_snapshot,
                    world_snapshot,
                    changed_keys,
                });
            }
        }
        Ok(VmState::Continue)
    });

    let exec_res = lua.load(source).set_name("ghost_run.luau").exec();
    lua.remove_interrupt();

    sync_getgenv(&getgenv_tbl, world);

    let mut recorded = std::mem::take(&mut *frames.lock());
    let final_globals = capture_user_globals(&lua, &getgenv_tbl);
    let final_world = world.snapshot();
    let final_changed = recorded
        .last()
        .map_or_else(Vec::new, |prev| diff_key_names(&prev.globals_snapshot, &final_globals));
    if recorded.is_empty()
        || !final_changed.is_empty()
        || recorded.last().is_some_and(|p| p.world_snapshot != final_world)
    {
        let step = recorded.len();
        recorded.push(TimelineFrame {
            step,
            line: None,
            elapsed_micros: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            globals_snapshot: final_globals,
            world_snapshot: final_world,
            changed_keys: final_changed,
        });
    }

    let exec_error = exec_res.err().map(|e| e.to_string());
    let final_diff = world.compute_diff();
    let _ = baseline;
    let last_cursor = recorded.len().saturating_sub(1);

    Ok(TimeTravelTimeline {
        frames: recorded,
        cursor: last_cursor,
        exec_error,
        final_diff,
    })
}

fn install_ghost_sandbox_globals(lua: &Lua, world: &Arc<GhostWorld>) -> Result<Table, BerylliumError> {
    let getgenv_tbl = lua
        .create_table()
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    let genv_clone = getgenv_tbl.clone();
    let getgenv_fn = lua
        .create_function(move |_, ()| Ok(genv_clone.clone()))
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    lua.globals()
        .set("getgenv", getgenv_fn)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    let w_spawn = Arc::clone(world);
    let instance_tbl = lua
        .create_table()
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    let instance_new = lua
        .create_function(move |lua_ctx, (class_name,): (String,)| {
            let id = w_spawn.spawn_instance(&class_name, &class_name, Some(2), BTreeMap::new());
            let tbl = lua_ctx.create_table()?;
            tbl.set("__ghost_id", id)?;
            tbl.set("Name", class_name.clone())?;
            tbl.set("ClassName", class_name)?;
            Ok(tbl)
        })
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    instance_tbl
        .set("new", instance_new)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    lua.globals()
        .set("Instance", instance_tbl)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    // Minimal `game:GetService("RunService")` + `Heartbeat:Connect` mock for loop tracking
    let game_tbl = lua
        .create_table()
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    let w_conn = Arc::clone(world);
    let get_service = lua
        .create_function(move |lua_ctx, (_self, service_name): (Table, String)| {
            let svc = lua_ctx.create_table()?;
            svc.set("Name", service_name.clone())?;
            if service_name == "RunService" {
                for sig in ["Heartbeat", "RenderStepped", "Stepped"] {
                    let sig_tbl = lua_ctx.create_table()?;
                    let w_sig = Arc::clone(&w_conn);
                    let sig_name = format!("RunService.{sig}");
                    let connect_fn = lua_ctx.create_function(move |ctx, (_s, _cb): (Table, Value)| {
                        let cid = w_sig.register_connection(&sig_name);
                        let conn_tbl = ctx.create_table()?;
                        let w_disc = Arc::clone(&w_sig);
                        let disc_fn = ctx.create_function(move |_, (_c,): (Table,)| {
                            w_disc.disconnect_connection(cid);
                            Ok(())
                        })?;
                        conn_tbl.set("Disconnect", disc_fn)?;
                        Ok(conn_tbl)
                    })?;
                    sig_tbl.set("Connect", connect_fn)?;
                    svc.set(sig, sig_tbl)?;
                }
            }
            Ok(svc)
        })
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    game_tbl
        .set("GetService", get_service)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
    lua.globals()
        .set("game", game_tbl)
        .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

    Ok(getgenv_tbl)
}

fn sync_getgenv(genv: &Table, world: &GhostWorld) {
    for pair in genv.pairs::<Value, Value>().flatten() {
        if let Value::String(k) = pair.0 {
            world.set_genv(&k.to_string_lossy(), GhostVal::from_lua(&pair.1));
        }
    }
}

fn capture_user_globals(lua: &Lua, genv: &Table) -> BTreeMap<String, GhostVal> {
    let mut map = BTreeMap::new();
    for (idx, pair) in lua.globals().pairs::<Value, Value>().enumerate() {
        if idx >= MAX_TABLE_ENTRIES {
            break;
        }
        if let Ok((Value::String(k), v)) = pair {
            let name = k.to_string_lossy();
            if !matches!(
                name.as_str(),
                "_G" | "math"
                    | "string"
                    | "table"
                    | "bit32"
                    | "utf8"
                    | "buffer"
                    | "vector"
                    | "coroutine"
                    | "os"
                    | "debug"
                    | "Instance"
                    | "getgenv"
                    | "game"
            ) && !matches!(v, Value::Function(_))
            {
                map.insert(name, GhostVal::from_lua(&v));
            }
        }
    }
    for pair in genv.pairs::<Value, Value>().flatten() {
        if let Value::String(k) = pair.0 {
            map.insert(
                format!("getgenv.{}", k.to_string_lossy()),
                GhostVal::from_lua(&pair.1),
            );
        }
    }
    map
}

fn diff_key_names(
    prev: &BTreeMap<String, GhostVal>,
    next: &BTreeMap<String, GhostVal>,
) -> Vec<String> {
    let keys: BTreeSet<&str> = prev.keys().chain(next.keys()).map(String::as_str).collect();
    keys.into_iter()
        .filter(|k| prev.get(*k) != next.get(*k))
        .map(str::to_owned)
        .collect()
}
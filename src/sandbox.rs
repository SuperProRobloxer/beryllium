#![warn(clippy::pedantic)]

use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use mlua::{
    AnyUserData, BString, Function, Lua, MetaMethod, MultiValue, RegistryKey, Table, UserData,
    UserDataFields, UserDataMethods, Value, Variadic, VmState,
    chunk::{ChunkMode, Compiler},
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256, Sha384, Sha512};
use uuid::Uuid;

use crate::{
    compiler::TransportCodec,
    decompiler,
    error::BerylliumError,
    firewall::CapabilityFirewall,
    kernel_sandbox::{
        ChildProcessPolicy, KernelIsolationReport, KernelLayerStatus, NetworkPolicy, SandboxPolicy,
        SandboxedChild, apply_current_process_sandbox, probe_kernel_isolation, spawn_sandboxed,
    },
};

const SANDBOX_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCRIPT_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SANDBOX_LOG_LINES: usize = 4096;
const MAX_SANDBOX_INSTANCES: usize = 16_384;
const MAX_SANDBOX_SIGNALS: usize = 4096;
const MAX_CONNECTIONS_PER_SIGNAL: usize = 512;
const MAX_SANDBOX_HOOKS: usize = 2048;
const MAX_HIERARCHY_DEPTH: usize = 128;

#[derive(Debug, Clone)]
pub struct SuncCheck {
    pub category: String,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SuncReport {
    pub passed: usize,
    pub total: usize,
    pub score_pct: f32,
    pub elapsed_ms: u128,
    pub category_stats: Vec<(String, usize, usize)>,
    pub checks: Vec<SuncCheck>,
}

#[derive(Debug, Clone)]
pub struct SandboxExecResult {
    pub logs: Vec<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug)]
struct InnerInstance {
    id: usize,
    name: RwLock<String>,
    class_name: String,
    parent: RwLock<Option<Arc<InnerInstance>>>,
    children: RwLock<Vec<Arc<InnerInstance>>>,
    properties: RwLock<HashMap<String, String>>,
    hidden_props: RwLock<HashMap<String, String>>,
    scriptable_props: RwLock<HashMap<String, bool>>,
    source_code: RwLock<Option<String>>,
}

static NEXT_INSTANCE_ID: AtomicUsize = AtomicUsize::new(1);

impl InnerInstance {
    fn new(class_name: &str, name: &str) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            name: RwLock::new(name.to_owned()),
            class_name: class_name.to_owned(),
            parent: RwLock::new(None),
            children: RwLock::new(Vec::new()),
            properties: RwLock::new(HashMap::new()),
            hidden_props: RwLock::new(HashMap::new()),
            scriptable_props: RwLock::new(HashMap::new()),
            source_code: RwLock::new(None),
        })
    }

    fn is_same_or_descendant_of(candidate: &Arc<Self>, potential_ancestor: &Arc<Self>) -> bool {
        if Arc::ptr_eq(candidate, potential_ancestor) {
            return true;
        }
        let mut cur = candidate.parent.read().clone();
        let mut depth = 0usize;
        while let Some(p) = cur {
            if Arc::ptr_eq(&p, potential_ancestor) {
                return true;
            }
            depth += 1;
            if depth >= MAX_HIERARCHY_DEPTH {
                break;
            }
            cur = p.parent.read().clone();
        }
        false
    }

    fn add_child(parent: &Arc<Self>, child: &Arc<Self>) -> bool {
        // Reject self-parenting and ancestor cycles that leak `Arc` nodes and hang traversal.
        if Self::is_same_or_descendant_of(parent, child) {
            return false;
        }
        if let Some(old_parent) = child.parent.read().clone()
            && !Arc::ptr_eq(&old_parent, parent)
        {
            old_parent
                .children
                .write()
                .retain(|c| !Arc::ptr_eq(c, child));
        }
        *child.parent.write() = Some(Arc::clone(parent));
        let mut guard = parent.children.write();
        if !guard.iter().any(|c| Arc::ptr_eq(c, child)) {
            guard.push(Arc::clone(child));
        }
        true
    }
}

#[derive(Clone)]
struct MockInstance {
    inner: Arc<InnerInstance>,
    state: Arc<SandboxState>,
}

impl MockInstance {
    const fn new(inner: Arc<InnerInstance>, state: Arc<SandboxState>) -> Self {
        Self { inner, state }
    }
}

impl UserData for MockInstance {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            let hooked = this.state.instance_mt_key.read().as_ref().and_then(|rk| {
                let mt = lua.registry_value::<Table>(rk).ok()?;
                let Value::Function(idx_fn) = mt.raw_get::<Value>("__index").ok()? else {
                    return None;
                };
                if idx_fn.to_pointer().addr()
                    == this.state.default_index_ptr.load(Ordering::Relaxed)
                {
                    None
                } else {
                    Some(idx_fn)
                }
            });

            if let Some(idx_fn) = hooked {
                let ud = lua.create_userdata(this.clone())?;
                return idx_fn.call::<Value>((ud, key));
            }

            default_instance_index(lua, this, &key)
        });

        methods.add_meta_method(
            MetaMethod::NewIndex,
            |lua, this, (key, val): (Value, Value)| {
                let hooked = this.state.instance_mt_key.read().as_ref().and_then(|rk| {
                    let mt = lua.registry_value::<Table>(rk).ok()?;
                    let Value::Function(ni_fn) = mt.raw_get::<Value>("__newindex").ok()? else {
                        return None;
                    };
                    if ni_fn.to_pointer().addr()
                        == this.state.default_newindex_ptr.load(Ordering::Relaxed)
                    {
                        None
                    } else {
                        Some(ni_fn)
                    }
                });

                if let Some(ni_fn) = hooked {
                    let ud = lua.create_userdata(this.clone())?;
                    return ni_fn.call::<()>((ud, key, val));
                }

                default_instance_newindex(this, &key, &val);
                Ok(())
            },
        );

        methods.add_meta_method(MetaMethod::Eq, |_, this, other: AnyUserData| {
            if let Ok(rhs) = other.borrow::<Self>() {
                Ok(Arc::ptr_eq(&this.inner, &rhs.inner))
            } else {
                Ok(false)
            }
        });

        methods.add_meta_method(MetaMethod::ToString, |lua, this, ()| {
            let hooked = this.state.instance_mt_key.read().as_ref().and_then(|rk| {
                let mt = lua.registry_value::<Table>(rk).ok()?;
                let Value::Function(ts_fn) = mt.raw_get::<Value>("__tostring").ok()? else {
                    return None;
                };
                if ts_fn.to_pointer().addr()
                    == this.state.default_tostring_ptr.load(Ordering::Relaxed)
                {
                    None
                } else {
                    Some(ts_fn)
                }
            });

            if let Some(ts_fn) = hooked {
                let ud = lua.create_userdata(this.clone())?;
                return ts_fn.call::<String>(ud);
            }
            Ok(this.inner.name.read().clone())
        });
    }
}

fn static_method_name(name: &str) -> Option<&'static str> {
    match name {
        "GetService" => Some("GetService"),
        "FindFirstChild" => Some("FindFirstChild"),
        "FindFirstChildOfClass" => Some("FindFirstChildOfClass"),
        "FindFirstChildWhichIsA" => Some("FindFirstChildWhichIsA"),
        "WaitForChild" => Some("WaitForChild"),
        "GetChildren" => Some("GetChildren"),
        "GetDescendants" => Some("GetDescendants"),
        "IsA" => Some("IsA"),
        "IsDescendantOf" => Some("IsDescendantOf"),
        "Clone" => Some("Clone"),
        "Destroy" => Some("Destroy"),
        "ClearAllChildren" => Some("ClearAllChildren"),
        "GetPropertyChangedSignal" => Some("GetPropertyChangedSignal"),
        "HttpGet" => Some("HttpGet"),
        "FireServer" => Some("FireServer"),
        "InvokeServer" => Some("InvokeServer"),
        "PromptPurchase" => Some("PromptPurchase"),
        "PromptGamePassPurchase" => Some("PromptGamePassPurchase"),
        "PromptProductPurchase" => Some("PromptProductPurchase"),
        "GetClientId" => Some("GetClientId"),
        _ => None,
    }
}

fn default_instance_index(lua: &Lua, this: &MockInstance, key: &Value) -> mlua::Result<Value> {
    let key_str = match key {
        Value::String(s) => s.to_string_lossy(),
        _ => return Ok(Value::Nil),
    };

    match key_str.as_str() {
        "Name" => {
            return Ok(Value::String(
                lua.create_string(this.inner.name.read().as_str())?,
            ));
        }
        "ClassName" => return Ok(Value::String(lua.create_string(&this.inner.class_name)?)),
        "PlaceId" => return Ok(Value::Integer(1_818_181_818)),
        "GameId" => return Ok(Value::Integer(9_090_909_090)),
        "Parent" => {
            let parent = this.inner.parent.read().clone();
            return match parent {
                Some(p) => Ok(Value::UserData(
                    lua.create_userdata(MockInstance::new(p, Arc::clone(&this.state)))?,
                )),
                None => Ok(Value::Nil),
            };
        }
        "LocalPlayer" if this.inner.class_name == "Players" => {
            let existing = this
                .inner
                .children
                .read()
                .iter()
                .find(|c| c.class_name == "Player")
                .cloned();
            let lp = if let Some(p) = existing {
                p
            } else {
                let p = InnerInstance::new("Player", "LocalPlayer");
                let _ = InnerInstance::add_child(&this.inner, &p);
                let _ = this.state.track_instance(&p);
                p
            };
            return Ok(Value::UserData(lua.create_userdata(MockInstance::new(
                lp,
                Arc::clone(&this.state),
            ))?));
        }
        "Character" if this.inner.class_name == "Player" => {
            let ch = this
                .inner
                .children
                .read()
                .iter()
                .find(|c| *c.name.read() == "Character" || c.class_name == "Model")
                .cloned();
            if let Some(m) = ch {
                return Ok(Value::UserData(
                    lua.create_userdata(MockInstance::new(m, Arc::clone(&this.state)))?,
                ));
            }
        }
        "Changed" | "ChildAdded" | "RenderStepped" | "Heartbeat" | "Stepped" => {
            let sig = this.state.get_or_create_signal(this.inner.id, &key_str)?;
            return Ok(Value::UserData(lua.create_userdata(sig)?));
        }
        _ => {}
    }

    if let Some(method) = static_method_name(&key_str) {
        let st = Arc::clone(&this.state);
        let fn_val = lua.create_function(move |lua, mut args: MultiValue| {
            *st.namecall_method.write() = method.to_owned();

            let hooked_nc = st.instance_mt_key.read().as_ref().and_then(|rk| {
                let mt = lua.registry_value::<Table>(rk).ok()?;
                let Value::Function(nc_fn) = mt.raw_get::<Value>("__namecall").ok()? else {
                    return None;
                };
                if nc_fn.to_pointer().addr() == st.default_namecall_ptr.load(Ordering::Relaxed) {
                    None
                } else {
                    Some(nc_fn)
                }
            });

            if let Some(nc_fn) = hooked_nc {
                return nc_fn.call::<MultiValue>(args);
            }

            let Some(first) = args.pop_front() else {
                return Err(mlua::Error::RuntimeError(
                    "expected self instance".to_owned(),
                ));
            };
            let Value::UserData(ud) = first else {
                return Err(mlua::Error::RuntimeError(
                    "expected Instance self".to_owned(),
                ));
            };
            let inst = ud.borrow::<MockInstance>()?.clone();
            invoke_instance_method(lua, &inst, method, args)
        })?;
        return Ok(Value::Function(fn_val));
    }

    if let Some(prop_val) = this.inner.properties.read().get(&key_str).cloned() {
        return Ok(Value::String(lua.create_string(&prop_val)?));
    }

    let child = this
        .inner
        .children
        .read()
        .iter()
        .find(|c| *c.name.read() == key_str)
        .cloned();
    if let Some(c) = child {
        return Ok(Value::UserData(
            lua.create_userdata(MockInstance::new(c, Arc::clone(&this.state)))?,
        ));
    }

    Ok(Value::Nil)
}

fn default_instance_newindex(this: &MockInstance, key: &Value, val: &Value) {
    let Value::String(ks) = key else {
        return;
    };
    let key_str = ks.to_string_lossy();
    match key_str.as_str() {
        "Name" => {
            *this.inner.name.write() = format_lua_value(val);
        }
        "Parent" => {
            if let Value::UserData(ud) = val
                && let Ok(parent) = ud.borrow::<MockInstance>()
            {
                let _ = InnerInstance::add_child(&parent.inner, &this.inner);
            } else {
                if let Some(old_parent) = this.inner.parent.read().clone() {
                    old_parent
                        .children
                        .write()
                        .retain(|c| !Arc::ptr_eq(c, &this.inner));
                }
                *this.inner.parent.write() = None;
            }
        }
        _ => {
            this.inner
                .properties
                .write()
                .insert(key_str, format_lua_value(val));
        }
    }
}

fn collect_descendants(node: &Arc<InnerInstance>, acc: &mut Vec<Arc<InnerInstance>>, depth: usize) {
    if depth >= MAX_HIERARCHY_DEPTH || acc.len() >= MAX_SANDBOX_INSTANCES {
        return;
    }
    let snapshot = node.children.read().clone();
    for c in snapshot {
        if acc.len() >= MAX_SANDBOX_INSTANCES {
            break;
        }
        acc.push(Arc::clone(&c));
        collect_descendants(&c, acc, depth + 1);
    }
}

#[allow(clippy::too_many_lines)]
fn invoke_instance_method(
    lua: &Lua,
    this: &MockInstance,
    method: &str,
    mut args: MultiValue,
) -> mlua::Result<MultiValue> {
    let state = Arc::clone(&this.state);
    let mut out = MultiValue::new();
    match method {
        "IsA" => {
            let cls = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            out.push_back(Value::Boolean(
                this.inner.class_name == cls || cls == "Instance" || cls == "Object",
            ));
        }
        "IsDescendantOf" => {
            let target = args.pop_front();
            let mut res = false;
            if let Some(Value::UserData(ud)) = target
                && let Ok(ancestor) = ud.borrow::<MockInstance>()
            {
                let mut cur = this.inner.parent.read().clone();
                let mut depth = 0usize;
                while let Some(p) = cur {
                    if Arc::ptr_eq(&p, &ancestor.inner) {
                        res = true;
                        break;
                    }
                    depth += 1;
                    if depth >= MAX_HIERARCHY_DEPTH {
                        break;
                    }
                    cur = p.parent.read().clone();
                }
            }
            out.push_back(Value::Boolean(res));
        }
        "GetService" => {
            let svc_name = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let existing = this
                .inner
                .children
                .read()
                .iter()
                .find(|c| c.class_name == svc_name || *c.name.read() == svc_name)
                .cloned();
            let svc = if let Some(s) = existing {
                s
            } else {
                let s = InnerInstance::new(&svc_name, &svc_name);
                state.track_instance(&s)?;
                let _ = InnerInstance::add_child(&this.inner, &s);
                s
            };
            out.push_back(Value::UserData(
                lua.create_userdata(MockInstance::new(svc, state))?,
            ));
        }
        "FindFirstChild" => {
            let name = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let found = this
                .inner
                .children
                .read()
                .iter()
                .find(|c| *c.name.read() == name)
                .cloned();
            match found {
                Some(c) => out.push_back(Value::UserData(
                    lua.create_userdata(MockInstance::new(c, state))?,
                )),
                None => out.push_back(Value::Nil),
            }
        }
        "FindFirstChildOfClass" | "FindFirstChildWhichIsA" => {
            let cls = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let found = this
                .inner
                .children
                .read()
                .iter()
                .find(|c| c.class_name == cls)
                .cloned();
            match found {
                Some(c) => out.push_back(Value::UserData(
                    lua.create_userdata(MockInstance::new(c, state))?,
                )),
                None => out.push_back(Value::Nil),
            }
        }
        "WaitForChild" => {
            let name = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let found = this
                .inner
                .children
                .read()
                .iter()
                .find(|c| *c.name.read() == name)
                .cloned();
            let node = if let Some(c) = found {
                c
            } else {
                let c = InnerInstance::new("Folder", &name);
                state.track_instance(&c)?;
                let _ = InnerInstance::add_child(&this.inner, &c);
                c
            };
            out.push_back(Value::UserData(
                lua.create_userdata(MockInstance::new(node, state))?,
            ));
        }
        "GetChildren" => {
            let tbl = lua.create_table()?;
            let snapshot = this.inner.children.read().clone();
            for (idx, child) in snapshot.into_iter().enumerate() {
                tbl.set(
                    idx + 1,
                    lua.create_userdata(MockInstance::new(child, Arc::clone(&state)))?,
                )?;
            }
            out.push_back(Value::Table(tbl));
        }
        "GetDescendants" => {
            let mut all = Vec::new();
            collect_descendants(&this.inner, &mut all, 0);
            let tbl = lua.create_table()?;
            for (idx, child) in all.into_iter().enumerate() {
                tbl.set(
                    idx + 1,
                    lua.create_userdata(MockInstance::new(child, Arc::clone(&state)))?,
                )?;
            }
            out.push_back(Value::Table(tbl));
        }
        "Clone" => {
            let cloned = InnerInstance::new(&this.inner.class_name, &this.inner.name.read());
            *cloned.properties.write() = this.inner.properties.read().clone();
            *cloned.source_code.write() = this.inner.source_code.read().clone();
            state.track_instance(&cloned)?;
            out.push_back(Value::UserData(
                lua.create_userdata(MockInstance::new(cloned, state))?,
            ));
        }
        "Destroy" => {
            if let Some(old_parent) = this.inner.parent.read().clone() {
                old_parent
                    .children
                    .write()
                    .retain(|c| !Arc::ptr_eq(c, &this.inner));
            }
            *this.inner.parent.write() = None;
            let children = std::mem::take(&mut *this.inner.children.write());
            for c in children {
                *c.parent.write() = None;
            }
        }
        "ClearAllChildren" => {
            let children = std::mem::take(&mut *this.inner.children.write());
            for c in children {
                *c.parent.write() = None;
            }
        }
        "GetPropertyChangedSignal" => {
            let prop = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_else(|| "Changed".to_owned());
            let sig = state.get_or_create_signal(this.inner.id, &prop)?;
            out.push_back(Value::UserData(lua.create_userdata(sig)?));
        }
        "HttpGet" => {
            let url = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            state
                .firewall
                .check_outbound_http(&url, "GET")
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            out.push_back(Value::String(
                lua.create_string("{\"ok\":true,\"source\":\"beryllium-sandbox\"}")?,
            ));
        }
        "PromptPurchase" | "PromptGamePassPurchase" | "PromptProductPurchase" => {
            let asset_id = args
                .iter()
                .find_map(|v| match v {
                    Value::Integer(n) if *n >= 0 => u64::try_from(*n).ok(),
                    Value::Number(n) if *n >= 0.0 =>
                    {
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        Some(*n as u64)
                    }
                    Value::String(s) => s.to_string_lossy().trim().parse::<u64>().ok(),
                    _ => None,
                })
                .unwrap_or(0);
            state
                .firewall
                .check_marketplace_prompt(method, asset_id)
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            out.push_back(Value::Nil);
        }
        "GetClientId" => {
            let hwid = state.firewall.spoofed_hwid(&state.session_script_id);
            out.push_back(Value::String(lua.create_string(&hwid)?));
        }
        "FireServer" | "InvokeServer" => {
            out.push_back(Value::Nil);
        }
        _ => {}
    }
    Ok(out)
}

struct ConnectionEntry {
    callback: RegistryKey,
    enabled: AtomicBool,
    connected: AtomicBool,
    once: bool,
}

#[derive(Default)]
struct SignalInner {
    connections: Mutex<Vec<Arc<ConnectionEntry>>>,
}

#[derive(Clone)]
struct MockSignal {
    inner: Arc<SignalInner>,
}

impl UserData for MockSignal {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Connect", |lua, this, func: Function| {
            let mut guard = this.inner.connections.lock();
            if guard.len() >= MAX_CONNECTIONS_PER_SIGNAL {
                return Err(mlua::Error::RuntimeError(
                    "Signal connection quota exceeded".to_owned(),
                ));
            }
            let rk = lua.create_registry_value(func)?;
            let entry = Arc::new(ConnectionEntry {
                callback: rk,
                enabled: AtomicBool::new(true),
                connected: AtomicBool::new(true),
                once: false,
            });
            guard.push(Arc::clone(&entry));
            lua.create_userdata(MockConnection { entry })
        });
        methods.add_method("Once", |lua, this, func: Function| {
            let mut guard = this.inner.connections.lock();
            if guard.len() >= MAX_CONNECTIONS_PER_SIGNAL {
                return Err(mlua::Error::RuntimeError(
                    "Signal connection quota exceeded".to_owned(),
                ));
            }
            let rk = lua.create_registry_value(func)?;
            let entry = Arc::new(ConnectionEntry {
                callback: rk,
                enabled: AtomicBool::new(true),
                connected: AtomicBool::new(true),
                once: true,
            });
            guard.push(Arc::clone(&entry));
            lua.create_userdata(MockConnection { entry })
        });
        methods.add_method("Wait", |_, _, ()| Ok(MultiValue::new()));
        methods.add_method("Fire", |lua, this, args: Variadic<Value>| {
            fire_signal_inner(lua, &this.inner, args)
        });
    }
}

#[derive(Clone)]
struct MockConnection {
    entry: Arc<ConnectionEntry>,
}

impl UserData for MockConnection {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("Enabled", |_, this| {
            Ok(this.entry.enabled.load(Ordering::Relaxed))
        });
        fields.add_field_method_get("Connected", |_, this| {
            Ok(this.entry.connected.load(Ordering::Relaxed))
        });
        fields.add_field_method_get("LuaConnection", |_, _| Ok(true));
        fields.add_field_method_get("ForeignState", |_, _| Ok(false));
        fields.add_field_method_get("Function", |lua, this| {
            lua.registry_value::<Function>(&this.entry.callback)
        });
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Disconnect", |_, this, ()| {
            this.entry.connected.store(false, Ordering::Relaxed);
            this.entry.enabled.store(false, Ordering::Relaxed);
            Ok(())
        });
        methods.add_method("Disable", |_, this, ()| {
            this.entry.enabled.store(false, Ordering::Relaxed);
            Ok(())
        });
        methods.add_method("Enable", |_, this, ()| {
            if this.entry.connected.load(Ordering::Relaxed) {
                this.entry.enabled.store(true, Ordering::Relaxed);
            }
            Ok(())
        });
        methods.add_method("Fire", |lua, this, args: Variadic<Value>| {
            let f = lua.registry_value::<Function>(&this.entry.callback)?;
            f.call::<MultiValue>(args)
        });
    }
}

fn fire_signal_inner(lua: &Lua, sig: &SignalInner, args: Variadic<Value>) -> mlua::Result<()> {
    let entries = sig.connections.lock().clone();
    for entry in entries {
        if entry.connected.load(Ordering::Relaxed) && entry.enabled.load(Ordering::Relaxed) {
            let func = lua.registry_value::<Function>(&entry.callback)?;
            let _ = func.call::<MultiValue>(args.clone())?;
            if entry.once {
                entry.connected.store(false, Ordering::Relaxed);
                entry.enabled.store(false, Ordering::Relaxed);
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct VirtualFs {
    files: HashMap<String, Vec<u8>>,
    folders: HashSet<String>,
    total_bytes: usize,
}

impl VirtualFs {
    fn write(
        &mut self,
        firewall: &CapabilityFirewall,
        path: &str,
        data: &[u8],
    ) -> Result<(), BerylliumError> {
        let norm = firewall.validate_vfs_relative_path(path)?;
        let policy = firewall.policy_snapshot();
        let is_new = !self.files.contains_key(&norm);
        if is_new && self.files.len() >= policy.max_files_per_script {
            return Err(BerylliumError::Sandbox(format!(
                "VFS file limit ({}) exceeded",
                policy.max_files_per_script
            )));
        }
        let prev_len = self.files.get(&norm).map_or(0, Vec::len);
        let next_total = self
            .total_bytes
            .saturating_sub(prev_len)
            .saturating_add(data.len());
        if next_total > policy.per_script_quota_bytes {
            return Err(BerylliumError::Sandbox(format!(
                "Virtual filesystem quota ({} MiB) exceeded",
                policy.per_script_quota_bytes / (1024 * 1024)
            )));
        }
        self.total_bytes = next_total;
        self.files.insert(norm, data.to_vec());
        Ok(())
    }

    fn append(
        &mut self,
        firewall: &CapabilityFirewall,
        path: &str,
        data: &[u8],
    ) -> Result<(), BerylliumError> {
        let norm = firewall.validate_vfs_relative_path(path)?;
        let policy = firewall.policy_snapshot();
        let is_new = !self.files.contains_key(&norm);
        if is_new && self.files.len() >= policy.max_files_per_script {
            return Err(BerylliumError::Sandbox(format!(
                "VFS file limit ({}) exceeded",
                policy.max_files_per_script
            )));
        }
        let next_total = self.total_bytes.saturating_add(data.len());
        if next_total > policy.per_script_quota_bytes {
            return Err(BerylliumError::Sandbox(format!(
                "Virtual filesystem quota ({} MiB) exceeded",
                policy.per_script_quota_bytes / (1024 * 1024)
            )));
        }
        self.total_bytes = next_total;
        self.files.entry(norm).or_default().extend_from_slice(data);
        Ok(())
    }
}

#[derive(Clone)]
struct CachedBytecodeMeta {
    constants: Vec<String>,
    proto_count: usize,
}

struct SandboxState {
    firewall: Arc<CapabilityFirewall>,
    session_script_id: String,
    logs: Mutex<Vec<String>>,
    vfs: RwLock<VirtualFs>,
    clipboard: Mutex<String>,
    identity: RwLock<u8>,
    namecall_method: RwLock<String>,
    executor_ptrs: RwLock<HashSet<usize>>,
    cclosure_ptrs: RwLock<HashSet<usize>>,
    dispatch_hooks: RwLock<HashMap<usize, RegistryKey>>,
    hook_originals: RwLock<HashMap<usize, RegistryKey>>,
    script_sources: RwLock<HashMap<usize, String>>,
    bytecode_meta: RwLock<HashMap<usize, CachedBytecodeMeta>>,
    instances: RwLock<Vec<Arc<InnerInstance>>>,
    instance_mt_key: RwLock<Option<RegistryKey>>,
    default_index_ptr: AtomicUsize,
    default_newindex_ptr: AtomicUsize,
    default_namecall_ptr: AtomicUsize,
    default_tostring_ptr: AtomicUsize,
    string_mt_override: RwLock<Option<RegistryKey>>,
    cache_invalidated: RwLock<HashSet<usize>>,
    cache_replaced: RwLock<HashMap<usize, RegistryKey>>,
    render_objs: RwLock<HashSet<usize>>,
    signals: RwLock<HashMap<(usize, String), Arc<SignalInner>>>,
}

impl SandboxState {
    fn new(firewall: Arc<CapabilityFirewall>) -> Arc<Self> {
        let session_id = hex_lower(Uuid::new_v4().as_bytes());
        Arc::new(Self {
            firewall,
            session_script_id: session_id,
            logs: Mutex::new(Vec::with_capacity(128)),
            vfs: RwLock::new(VirtualFs::default()),
            clipboard: Mutex::new(String::new()),
            identity: RwLock::new(8),
            namecall_method: RwLock::new(String::from("GetService")),
            executor_ptrs: RwLock::new(HashSet::new()),
            cclosure_ptrs: RwLock::new(HashSet::new()),
            dispatch_hooks: RwLock::new(HashMap::new()),
            hook_originals: RwLock::new(HashMap::new()),
            script_sources: RwLock::new(HashMap::new()),
            bytecode_meta: RwLock::new(HashMap::new()),
            instances: RwLock::new(Vec::new()),
            instance_mt_key: RwLock::new(None),
            default_index_ptr: AtomicUsize::new(0),
            default_newindex_ptr: AtomicUsize::new(0),
            default_namecall_ptr: AtomicUsize::new(0),
            default_tostring_ptr: AtomicUsize::new(0),
            string_mt_override: RwLock::new(None),
            cache_invalidated: RwLock::new(HashSet::new()),
            cache_replaced: RwLock::new(HashMap::new()),
            render_objs: RwLock::new(HashSet::new()),
            signals: RwLock::new(HashMap::new()),
        })
    }

    fn push_log(&self, line: String) {
        let mut guard = self.logs.lock();
        if guard.len() < MAX_SANDBOX_LOG_LINES {
            guard.push(line);
        }
    }

    fn track_instance(&self, inst: &Arc<InnerInstance>) -> mlua::Result<()> {
        let mut guard = self.instances.write();
        if guard.len() >= MAX_SANDBOX_INSTANCES {
            return Err(mlua::Error::RuntimeError(
                "Sandbox Instance quota exceeded".to_owned(),
            ));
        }
        guard.push(Arc::clone(inst));
        Ok(())
    }

    fn get_or_create_signal(&self, inst_id: usize, name: &str) -> mlua::Result<MockSignal> {
        let key = (inst_id, name.to_owned());
        if let Some(existing) = self.signals.read().get(&key) {
            return Ok(MockSignal {
                inner: Arc::clone(existing),
            });
        }
        let mut guard = self.signals.write();
        if guard.len() >= MAX_SANDBOX_SIGNALS {
            return Err(mlua::Error::RuntimeError(
                "Sandbox Signal quota exceeded".to_owned(),
            ));
        }
        let sig = Arc::new(SignalInner::default());
        guard.insert(key, Arc::clone(&sig));
        Ok(MockSignal { inner: sig })
    }

    fn register_exec_fn(&self, f: &Function, is_c: bool) {
        let ptr = f.to_pointer().addr();
        let mut exec_guard = self.executor_ptrs.write();
        if exec_guard.len() < MAX_SANDBOX_HOOKS * 4 {
            exec_guard.insert(ptr);
        }
        drop(exec_guard);
        if is_c {
            let mut c_guard = self.cclosure_ptrs.write();
            if c_guard.len() < MAX_SANDBOX_HOOKS * 4 {
                c_guard.insert(ptr);
            }
        }
    }
}

pub struct LuauSandbox {
    lua: Lua,
    state: Arc<SandboxState>,
    genv_key: RegistryKey,
    kernel_report: KernelIsolationReport,
}

impl LuauSandbox {
    /// Initializes a new isolated Luau sandbox with default `CapabilityFirewall` and probes
    /// native OS kernel isolation layers.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if Lua VM or environment initialization fails.
    pub fn new() -> Result<Self, BerylliumError> {
        Self::with_firewall(Arc::new(CapabilityFirewall::default()))
    }

    /// Initializes a new Luau sandbox connected to a shared [`CapabilityFirewall`] instance.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if Lua VM or environment initialization fails.
    pub fn with_firewall(firewall: Arc<CapabilityFirewall>) -> Result<Self, BerylliumError> {
        let lua = Lua::new();
        lua.set_memory_limit(SANDBOX_MEMORY_LIMIT_BYTES)
            .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

        let state = SandboxState::new(firewall);
        let genv = lua
            .create_table()
            .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
        let genv_key = lua
            .create_registry_value(genv)
            .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

        install_sunc_environment(&lua, &state, &genv_key)
            .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

        let kernel_report = probe_kernel_isolation();

        Ok(Self {
            lua,
            state,
            genv_key,
            kernel_report,
        })
    }

    #[must_use]
    pub fn firewall(&self) -> &Arc<CapabilityFirewall> {
        &self.state.firewall
    }

    #[must_use]
    pub const fn kernel_report(&self) -> &KernelIsolationReport {
        &self.kernel_report
    }

    pub fn refresh_kernel_report(&mut self) -> &KernelIsolationReport {
        self.kernel_report = probe_kernel_isolation();
        &self.kernel_report
    }

    /// Verifies that the host OS supports full kernel isolation without any failed layers.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if any kernel isolation check failed or is unavailable.
    pub fn verify_kernel_isolation(&self) -> Result<&KernelIsolationReport, BerylliumError> {
        if self.kernel_report.is_fully_capable() {
            return Ok(&self.kernel_report);
        }
        let failed: Vec<&str> = self
            .kernel_report
            .checks
            .iter()
            .filter(|c| c.status != KernelLayerStatus::Enforced)
            .map(|c| c.name)
            .collect();
        Err(BerylliumError::Sandbox(format!(
            "Kernel isolation requirements unmet on {}: [{}]",
            self.kernel_report.platform,
            failed.join(", ")
        )))
    }

    /// Builds a zero-trust [`SandboxPolicy`] aligned with the connected `CapabilityFirewall`.
    #[must_use]
    pub fn default_worker_policy<'a>(
        &self,
        profile_name: &'a str,
        readable_paths: &'a [&'a Path],
        writable_paths: &'a [&'a Path],
    ) -> SandboxPolicy<'a> {
        let fw_policy = self.state.firewall.policy_snapshot();
        SandboxPolicy::new(profile_name)
            .with_readable_paths(readable_paths)
            .with_writable_paths(writable_paths)
            .with_network(NetworkPolicy::Blocked)
            .with_child_processes(ChildProcessPolicy::DeniedAllowThreads)
            .with_memory_limit_bytes(
                SANDBOX_MEMORY_LIMIT_BYTES.max(fw_policy.per_script_quota_bytes),
            )
            .with_cpu_time_limit_secs(Some(30))
    }

    /// Spawns an isolated worker process under native OS kernel sandboxing
    /// (Windows `AppContainer` + `JobObject`, Linux `Landlock` + `Seccomp-BPF`, macOS `Seatbelt`).
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if OS isolation setup or process creation fails.
    pub fn spawn_isolated_worker(
        &self,
        executable: &Path,
        args: &[&OsStr],
        working_dir: Option<&Path>,
        policy: &SandboxPolicy<'_>,
    ) -> Result<SandboxedChild, BerylliumError> {
        spawn_sandboxed(policy, executable, args, working_dir)
            .map_err(|e| BerylliumError::Sandbox(e.to_string()))
    }

    /// Irreversibly applies kernel isolation inside an out-of-process sandbox worker entrypoint.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if the OS kernel sandbox cannot be enforced.
    pub fn apply_worker_kernel_sandbox(policy: &SandboxPolicy<'_>) -> Result<(), BerylliumError> {
        apply_current_process_sandbox(policy).map_err(|e| BerylliumError::Sandbox(e.to_string()))
    }

    /// Flushes all virtual files inside the sandbox to the disk jail using
    /// [`CapabilityFirewall::write_jailed_file`] (atomic, reparse-safe, quota-checked).
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if any jailed disk write violates firewall policy.
    pub fn flush_vfs_to_disk_jail(
        &self,
        script_hash: &str,
    ) -> Result<Vec<PathBuf>, BerylliumError> {
        let snapshot: Vec<(String, Vec<u8>)> = {
            let vfs = self.state.vfs.read();
            vfs.files
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let mut written = Vec::with_capacity(snapshot.len());
        for (rel_path, bytes) in snapshot {
            let p = self
                .state
                .firewall
                .write_jailed_file(script_hash, &rel_path, &bytes)?;
            written.push(p);
        }
        Ok(written)
    }

    /// Runs Capability Firewall lexical preflight and then executes `source` inside the Luau VM.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] on firewall rejection, compile error, timeout, or runtime fault.
    pub fn execute(
        &self,
        source: &str,
        timeout: Duration,
    ) -> Result<SandboxExecResult, BerylliumError> {
        if source.len() > MAX_SCRIPT_SOURCE_BYTES {
            return Err(BerylliumError::Sandbox(
                "Script source exceeded 2 MiB sandbox limit".to_owned(),
            ));
        }
        self.state.firewall.preflight_script(source)?;
        self.execute_inner(source, timeout)
    }

    fn execute_inner(
        &self,
        source: &str,
        timeout: Duration,
    ) -> Result<SandboxExecResult, BerylliumError> {
        self.state.logs.lock().clear();
        let start = Instant::now();

        self.lua.set_interrupt(move |_| {
            if start.elapsed() > timeout {
                return Err(mlua::Error::RuntimeError(format!(
                    "Sandbox execution exceeded {} ms quota",
                    timeout.as_millis()
                )));
            }
            Ok(VmState::Continue)
        });

        let env = self
            .build_execution_env()
            .map_err(|e| BerylliumError::Sandbox(e.to_string()))?;
        let chunk = self
            .lua
            .load(source)
            .set_name("=BerylliumExecutor")
            .set_mode(ChunkMode::Text)
            .set_environment(env);

        let res = chunk.exec();
        self.lua.remove_interrupt();
        let logs = std::mem::take(&mut *self.state.logs.lock());
        let elapsed_ms = start.elapsed().as_millis();
        res.map_err(|e| BerylliumError::Sandbox(e.to_string()))?;

        Ok(SandboxExecResult { logs, elapsed_ms })
    }

    /// Executes the built-in sUNC compatibility and runtime firewall verification suite.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Sandbox`] if the benchmark script fails to execute.
    pub fn run_sunc_benchmark(&self) -> Result<SuncReport, BerylliumError> {
        // Skips static preflight so `pcall` runtime firewall assertions execute inside the VM.
        let exec = self.execute_inner(SUNC_BENCHMARK_SCRIPT, Duration::from_millis(3000))?;
        let mut checks = Vec::with_capacity(96);
        let mut passed = 0usize;
        let mut cat_map: HashMap<String, (usize, usize)> = HashMap::new();
        let mut cat_order: Vec<String> = Vec::new();

        for line in &exec.logs {
            if let Some(rest) = line.strip_prefix("[sUNC:PASS] ") {
                let (cat, name) = rest.split_once(" | ").unwrap_or(("Misc", rest));
                passed += 1;
                if !cat_map.contains_key(cat) {
                    cat_order.push(cat.to_owned());
                }
                let entry = cat_map.entry(cat.to_owned()).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += 1;
                checks.push(SuncCheck {
                    category: cat.to_owned(),
                    name: name.to_owned(),
                    passed: true,
                    detail: "OK".to_owned(),
                });
            } else if let Some(rest) = line.strip_prefix("[sUNC:FAIL] ") {
                let (cat_and_name, detail) = rest
                    .split_once(" :: ")
                    .unwrap_or((rest, "assertion failed"));
                let (cat, name) = cat_and_name
                    .split_once(" | ")
                    .unwrap_or(("Misc", cat_and_name));
                if !cat_map.contains_key(cat) {
                    cat_order.push(cat.to_owned());
                }
                let entry = cat_map.entry(cat.to_owned()).or_insert((0, 0));
                entry.1 += 1;
                checks.push(SuncCheck {
                    category: cat.to_owned(),
                    name: name.to_owned(),
                    passed: false,
                    detail: detail.to_owned(),
                });
            }
        }

        let total = checks.len();
        #[allow(clippy::cast_precision_loss)]
        let score_pct = if total == 0 {
            0.0
        } else {
            (passed as f32 / total as f32) * 100.0
        };
        let category_stats = cat_order
            .into_iter()
            .filter_map(|c| cat_map.get(&c).map(|&(p, t)| (c, p, t)))
            .collect();

        Ok(SuncReport {
            passed,
            total,
            score_pct,
            elapsed_ms: exec.elapsed_ms,
            category_stats,
            checks,
        })
    }

    fn build_execution_env(&self) -> mlua::Result<Table> {
        let env = self.lua.create_table()?;
        let mt = self.lua.create_table()?;
        let genv_r: Table = self.lua.registry_value(&self.genv_key)?;
        let globals = self.lua.globals();

        mt.set(
            "__index",
            self.lua.create_function(move |_, (_, k): (Table, Value)| {
                let v: Value = genv_r.get(k.clone())?;
                if !matches!(v, Value::Nil) {
                    return Ok(v);
                }
                globals.get(k)
            })?,
        )?;
        let genv_w: Table = self.lua.registry_value(&self.genv_key)?;
        mt.set(
            "__newindex",
            self.lua
                .create_function(move |_, (_, k, v): (Table, Value, Value)| genv_w.set(k, v))?,
        )?;
        env.set_metatable(Some(mt))?;
        Ok(env)
    }
}

fn make_hookable_fn<F>(lua: &Lua, state: &Arc<SandboxState>, inner: F) -> mlua::Result<Function>
where
    F: Fn(&Lua, MultiValue) -> mlua::Result<MultiValue> + Send + Sync + 'static,
{
    let st = Arc::clone(state);
    let ptr_slot: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let ptr_read = Arc::clone(&ptr_slot);

    let func = lua.create_function(move |lua, args: MultiValue| {
        let ptr = ptr_read.load(Ordering::Relaxed);
        let hooked = st
            .dispatch_hooks
            .read()
            .get(&ptr)
            .and_then(|rk| lua.registry_value::<Function>(rk).ok());
        if let Some(h) = hooked {
            return h.call::<MultiValue>(args);
        }
        inner(lua, args)
    })?;

    let ptr = func.to_pointer().addr();
    ptr_slot.store(ptr, Ordering::Relaxed);
    state.register_exec_fn(&func, true);
    Ok(func)
}

#[allow(clippy::too_many_lines)]
fn install_sunc_environment(
    lua: &Lua,
    state: &Arc<SandboxState>,
    genv_key: &RegistryKey,
) -> mlua::Result<()> {
    let g = lua.globals();

    // 1. Logging
    {
        let st = Arc::clone(state);
        g.set(
            "print",
            lua.create_function(move |_, args: Variadic<Value>| {
                let line = args
                    .iter()
                    .map(format_lua_value)
                    .collect::<Vec<_>>()
                    .join("\t");
                st.push_log(line);
                Ok(())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "warn",
            lua.create_function(move |_, args: Variadic<Value>| {
                let line = args
                    .iter()
                    .map(format_lua_value)
                    .collect::<Vec<_>>()
                    .join("\t");
                st.push_log(format!("[WARN] {line}"));
                Ok(())
            })?,
        )?;
    }

    // 2. Live Hookable Metatable for MockInstance (`getrawmetatable(game)` + `hookmetamethod`)
    let inst_mt = lua.create_table()?;
    {
        let st = Arc::clone(state);
        let default_index = lua.create_function(move |lua, (ud, key): (AnyUserData, Value)| {
            let inst = ud.borrow::<MockInstance>()?;
            default_instance_index(lua, &inst, &key)
        })?;
        state
            .default_index_ptr
            .store(default_index.to_pointer().addr(), Ordering::Relaxed);
        inst_mt.raw_set("__index", default_index)?;

        let default_newindex =
            lua.create_function(move |_, (ud, key, val): (AnyUserData, Value, Value)| {
                let inst = ud.borrow::<MockInstance>()?;
                default_instance_newindex(&inst, &key, &val);
                Ok(())
            })?;
        state
            .default_newindex_ptr
            .store(default_newindex.to_pointer().addr(), Ordering::Relaxed);
        inst_mt.raw_set("__newindex", default_newindex)?;

        let default_nc = make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
            let Some(first) = args.pop_front() else {
                return Err(mlua::Error::RuntimeError("missing self".to_owned()));
            };
            let Value::UserData(ud) = first else {
                return Err(mlua::Error::RuntimeError("expected Instance".to_owned()));
            };
            let inst = ud.borrow::<MockInstance>()?.clone();
            let method = st.namecall_method.read().clone();
            invoke_instance_method(lua, &inst, &method, args)
        })?;
        state
            .default_namecall_ptr
            .store(default_nc.to_pointer().addr(), Ordering::Relaxed);
        inst_mt.raw_set("__namecall", default_nc)?;

        let default_ts = lua.create_function(|_, ud: AnyUserData| {
            let inst = ud.borrow::<MockInstance>()?;
            Ok(inst.inner.name.read().clone())
        })?;
        state
            .default_tostring_ptr
            .store(default_ts.to_pointer().addr(), Ordering::Relaxed);
        inst_mt.raw_set("__tostring", default_ts)?;
        inst_mt.raw_set("__metatable", "The metatable is locked")?;
    }
    *state.instance_mt_key.write() = Some(lua.create_registry_value(inst_mt)?);

    // 3. Mock DataModel Hierarchy
    let game_inst = InnerInstance::new("DataModel", "Game");
    let workspace_inst = InnerInstance::new("Workspace", "Workspace");
    let players_inst = InnerInstance::new("Players", "Players");
    let local_player = InnerInstance::new("Player", "LocalPlayer");
    let character = InnerInstance::new("Model", "Character");
    let animate_script = InnerInstance::new("LocalScript", "Animate");
    *animate_script.source_code.write() =
        Some("local speed = 16\nreturn function() return speed end".to_owned());
    let rep_storage = InnerInstance::new("ReplicatedStorage", "ReplicatedStorage");
    let run_service = InnerInstance::new("RunService", "RunService");
    let http_service = InnerInstance::new("HttpService", "HttpService");
    let marketplace_svc = InnerInstance::new("MarketplaceService", "MarketplaceService");
    let analytics_svc = InnerInstance::new("RbxAnalyticsService", "RbxAnalyticsService");
    let core_gui = InnerInstance::new("CoreGui", "CoreGui");
    let local_script = InnerInstance::new("LocalScript", "BerylliumScript");
    *local_script.source_code.write() = Some("local env = script.Name\nreturn env".to_owned());
    let sample_module = InnerInstance::new("ModuleScript", "BerylliumUtilModule");
    *sample_module.source_code.write() = Some("return { version = '1.0' }".to_owned());

    let _ = InnerInstance::add_child(&character, &animate_script);
    let _ = InnerInstance::add_child(&local_player, &character);
    let _ = InnerInstance::add_child(&local_player, &local_script);
    let _ = InnerInstance::add_child(&players_inst, &local_player);
    let _ = InnerInstance::add_child(&rep_storage, &sample_module);
    let _ = InnerInstance::add_child(&game_inst, &workspace_inst);
    let _ = InnerInstance::add_child(&game_inst, &players_inst);
    let _ = InnerInstance::add_child(&game_inst, &rep_storage);
    let _ = InnerInstance::add_child(&game_inst, &run_service);
    let _ = InnerInstance::add_child(&game_inst, &http_service);
    let _ = InnerInstance::add_child(&game_inst, &marketplace_svc);
    let _ = InnerInstance::add_child(&game_inst, &analytics_svc);
    let _ = InnerInstance::add_child(&game_inst, &core_gui);

    {
        let mut insts = state.instances.write();
        insts.extend([
            Arc::clone(&game_inst),
            Arc::clone(&workspace_inst),
            Arc::clone(&players_inst),
            Arc::clone(&local_player),
            Arc::clone(&character),
            Arc::clone(&animate_script),
            Arc::clone(&rep_storage),
            Arc::clone(&run_service),
            Arc::clone(&http_service),
            Arc::clone(&marketplace_svc),
            Arc::clone(&analytics_svc),
            Arc::clone(&core_gui),
            Arc::clone(&local_script),
            Arc::clone(&sample_module),
        ]);
    }

    g.set(
        "game",
        lua.create_userdata(MockInstance::new(Arc::clone(&game_inst), Arc::clone(state)))?,
    )?;
    g.set(
        "workspace",
        lua.create_userdata(MockInstance::new(
            Arc::clone(&workspace_inst),
            Arc::clone(state),
        ))?,
    )?;
    g.set(
        "script",
        lua.create_userdata(MockInstance::new(
            Arc::clone(&local_script),
            Arc::clone(state),
        ))?,
    )?;

    g.set(
        "typeof",
        lua.create_function(|_, val: Value| -> mlua::Result<String> {
            match &val {
                Value::UserData(ud) => {
                    if ud.borrow::<MockInstance>().is_ok() {
                        Ok("Instance".to_owned())
                    } else if ud.borrow::<MockSignal>().is_ok() {
                        Ok("RBXScriptSignal".to_owned())
                    } else if ud.borrow::<MockConnection>().is_ok() {
                        Ok("RBXScriptConnection".to_owned())
                    } else {
                        Ok("userdata".to_owned())
                    }
                }
                Value::Vector(_) => Ok("Vector3".to_owned()),
                Value::Nil => Ok("nil".to_owned()),
                Value::Boolean(_) => Ok("boolean".to_owned()),
                Value::Integer(_) | Value::Number(_) => Ok("number".to_owned()),
                Value::String(_) => Ok("string".to_owned()),
                Value::Table(_) => Ok("table".to_owned()),
                Value::Function(_) => Ok("function".to_owned()),
                Value::Thread(_) => Ok("thread".to_owned()),
                Value::Buffer(_) => Ok("buffer".to_owned()),
                _ => Ok("userdata".to_owned()),
            }
        })?,
    )?;

    {
        let st = Arc::clone(state);
        let orig_getmt: Function = g.get("getmetatable")?;
        g.set(
            "getmetatable",
            lua.create_function(move |lua, val: Value| {
                if let Value::UserData(ref ud) = val
                    && ud.borrow::<MockInstance>().is_ok()
                    && let Some(rk) = st.instance_mt_key.read().as_ref()
                    && let Ok(mt) = lua.registry_value::<Table>(rk)
                {
                    let locked: Value = mt.raw_get("__metatable")?;
                    if !matches!(locked, Value::Nil) {
                        return Ok(locked);
                    }
                    return Ok(Value::Table(mt));
                }
                orig_getmt.call::<Value>(val)
            })?,
        )?;
    }

    {
        let st = Arc::clone(state);
        let inst_tbl = lua.create_table()?;
        inst_tbl.set(
            "new",
            lua.create_function(move |lua, (cls, parent): (String, Option<AnyUserData>)| {
                let node = InnerInstance::new(&cls, &cls);
                st.track_instance(&node)?;
                if let Some(p) = parent
                    && let Ok(parent_inst) = p.borrow::<MockInstance>()
                {
                    let _ = InnerInstance::add_child(&parent_inst.inner, &node);
                }
                lua.create_userdata(MockInstance::new(node, Arc::clone(&st)))
            })?,
        )?;
        g.set("Instance", inst_tbl)?;
    }

    // 4. Identity & Environments
    g.set(
        "identifyexecutor",
        make_hookable_fn(lua, state, |lua, _| {
            let mut mv = MultiValue::new();
            mv.push_back(Value::String(lua.create_string("Beryllium")?));
            mv.push_back(Value::String(lua.create_string("1.0.0")?));
            Ok(mv)
        })?,
    )?;
    g.set(
        "getexecutorname",
        make_hookable_fn(lua, state, |lua, _| {
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string("Beryllium")?,
            )]))
        })?,
    )?;
    {
        let st = Arc::clone(state);
        g.set(
            "gethwid",
            make_hookable_fn(lua, state, move |lua, _| {
                let hwid = st.firewall.spoofed_hwid(&st.session_script_id);
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(&hwid)?,
                )]))
            })?,
        )?;
    }
    g.set(
        "checkcaller",
        make_hookable_fn(lua, state, |_, _| {
            Ok(MultiValue::from_vec(vec![Value::Boolean(true)]))
        })?,
    )?;
    {
        let st = Arc::clone(state);
        g.set(
            "getthreadidentity",
            make_hookable_fn(lua, state, move |_, _| {
                Ok(MultiValue::from_vec(vec![Value::Integer(i64::from(
                    *st.identity.read(),
                ))]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "setthreadidentity",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                if let Some(Value::Integer(id)) = args.pop_front() {
                    *st.identity.write() = u8::try_from(id.clamp(0, 10)).unwrap_or(8);
                }
                Ok(MultiValue::new())
            })?,
        )?;
    }
    g.set("getidentity", g.get::<Function>("getthreadidentity")?)?;
    g.set("setidentity", g.get::<Function>("setthreadidentity")?)?;

    {
        let st = Arc::clone(state);
        let scr = Arc::clone(&local_script);
        g.set(
            "getcallingscript",
            make_hookable_fn(lua, state, move |lua, _| {
                let ud =
                    lua.create_userdata(MockInstance::new(Arc::clone(&scr), Arc::clone(&st)))?;
                Ok(MultiValue::from_vec(vec![Value::UserData(ud)]))
            })?,
        )?;
    }
    {
        let gk = lua.registry_value::<Table>(genv_key)?;
        g.set(
            "getgenv",
            make_hookable_fn(lua, state, move |_, _| {
                Ok(MultiValue::from_vec(vec![Value::Table(gk.clone())]))
            })?,
        )?;
    }
    {
        let renv = g.clone();
        g.set(
            "getrenv",
            make_hookable_fn(lua, state, move |_, _| {
                Ok(MultiValue::from_vec(vec![Value::Table(renv.clone())]))
            })?,
        )?;
    }
    g.set(
        "getsenv",
        make_hookable_fn(lua, state, |lua, _| {
            Ok(MultiValue::from_vec(vec![Value::Table(
                lua.create_table()?,
            )]))
        })?,
    )?;
    g.set(
        "gettenv",
        make_hookable_fn(lua, state, |lua, _| {
            Ok(MultiValue::from_vec(vec![Value::Table(
                lua.create_table()?,
            )]))
        })?,
    )?;

    // 5. Closures & Hooking
    {
        let st = Arc::clone(state);
        g.set(
            "iscclosure",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                let Some(Value::Function(f)) = args.pop_front() else {
                    return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
                };
                let ptr = f.to_pointer().addr();
                let res = f.info().what == "C" || st.cclosure_ptrs.read().contains(&ptr);
                Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "islclosure",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                let Some(Value::Function(f)) = args.pop_front() else {
                    return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
                };
                let ptr = f.to_pointer().addr();
                let res = f.info().what != "C" && !st.cclosure_ptrs.read().contains(&ptr);
                Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        let is_exec = make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
            let Some(Value::Function(f)) = args.pop_front() else {
                return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
            };
            let ptr = f.to_pointer().addr();
            let src = f.info().source.unwrap_or_default();
            let res = st.executor_ptrs.read().contains(&ptr)
                || src.starts_with("=Beryllium")
                || src.starts_with("=loadstring")
                || src.starts_with("=getscriptclosure")
                || src.starts_with('@');
            Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
        })?;
        g.set("isexecutorclosure", is_exec.clone())?;
        g.set("checkclosure", is_exec.clone())?;
        g.set("isourclosure", is_exec)?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "newcclosure",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(Value::Function(f)) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "newcclosure expects function".to_owned(),
                    ));
                };
                let f_key = lua.create_registry_value(f)?;
                let wrapped = make_hookable_fn(lua, &st, move |lua, call_args: MultiValue| {
                    lua.registry_value::<Function>(&f_key)?
                        .call::<MultiValue>(call_args)
                })?;
                Ok(MultiValue::from_vec(vec![Value::Function(wrapped)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "clonefunction",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(Value::Function(f)) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "clonefunction expects function".to_owned(),
                    ));
                };
                let is_c = f.info().what == "C"
                    || st.cclosure_ptrs.read().contains(&f.to_pointer().addr());
                let f_key = lua.create_registry_value(f)?;
                let cloned = if is_c {
                    make_hookable_fn(lua, &st, move |lua, call_args: MultiValue| {
                        lua.registry_value::<Function>(&f_key)?
                            .call::<MultiValue>(call_args)
                    })?
                } else {
                    let wrapper = lua.create_function(move |lua, call_args: MultiValue| {
                        lua.registry_value::<Function>(&f_key)?
                            .call::<MultiValue>(call_args)
                    })?;
                    st.register_exec_fn(&wrapper, false);
                    wrapper
                };
                Ok(MultiValue::from_vec(vec![Value::Function(cloned)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        let gk: Table = lua.registry_value(genv_key)?;
        let hook_fn = make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
            if st.dispatch_hooks.read().len() >= MAX_SANDBOX_HOOKS {
                return Err(mlua::Error::RuntimeError(
                    "Sandbox hook table quota exceeded".to_owned(),
                ));
            }
            let Some(Value::Function(target)) = args.pop_front() else {
                return Err(mlua::Error::RuntimeError(
                    "hookfunction expects target function".to_owned(),
                ));
            };
            let Some(Value::Function(hook)) = args.pop_front() else {
                return Err(mlua::Error::RuntimeError(
                    "hookfunction expects hook function".to_owned(),
                ));
            };

            let ptr = target.to_pointer().addr();
            let target_is_c = target.info().what == "C" || st.cclosure_ptrs.read().contains(&ptr);

            let backup_key = lua.create_registry_value(target.clone())?;
            let st_call = Arc::clone(&st);
            let orig_backup = lua.create_function(move |lua, call_args: MultiValue| {
                let prev = st_call.dispatch_hooks.write().remove(&ptr);
                let res = lua
                    .registry_value::<Function>(&backup_key)?
                    .call::<MultiValue>(call_args);
                if let Some(p) = prev {
                    st_call.dispatch_hooks.write().insert(ptr, p);
                }
                res
            })?;
            let orig_backup_key = lua.create_registry_value(orig_backup.clone())?;
            st.hook_originals
                .write()
                .entry(ptr)
                .or_insert(orig_backup_key);
            st.register_exec_fn(&orig_backup, target_is_c);

            let hook_key = lua.create_registry_value(hook.clone())?;
            st.dispatch_hooks.write().insert(ptr, hook_key);

            for tbl in [&gk, &lua.globals()] {
                let mut keys_to_patch = Vec::new();
                for pair in tbl.pairs::<Value, Value>() {
                    if let Ok((k, Value::Function(v))) = pair
                        && v.to_pointer().addr() == ptr
                    {
                        keys_to_patch.push(k);
                    }
                }
                for k in keys_to_patch {
                    let _ = tbl.set(k, hook.clone());
                }
            }

            Ok(MultiValue::from_vec(vec![Value::Function(orig_backup)]))
        })?;
        g.set("hookfunction", hook_fn.clone())?;
        g.set("replaceclosure", hook_fn)?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "isfunctionhooked",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                let Some(Value::Function(f)) = args.pop_front() else {
                    return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
                };
                let ptr = f.to_pointer().addr();
                let res = st.dispatch_hooks.read().contains_key(&ptr);
                Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        let gk: Table = lua.registry_value(genv_key)?;
        g.set(
            "restorefunction",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                if let Some(Value::Function(f)) = args.pop_front() {
                    let ptr = f.to_pointer().addr();
                    let hook_ptr = st
                        .dispatch_hooks
                        .write()
                        .remove(&ptr)
                        .and_then(|rk| lua.registry_value::<Function>(&rk).ok())
                        .map(|hf| hf.to_pointer().addr());

                    if let Some(orig_key) = st.hook_originals.write().remove(&ptr)
                        && let Some(hp) = hook_ptr
                        && let Ok(orig_fn) = lua.registry_value::<Function>(&orig_key)
                    {
                        for tbl in [&gk, &lua.globals()] {
                            let mut keys_to_restore = Vec::new();
                            for pair in tbl.pairs::<Value, Value>() {
                                if let Ok((k, Value::Function(v))) = pair
                                    && v.to_pointer().addr() == hp
                                {
                                    keys_to_restore.push(k);
                                }
                            }
                            for k in keys_to_restore {
                                let _ = tbl.set(k, orig_fn.clone());
                            }
                        }
                    }
                }
                Ok(MultiValue::new())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getfunctionhash",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(Value::Function(f)) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "getfunctionhash expects function".to_owned(),
                    ));
                };
                let ptr = f.to_pointer().addr();
                let info = f.info();
                let seed = st
                    .script_sources
                    .read()
                    .get(&ptr)
                    .cloned()
                    .unwrap_or_else(|| {
                        format!("{}:{:?}:{:?}", info.what, info.source, info.line_defined)
                    });
                let digest = Sha384::digest(seed.as_bytes());
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(hex_lower(&digest))?,
                )]))
            })?,
        )?;
    }

    // 6. Metatable Library
    {
        let st = Arc::clone(state);
        g.set(
            "getrawmetatable",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(val) = args.pop_front() else {
                    return Ok(MultiValue::from_vec(vec![Value::Nil]));
                };
                let out = match val {
                    Value::Table(t) => t.metatable().map_or(Value::Nil, Value::Table),
                    Value::UserData(ud) if ud.borrow::<MockInstance>().is_ok() => {
                        if let Some(rk) = st.instance_mt_key.read().as_ref() {
                            Value::Table(lua.registry_value::<Table>(rk)?)
                        } else {
                            Value::Nil
                        }
                    }
                    Value::String(_) => {
                        if let Some(rk) = st.string_mt_override.read().as_ref() {
                            Value::Table(lua.registry_value::<Table>(rk)?)
                        } else {
                            Value::Table(lua.create_table()?)
                        }
                    }
                    _ => Value::Nil,
                };
                Ok(MultiValue::from_vec(vec![out]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "setrawmetatable",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(val) = args.pop_front() else {
                    return Ok(MultiValue::new());
                };
                let mt = match args.pop_front() {
                    Some(Value::Table(t)) => Some(t),
                    _ => None,
                };
                match &val {
                    Value::Table(t) => {
                        t.set_metatable(mt)?;
                    }
                    Value::UserData(ud) if ud.borrow::<MockInstance>().is_ok() => {
                        if let Some(new_mt) = mt {
                            *st.instance_mt_key.write() = Some(lua.create_registry_value(new_mt)?);
                        }
                    }
                    Value::String(_) => {
                        if let Some(new_mt) = mt {
                            *st.string_mt_override.write() =
                                Some(lua.create_registry_value(new_mt)?);
                        } else {
                            *st.string_mt_override.write() = None;
                        }
                    }
                    _ => {}
                }
                Ok(MultiValue::from_vec(vec![val]))
            })?,
        )?;
    }
    g.set(
        "setreadonly",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            if let Some(Value::Table(t)) = args.pop_front()
                && let Some(Value::Boolean(ro)) = args.pop_front()
            {
                t.set_readonly(ro);
            }
            Ok(MultiValue::new())
        })?,
    )?;
    g.set(
        "isreadonly",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let res = if let Some(Value::Table(t)) = args.pop_front() {
                t.is_readonly()
            } else {
                false
            };
            Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
        })?,
    )?;
    {
        let st = Arc::clone(state);
        g.set(
            "hookmetamethod",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(obj) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "hookmetamethod expects object".to_owned(),
                    ));
                };
                let Some(Value::String(m_str)) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "hookmetamethod expects method name".to_owned(),
                    ));
                };
                let Some(Value::Function(hook)) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "hookmetamethod expects hook function".to_owned(),
                    ));
                };
                let method = m_str.to_string_lossy();

                let mt = match obj {
                    Value::Table(t) => t.metatable().ok_or_else(|| {
                        mlua::Error::RuntimeError("table has no metatable".to_owned())
                    })?,
                    Value::UserData(ud) if ud.borrow::<MockInstance>().is_ok() => {
                        let rk = st.instance_mt_key.read();
                        let key = rk.as_ref().ok_or_else(|| {
                            mlua::Error::RuntimeError("instance metatable missing".to_owned())
                        })?;
                        lua.registry_value::<Table>(key)?
                    }
                    _ => {
                        return Err(mlua::Error::RuntimeError(
                            "hookmetamethod expects table or Instance".to_owned(),
                        ));
                    }
                };

                let prev: Value = mt.raw_get(method.as_str())?;
                let was_ro = mt.is_readonly();
                mt.set_readonly(false);
                mt.raw_set(method.as_str(), hook)?;
                mt.set_readonly(was_ro);
                Ok(MultiValue::from_vec(vec![prev]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getnamecallmethod",
            make_hookable_fn(lua, state, move |lua, _| {
                let s = st.namecall_method.read().clone();
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(&s)?,
                )]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "setnamecallmethod",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                if let Some(m) = args.pop_front() {
                    *st.namecall_method.write() = format_lua_value(&m);
                }
                Ok(MultiValue::new())
            })?,
        )?;
    }

    // 7. Instances, Reflection & Cache
    {
        let st = Arc::clone(state);
        g.set(
            "cloneref",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(Value::UserData(ud)) = args.pop_front() else {
                    return Err(mlua::Error::RuntimeError(
                        "cloneref expects Instance".to_owned(),
                    ));
                };
                let inst = ud.borrow::<MockInstance>()?;
                let cloned_ud = lua
                    .create_userdata(MockInstance::new(Arc::clone(&inst.inner), Arc::clone(&st)))?;
                Ok(MultiValue::from_vec(vec![Value::UserData(cloned_ud)]))
            })?,
        )?;
    }
    g.set(
        "compareinstances",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let (Some(Value::UserData(a)), Some(Value::UserData(b))) =
                (args.pop_front(), args.pop_front())
            else {
                return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
            };
            let ia = a.borrow::<MockInstance>()?;
            let ib = b.borrow::<MockInstance>()?;
            Ok(MultiValue::from_vec(vec![Value::Boolean(Arc::ptr_eq(
                &ia.inner, &ib.inner,
            ))]))
        })?,
    )?;
    {
        let st = Arc::clone(state);
        g.set(
            "getinstances",
            make_hookable_fn(lua, state, move |lua, _| {
                let tbl = lua.create_table()?;
                let snapshot = st.instances.read().clone();
                for (i, inst) in snapshot.into_iter().enumerate() {
                    tbl.set(
                        i + 1,
                        lua.create_userdata(MockInstance::new(inst, Arc::clone(&st)))?,
                    )?;
                }
                Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getnilinstances",
            make_hookable_fn(lua, state, move |lua, _| {
                let tbl = lua.create_table()?;
                let snapshot = st.instances.read().clone();
                let mut idx = 1usize;
                for inst in snapshot {
                    if inst.parent.read().is_none() {
                        tbl.set(
                            idx,
                            lua.create_userdata(MockInstance::new(inst, Arc::clone(&st)))?,
                        )?;
                        idx += 1;
                    }
                }
                Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        let get_scr = make_hookable_fn(lua, state, move |lua, _| {
            let tbl = lua.create_table()?;
            let snapshot = st.instances.read().clone();
            let mut idx = 1usize;
            for inst in snapshot {
                if matches!(
                    inst.class_name.as_str(),
                    "LocalScript" | "ModuleScript" | "Script"
                ) {
                    tbl.set(
                        idx,
                        lua.create_userdata(MockInstance::new(inst, Arc::clone(&st)))?,
                    )?;
                    idx += 1;
                }
            }
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        })?;
        g.set("getscripts", get_scr.clone())?;
        g.set("getrunningscripts", get_scr)?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getloadedmodules",
            make_hookable_fn(lua, state, move |lua, _| {
                let tbl = lua.create_table()?;
                let snapshot = st.instances.read().clone();
                let mut idx = 1usize;
                for inst in snapshot {
                    if inst.class_name == "ModuleScript" {
                        tbl.set(
                            idx,
                            lua.create_userdata(MockInstance::new(inst, Arc::clone(&st)))?,
                        )?;
                        idx += 1;
                    }
                }
                Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        let cg = Arc::clone(&core_gui);
        g.set(
            "gethui",
            make_hookable_fn(lua, state, move |lua, _| {
                let ud =
                    lua.create_userdata(MockInstance::new(Arc::clone(&cg), Arc::clone(&st)))?;
                Ok(MultiValue::from_vec(vec![Value::UserData(ud)]))
            })?,
        )?;
    }
    g.set(
        "getcallbackvalue",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let _ = args.pop_front();
            let _ = args.pop_front();
            let f = lua.create_function(|_, ()| Ok(()))?;
            Ok(MultiValue::from_vec(vec![Value::Function(f)]))
        })?,
    )?;
    g.set(
        "gethiddenproperty",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let Some(Value::UserData(ud)) = args.pop_front() else {
                return Ok(MultiValue::from_vec(vec![
                    Value::Nil,
                    Value::Boolean(false),
                ]));
            };
            let prop = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let inst = ud.borrow::<MockInstance>()?;
            let val = inst
                .inner
                .hidden_props
                .read()
                .get(&prop)
                .cloned()
                .unwrap_or_else(|| "HiddenDefault".to_owned());
            let mut mv = MultiValue::new();
            mv.push_back(Value::String(lua.create_string(&val)?));
            mv.push_back(Value::Boolean(true));
            Ok(mv)
        })?,
    )?;
    g.set(
        "sethiddenproperty",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let Some(Value::UserData(ud)) = args.pop_front() else {
                return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
            };
            let prop = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let val = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let inst = ud.borrow::<MockInstance>()?;
            inst.inner.hidden_props.write().insert(prop, val);
            Ok(MultiValue::from_vec(vec![Value::Boolean(true)]))
        })?,
    )?;
    g.set(
        "isscriptable",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let Some(Value::UserData(ud)) = args.pop_front() else {
                return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
            };
            let prop = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let inst = ud.borrow::<MockInstance>()?;
            let res = inst
                .inner
                .scriptable_props
                .read()
                .get(&prop)
                .copied()
                .unwrap_or(true);
            Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
        })?,
    )?;
    g.set(
        "setscriptable",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let Some(Value::UserData(ud)) = args.pop_front() else {
                return Ok(MultiValue::from_vec(vec![Value::Boolean(false)]));
            };
            let prop = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let flag = matches!(args.pop_front(), Some(Value::Boolean(true)));
            let inst = ud.borrow::<MockInstance>()?;
            let prev = inst
                .inner
                .scriptable_props
                .write()
                .insert(prop, flag)
                .unwrap_or(true);
            Ok(MultiValue::from_vec(vec![Value::Boolean(prev)]))
        })?,
    )?;

    let cache_tbl = lua.create_table()?;
    {
        let st = Arc::clone(state);
        cache_tbl.set(
            "invalidate",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                if let Some(Value::UserData(ud)) = args.pop_front() {
                    let inst = ud.borrow::<MockInstance>()?;
                    st.cache_invalidated.write().insert(inst.inner.id);
                }
                Ok(MultiValue::new())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        cache_tbl.set(
            "iscached",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                let res = if let Some(Value::UserData(ud)) = args.pop_front() {
                    let inst = ud.borrow::<MockInstance>()?;
                    !st.cache_invalidated.read().contains(&inst.inner.id)
                } else {
                    false
                };
                Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        cache_tbl.set(
            "replace",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                if let (Some(Value::UserData(old)), Some(Value::UserData(new))) =
                    (args.pop_front(), args.pop_front())
                {
                    let inst = old.borrow::<MockInstance>()?;
                    let rk = lua.create_registry_value(new)?;
                    st.cache_replaced.write().insert(inst.inner.id, rk);
                }
                Ok(MultiValue::new())
            })?,
        )?;
    }
    g.set("cache", cache_tbl)?;

    // 8. Scripts, Loadstring (`ChunkMode::Text`), Bytecode & Decompiler Bridge
    {
        let st = Arc::clone(state);
        g.set(
            "loadstring",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let Some(src) = args.pop_front().map(|v| format_lua_value(&v)) else {
                    return Err(mlua::Error::RuntimeError(
                        "loadstring expects string".to_owned(),
                    ));
                };
                if src.len() > MAX_SCRIPT_SOURCE_BYTES {
                    return Err(mlua::Error::RuntimeError(
                        "loadstring source exceeded 2 MiB limit".to_owned(),
                    ));
                }
                let chunk_name = args
                    .pop_front()
                    .map_or_else(|| "=loadstring".to_owned(), |v| format_lua_value(&v));
                match lua
                    .load(&src)
                    .set_name(&chunk_name)
                    .set_mode(ChunkMode::Text)
                    .into_function()
                {
                    Ok(func) => {
                        let ptr = func.to_pointer().addr();
                        st.register_exec_fn(&func, false);
                        st.script_sources.write().insert(ptr, src.clone());
                        if let Some(meta) = compile_and_extract_meta(&src) {
                            st.bytecode_meta.write().insert(ptr, meta);
                        }
                        let mut mv = MultiValue::new();
                        mv.push_back(Value::Function(func));
                        mv.push_back(Value::Nil);
                        Ok(mv)
                    }
                    Err(e) => {
                        let mut mv = MultiValue::new();
                        mv.push_back(Value::Nil);
                        mv.push_back(Value::String(lua.create_string(e.to_string())?));
                        Ok(mv)
                    }
                }
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getscriptbytecode",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let target = args.pop_front().unwrap_or(Value::Nil);
                let Some(src) = resolve_target_source(&st, &target) else {
                    return Ok(MultiValue::from_vec(vec![Value::Nil]));
                };
                let bc = Compiler::new()
                    .set_optimization_level(0)
                    .set_debug_level(2)
                    .compile(src.as_bytes())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(&bc)?,
                )]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getscripthash",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let target = args.pop_front().unwrap_or(Value::Nil);
                let Some(src) = resolve_target_source(&st, &target) else {
                    return Ok(MultiValue::from_vec(vec![Value::Nil]));
                };
                let bc = Compiler::new()
                    .compile(src.as_bytes())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let digest = Sha384::digest(&bc);
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(hex_lower(&digest))?,
                )]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getscriptclosure",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let target = args.pop_front().unwrap_or(Value::Nil);
                let Some(src) = resolve_target_source(&st, &target) else {
                    return Ok(MultiValue::from_vec(vec![Value::Nil]));
                };
                let func = lua
                    .load(&src)
                    .set_name("=getscriptclosure")
                    .set_mode(ChunkMode::Text)
                    .into_function()?;
                let ptr = func.to_pointer().addr();
                st.register_exec_fn(&func, false);
                st.script_sources.write().insert(ptr, src.clone());
                if let Some(meta) = compile_and_extract_meta(&src) {
                    st.bytecode_meta.write().insert(ptr, meta);
                }
                Ok(MultiValue::from_vec(vec![Value::Function(func)]))
            })?,
        )?;
    }
    {
        let scr = Arc::clone(&local_script);
        let st = Arc::clone(state);
        g.set(
            "getscriptfromthread",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let _ = args.pop_front();
                let ud =
                    lua.create_userdata(MockInstance::new(Arc::clone(&scr), Arc::clone(&st)))?;
                Ok(MultiValue::from_vec(vec![Value::UserData(ud)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "decompile",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let target = args.pop_front().unwrap_or(Value::Nil);
                let src =
                    resolve_target_source(&st, &target).unwrap_or_else(|| "return nil".to_owned());
                let bc = Compiler::new()
                    .set_optimization_level(1)
                    .set_debug_level(2)
                    .compile(src.as_bytes())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let art = decompiler::decompile_bytecode(&bc, TransportCodec::Lz4)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let full = art
                    .source_payload
                    .decompress_utf8()
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(&full)?,
                )]))
            })?,
        )?;
    }

    // 9. Cryptography & LZ4 Compression
    let crypt = lua.create_table()?;
    let b64_enc = make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
        let data = match args.pop_front() {
            Some(Value::String(s)) => s.as_bytes().to_vec(),
            Some(other) => format_lua_value(&other).into_bytes(),
            None => Vec::new(),
        };
        Ok(MultiValue::from_vec(vec![Value::String(
            lua.create_string(B64.encode(data))?,
        )]))
    })?;
    let b64_dec = make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
        let s = args
            .pop_front()
            .map(|v| format_lua_value(&v))
            .unwrap_or_default();
        let decoded = B64
            .decode(s.as_bytes())
            .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
        Ok(MultiValue::from_vec(vec![Value::String(
            lua.create_string(&decoded)?,
        )]))
    })?;
    crypt.set("base64encode", b64_enc.clone())?;
    crypt.set("base64decode", b64_dec.clone())?;
    crypt.set(
        "hash",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let data = match args.pop_front() {
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                Some(other) => format_lua_value(&other).into_bytes(),
                None => Vec::new(),
            };
            let algo = args
                .pop_front()
                .map_or_else(|| "sha256".to_owned(), |v| format_lua_value(&v))
                .to_ascii_lowercase();
            let hex = match algo.as_str() {
                "sha384" | "sha-384" => hex_lower(&Sha384::digest(&data)),
                "sha512" | "sha-512" => hex_lower(&Sha512::digest(&data)),
                _ => hex_lower(&Sha256::digest(&data)),
            };
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string(hex)?,
            )]))
        })?,
    )?;
    crypt.set(
        "generatebytes",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let len = match args.pop_front() {
                Some(Value::Integer(n)) => usize::try_from(n.clamp(0, 4096)).unwrap_or(16),
                _ => 16,
            };
            let mut buf = Vec::with_capacity(len);
            while buf.len() < len {
                let block = Uuid::new_v4();
                let take = (len - buf.len()).min(16);
                buf.extend_from_slice(&block.as_bytes()[..take]);
            }
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string(B64.encode(buf))?,
            )]))
        })?,
    )?;
    crypt.set(
        "generatekey",
        make_hookable_fn(lua, state, |lua, _| {
            let mut raw = [0_u8; 32];
            raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
            raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string(B64.encode(raw))?,
            )]))
        })?,
    )?;
    crypt.set(
        "encrypt",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let data = match args.pop_front() {
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                Some(other) => format_lua_value(&other).into_bytes(),
                None => Vec::new(),
            };
            let key = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let iv = args
                .pop_front()
                .filter(|v| !matches!(v, Value::Nil))
                .map_or_else(|| "beryllium-iv-01".to_owned(), |v| format_lua_value(&v));
            let mut ks = Sha256::new();
            ks.update(key.as_bytes());
            ks.update(iv.as_bytes());
            let stream = ks.finalize();
            let ct: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ stream[i % stream.len()])
                .collect();
            let mut mv = MultiValue::new();
            mv.push_back(Value::String(lua.create_string(B64.encode(ct))?));
            mv.push_back(Value::String(lua.create_string(&iv)?));
            Ok(mv)
        })?,
    )?;
    crypt.set(
        "decrypt",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let ct_b64 = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let key = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let iv = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let ct = B64
                .decode(ct_b64.as_bytes())
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            let mut ks = Sha256::new();
            ks.update(key.as_bytes());
            ks.update(iv.as_bytes());
            let stream = ks.finalize();
            let pt: Vec<u8> = ct
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ stream[i % stream.len()])
                .collect();
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string(&pt)?,
            )]))
        })?,
    )?;
    g.set("crypt", crypt)?;
    g.set("base64_encode", b64_enc)?;
    g.set("base64_decode", b64_dec)?;

    g.set(
        "lz4compress",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let data = match args.pop_front() {
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                Some(other) => format_lua_value(&other).into_bytes(),
                None => Vec::new(),
            };
            let packed = lz4_flex::block::compress_prepend_size(&data);
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string(&packed)?,
            )]))
        })?,
    )?;
    g.set(
        "lz4decompress",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let data = match args.pop_front() {
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                _ => {
                    return Err(mlua::Error::RuntimeError(
                        "lz4decompress expects bytes".to_owned(),
                    ));
                }
            };
            let raw = lz4_flex::block::decompress_size_prepended(&data)
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            Ok(MultiValue::from_vec(vec![Value::String(
                lua.create_string(&raw)?,
            )]))
        })?,
    )?;

    // 10. Virtual Filesystem Jail Enforced via CapabilityFirewall
    {
        let st = Arc::clone(state);
        g.set(
            "writefile",
            lua.create_function(move |_, (path, content): (String, BString)| {
                st.vfs
                    .write()
                    .write(&st.firewall, &path, content.as_slice())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "readfile",
            lua.create_function(move |lua, path: String| {
                let norm = st
                    .firewall
                    .validate_vfs_relative_path(&path)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let bytes =
                    st.vfs.read().files.get(&norm).cloned().ok_or_else(|| {
                        mlua::Error::RuntimeError(format!("file not found: {norm}"))
                    })?;
                lua.create_string(&bytes)
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "appendfile",
            lua.create_function(move |_, (path, content): (String, BString)| {
                st.vfs
                    .write()
                    .append(&st.firewall, &path, content.as_slice())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "isfile",
            lua.create_function(move |_, path: String| {
                let Ok(norm) = st.firewall.validate_vfs_relative_path(&path) else {
                    return Ok(false);
                };
                Ok(st.vfs.read().files.contains_key(&norm))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "isfolder",
            lua.create_function(move |_, path: String| {
                let Ok(norm) = st.firewall.validate_vfs_relative_path(&path) else {
                    return Ok(false);
                };
                Ok(st.vfs.read().folders.contains(&norm))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "makefolder",
            lua.create_function(move |_, path: String| {
                let norm = st
                    .firewall
                    .validate_vfs_relative_path(&path)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                st.vfs.write().folders.insert(norm);
                Ok(())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "delfile",
            lua.create_function(move |_, path: String| {
                let norm = st
                    .firewall
                    .validate_vfs_relative_path(&path)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let mut vfs = st.vfs.write();
                if let Some(removed) = vfs.files.remove(&norm) {
                    vfs.total_bytes = vfs.total_bytes.saturating_sub(removed.len());
                }
                Ok(())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "delfolder",
            lua.create_function(move |_, path: String| {
                let norm = st
                    .firewall
                    .validate_vfs_relative_path(&path)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let mut vfs = st.vfs.write();
                vfs.folders.remove(&norm);
                let prefix = format!("{norm}/");
                let mut freed = 0usize;
                vfs.files.retain(|k, v| {
                    if k.starts_with(&prefix) {
                        freed += v.len();
                        false
                    } else {
                        true
                    }
                });
                vfs.total_bytes = vfs.total_bytes.saturating_sub(freed);
                Ok(())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "listfiles",
            lua.create_function(move |lua, folder: Option<String>| {
                let prefix = match folder {
                    Some(f) if !f.is_empty() => format!(
                        "{}/",
                        st.firewall
                            .validate_vfs_relative_path(&f)
                            .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?
                    ),
                    _ => String::new(),
                };
                let tbl = lua.create_table()?;
                let mut idx = 1usize;
                for key in st.vfs.read().files.keys() {
                    if key.starts_with(&prefix) {
                        tbl.set(idx, key.as_str())?;
                        idx += 1;
                    }
                }
                Ok(tbl)
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "loadfile",
            lua.create_function(move |lua, path: String| {
                let norm = st
                    .firewall
                    .validate_vfs_relative_path(&path)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let bytes =
                    st.vfs.read().files.get(&norm).cloned().ok_or_else(|| {
                        mlua::Error::RuntimeError(format!("file not found: {norm}"))
                    })?;
                if bytes.len() > MAX_SCRIPT_SOURCE_BYTES {
                    return Err(mlua::Error::RuntimeError(
                        "loadfile source exceeded 2 MiB limit".to_owned(),
                    ));
                }
                let src = String::from_utf8_lossy(&bytes).into_owned();
                let func = lua
                    .load(&src)
                    .set_name(format!("@{norm}"))
                    .set_mode(ChunkMode::Text)
                    .into_function()?;
                st.register_exec_fn(&func, false);
                st.script_sources
                    .write()
                    .insert(func.to_pointer().addr(), src);
                Ok(func)
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getcustomasset",
            lua.create_function(move |_, path: String| {
                let norm = st
                    .firewall
                    .validate_vfs_relative_path(&path)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                Ok(format!("rbxasset://beryllium_vfs/{norm}"))
            })?,
        )?;
    }

    // 11. Drawing API
    let drawing = lua.create_table()?;
    {
        let st = Arc::clone(state);
        drawing.set(
            "new",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let kind = args
                    .pop_front()
                    .map_or_else(|| "Square".to_owned(), |v| format_lua_value(&v));
                let obj = lua.create_table()?;
                obj.set("Type", kind)?;
                obj.set("Visible", true)?;
                obj.set("Transparency", 1.0)?;
                obj.set("ZIndex", 0)?;
                obj.set("Thickness", 1.0)?;
                obj.set("Filled", false)?;
                obj.set("Text", "")?;
                obj.set("Size", 14.0)?;
                obj.set("Radius", 16.0)?;
                let st_rem = Arc::clone(&st);
                let ptr = obj.to_pointer().addr();
                let rem_fn = lua.create_function(move |_, _: Value| {
                    st_rem.render_objs.write().remove(&ptr);
                    Ok(())
                })?;
                obj.set("Remove", rem_fn.clone())?;
                obj.set("Destroy", rem_fn)?;
                if st.render_objs.read().len() < MAX_SANDBOX_INSTANCES {
                    st.render_objs.write().insert(ptr);
                }
                Ok(MultiValue::from_vec(vec![Value::Table(obj)]))
            })?,
        )?;
    }
    let fonts_tbl = lua.create_table()?;
    fonts_tbl.set("UI", 0)?;
    fonts_tbl.set("System", 1)?;
    fonts_tbl.set("Plex", 2)?;
    fonts_tbl.set("Monospace", 3)?;
    drawing.set("Fonts", fonts_tbl)?;
    g.set("Drawing", drawing)?;
    {
        let st = Arc::clone(state);
        g.set(
            "isrenderobj",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                let res = if let Some(Value::Table(t)) = args.pop_front() {
                    st.render_objs.read().contains(&t.to_pointer().addr())
                } else {
                    false
                };
                Ok(MultiValue::from_vec(vec![Value::Boolean(res)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "cleardrawcache",
            make_hookable_fn(lua, state, move |_, _| {
                st.render_objs.write().clear();
                Ok(MultiValue::new())
            })?,
        )?;
    }
    g.set(
        "getrenderproperty",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let (Some(Value::Table(t)), Some(k)) = (args.pop_front(), args.pop_front()) else {
                return Ok(MultiValue::from_vec(vec![Value::Nil]));
            };
            let v: Value = t.get(k)?;
            Ok(MultiValue::from_vec(vec![v]))
        })?,
    )?;
    g.set(
        "setrenderproperty",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            if let (Some(Value::Table(t)), Some(k), Some(v)) =
                (args.pop_front(), args.pop_front(), args.pop_front())
            {
                t.set(k, v)?;
            }
            Ok(MultiValue::new())
        })?,
    )?;

    // 12. Signals & Interaction Helpers
    g.set(
        "getconnections",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let tbl = lua.create_table()?;
            if let Some(Value::UserData(ud)) = args.pop_front()
                && let Ok(sig) = ud.borrow::<MockSignal>()
            {
                let entries = sig.inner.connections.lock().clone();
                let mut idx = 1usize;
                for entry in entries {
                    if entry.connected.load(Ordering::Relaxed) {
                        tbl.set(idx, lua.create_userdata(MockConnection { entry })?)?;
                        idx += 1;
                    }
                }
            }
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        })?,
    )?;
    g.set(
        "firesignal",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            if let Some(Value::UserData(ud)) = args.pop_front()
                && let Ok(sig) = ud.borrow::<MockSignal>()
            {
                let pass: Variadic<Value> = args.into_iter().collect();
                fire_signal_inner(lua, &sig.inner, pass)?;
            }
            Ok(MultiValue::new())
        })?,
    )?;
    g.set(
        "replicatesignal",
        make_hookable_fn(lua, state, |_, _| Ok(MultiValue::new()))?,
    )?;
    g.set(
        "fireclickdetector",
        make_hookable_fn(lua, state, |_, _| Ok(MultiValue::new()))?,
    )?;
    g.set(
        "fireproximityprompt",
        make_hookable_fn(lua, state, |_, _| Ok(MultiValue::new()))?,
    )?;
    g.set(
        "firetouchinterest",
        make_hookable_fn(lua, state, |_, _| Ok(MultiValue::new()))?,
    )?;

    // 13. Miscellaneous, GC, Clipboard, HTTP & WebSocket (All Wired to CapabilityFirewall)
    g.set(
        "getgc",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let include_tables = matches!(args.pop_front(), Some(Value::Boolean(true)));
            let tbl = lua.create_table()?;
            let mut idx = 1usize;
            for pair in lua.globals().pairs::<Value, Value>() {
                if let Ok((_, v)) = pair {
                    match &v {
                        Value::Function(_) => {
                            tbl.set(idx, v)?;
                            idx += 1;
                        }
                        Value::Table(_) if include_tables => {
                            tbl.set(idx, v)?;
                            idx += 1;
                        }
                        _ => {}
                    }
                }
            }
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        })?,
    )?;
    g.set(
        "filtergc",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let kind = args
                .pop_front()
                .map(|v| format_lua_value(&v))
                .unwrap_or_default();
            let tbl = lua.create_table()?;
            let mut idx = 1usize;
            for pair in lua.globals().pairs::<Value, Value>() {
                if let Ok((_, v)) = pair {
                    let keep = match kind.as_str() {
                        "function" => matches!(v, Value::Function(_)),
                        "table" => matches!(v, Value::Table(_)),
                        _ => false,
                    };
                    if keep {
                        tbl.set(idx, v)?;
                        idx += 1;
                    }
                }
            }
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        })?,
    )?;
    {
        let st = Arc::clone(state);
        let set_clip = make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
            if let Some(v) = args.pop_front() {
                let text = format_lua_value(&v);
                st.firewall
                    .check_clipboard_write(&text)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                *st.clipboard.lock() = text;
            }
            Ok(MultiValue::new())
        })?;
        g.set("setclipboard", set_clip.clone())?;
        g.set("toclipboard", set_clip)?;
    }
    {
        let st = Arc::clone(state);
        g.set(
            "getclipboard",
            make_hookable_fn(lua, state, move |lua, _| {
                let txt = st.clipboard.lock().clone();
                Ok(MultiValue::from_vec(vec![Value::String(
                    lua.create_string(&txt)?,
                )]))
            })?,
        )?;
    }

    {
        let st = Arc::clone(state);
        let req_fn = make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
            let Some(Value::Table(opts)) = args.pop_front() else {
                return Err(mlua::Error::RuntimeError(
                    "request expects options table".to_owned(),
                ));
            };
            let url: String = opts
                .get::<String>("Url")
                .or_else(|_| opts.get::<String>("url"))
                .unwrap_or_default();
            let method: String = opts
                .get::<String>("Method")
                .or_else(|_| opts.get::<String>("method"))
                .unwrap_or_else(|_| "GET".to_owned());
            st.firewall
                .check_outbound_http(&url, &method)
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;

            let resp = lua.create_table()?;
            resp.set("Success", true)?;
            resp.set("StatusCode", 200)?;
            resp.set("StatusMessage", "OK")?;
            resp.set("Body", "{\"status\":\"sandbox-broker-ok\"}")?;
            resp.set("Headers", lua.create_table()?)?;
            Ok(MultiValue::from_vec(vec![Value::Table(resp)]))
        })?;
        g.set("request", req_fn.clone())?;
        g.set("http_request", req_fn)?;
    }

    let ws_tbl = lua.create_table()?;
    {
        let st = Arc::clone(state);
        ws_tbl.set(
            "connect",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let url = args
                    .pop_front()
                    .map(|v| format_lua_value(&v))
                    .unwrap_or_default();
                st.firewall
                    .check_outbound_http(&url, "GET")
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                let sock = lua.create_table()?;
                let msg_sig = MockSignal {
                    inner: Arc::new(SignalInner::default()),
                };
                let close_sig = MockSignal {
                    inner: Arc::new(SignalInner::default()),
                };
                sock.set("OnMessage", lua.create_userdata(msg_sig)?)?;
                sock.set("OnClose", lua.create_userdata(close_sig)?)?;
                sock.set("Send", lua.create_function(|_, _: Variadic<Value>| Ok(()))?)?;
                sock.set("Close", lua.create_function(|_, _: Value| Ok(()))?)?;
                Ok(MultiValue::from_vec(vec![Value::Table(sock)]))
            })?,
        )?;
    }
    g.set("WebSocket", ws_tbl)?;

    // 14. Debug Library
    let debug_tbl: Table = g.get("debug")?;
    debug_tbl.set(
        "getinfo",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let tbl = lua.create_table()?;
            match args.pop_front() {
                Some(Value::Function(f)) => {
                    let info = f.info();
                    let line_def = i64::try_from(info.line_defined.unwrap_or(0)).unwrap_or(0);
                    tbl.set("what", info.what)?;
                    tbl.set("source", info.source.unwrap_or_default())?;
                    tbl.set("short_src", info.short_src.unwrap_or_default())?;
                    tbl.set("name", info.name.unwrap_or_default())?;
                    tbl.set("currentline", line_def)?;
                    tbl.set("linedefined", line_def)?;
                    tbl.set("nups", 0)?;
                    tbl.set("numparams", 0)?;
                    tbl.set("is_vararg", 0)?;
                    tbl.set("func", f)?;
                }
                Some(Value::Integer(level)) => {
                    let lvl = usize::try_from(level.max(0)).unwrap_or(0);
                    if let Some((nups, nparams, what, src, name)) = lua.inspect_stack(lvl, |dbg| {
                        let st = dbg.stack();
                        let ds = dbg.source();
                        let dn = dbg.names();
                        (
                            st.num_upvalues,
                            st.num_params,
                            ds.what,
                            ds.source
                                .map(std::borrow::Cow::into_owned)
                                .unwrap_or_default(),
                            dn.name
                                .map(std::borrow::Cow::into_owned)
                                .unwrap_or_default(),
                        )
                    }) {
                        tbl.set("what", what)?;
                        tbl.set("source", src)?;
                        tbl.set("name", name)?;
                        tbl.set("nups", nups)?;
                        tbl.set("numparams", nparams)?;
                    }
                }
                _ => {}
            }
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        })?,
    )?;

    {
        let st = Arc::clone(state);
        debug_tbl.set(
            "getconstants",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let tbl = lua.create_table()?;
                if let Some(Value::Function(f)) = args.pop_front() {
                    let ptr = f.to_pointer().addr();
                    if let Some(meta) = st.bytecode_meta.read().get(&ptr) {
                        for (i, c) in meta.constants.iter().enumerate() {
                            tbl.set(i + 1, c.as_str())?;
                        }
                    }
                }
                Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        debug_tbl.set(
            "getconstant",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let (Some(Value::Function(f)), Some(Value::Integer(idx))) =
                    (args.pop_front(), args.pop_front())
                else {
                    return Ok(MultiValue::from_vec(vec![Value::Nil]));
                };
                let ptr = f.to_pointer().addr();
                let guard = st.bytecode_meta.read();
                let found = guard.get(&ptr).and_then(|m| {
                    usize::try_from(idx - 1)
                        .ok()
                        .and_then(|i| m.constants.get(i))
                });
                let out = match found {
                    Some(s) => Value::String(lua.create_string(s)?),
                    None => Value::Nil,
                };
                Ok(MultiValue::from_vec(vec![out]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        debug_tbl.set(
            "setconstant",
            make_hookable_fn(lua, state, move |_, mut args: MultiValue| {
                if let (Some(Value::Function(f)), Some(Value::Integer(idx)), Some(val)) =
                    (args.pop_front(), args.pop_front(), args.pop_front())
                {
                    let ptr = f.to_pointer().addr();
                    if let Some(meta) = st.bytecode_meta.write().get_mut(&ptr)
                        && let Ok(i) = usize::try_from(idx - 1)
                        && i < meta.constants.len()
                    {
                        meta.constants[i] = format_lua_value(&val);
                    }
                }
                Ok(MultiValue::new())
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        debug_tbl.set(
            "getprotos",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let tbl = lua.create_table()?;
                if let Some(Value::Function(f)) = args.pop_front() {
                    let ptr = f.to_pointer().addr();
                    let count = st
                        .bytecode_meta
                        .read()
                        .get(&ptr)
                        .map_or(0, |m| m.proto_count);
                    for i in 1..=count {
                        let stub = lua.create_function(|_, ()| Ok(()))?;
                        st.register_exec_fn(&stub, false);
                        tbl.set(i, stub)?;
                    }
                }
                Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
            })?,
        )?;
    }
    {
        let st = Arc::clone(state);
        debug_tbl.set(
            "getproto",
            make_hookable_fn(lua, state, move |lua, mut args: MultiValue| {
                let _f = args.pop_front();
                let _idx = args.pop_front();
                let activated = matches!(args.pop_front(), Some(Value::Boolean(true)));
                let stub = lua.create_function(|_, ()| Ok(()))?;
                st.register_exec_fn(&stub, false);
                if activated {
                    let tbl = lua.create_table()?;
                    tbl.set(1, stub)?;
                    Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
                } else {
                    Ok(MultiValue::from_vec(vec![Value::Function(stub)]))
                }
            })?,
        )?;
    }
    debug_tbl.set(
        "getupvalues",
        make_hookable_fn(lua, state, |lua, _| {
            Ok(MultiValue::from_vec(vec![Value::Table(
                lua.create_table()?,
            )]))
        })?,
    )?;
    debug_tbl.set(
        "getupvalue",
        make_hookable_fn(lua, state, |_, _| {
            Ok(MultiValue::from_vec(vec![Value::Nil]))
        })?,
    )?;
    debug_tbl.set(
        "setstack",
        make_hookable_fn(lua, state, |_, _| Ok(MultiValue::new()))?,
    )?;
    debug_tbl.set(
        "getstack",
        make_hookable_fn(lua, state, |lua, mut args: MultiValue| {
            let level = match args.pop_front() {
                Some(Value::Integer(l)) => usize::try_from(l.max(0)).unwrap_or(1),
                _ => 1,
            };
            let tbl = lua.create_table()?;
            let _ = lua.inspect_stack(level, |dbg| {
                let st = dbg.stack();
                let _ = tbl.set("numparams", st.num_params);
                let _ = tbl.set("nups", st.num_upvalues);
            });
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        })?,
    )?;
    debug_tbl.set(
        "setstack",
        make_hookable_fn(lua, state, |_, _| Ok(MultiValue::new()))?,
    )?;
    g.set("debug", debug_tbl)?;

    // Task Scheduler
    let task_tbl = lua.create_table()?;
    task_tbl.set(
        "wait",
        make_hookable_fn(lua, state, |_, _| {
            Ok(MultiValue::from_vec(vec![Value::Number(0.016)]))
        })?,
    )?;
    task_tbl.set(
        "spawn",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            if let Some(Value::Function(f)) = args.pop_front() {
                return f.call::<MultiValue>(args);
            }
            Ok(MultiValue::new())
        })?,
    )?;
    task_tbl.set("defer", task_tbl.get::<Function>("spawn")?)?;
    task_tbl.set(
        "delay",
        make_hookable_fn(lua, state, |_, mut args: MultiValue| {
            let _t = args.pop_front();
            if let Some(Value::Function(f)) = args.pop_front() {
                return f.call::<MultiValue>(args);
            }
            Ok(MultiValue::new())
        })?,
    )?;
    g.set("task", task_tbl)?;

    Ok(())
}

fn resolve_target_source(state: &SandboxState, target: &Value) -> Option<String> {
    match target {
        Value::Function(f) => state
            .script_sources
            .read()
            .get(&f.to_pointer().addr())
            .cloned()
            .or_else(|| Some("return function() end".to_owned())),
        Value::UserData(ud) => {
            if let Ok(inst) = ud.borrow::<MockInstance>() {
                inst.inner.source_code.read().clone().or_else(|| {
                    Some(format!(
                        "-- Script: {}\nlocal name = script.Name\nreturn name",
                        inst.inner.name.read()
                    ))
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn compile_and_extract_meta(src: &str) -> Option<CachedBytecodeMeta> {
    let bc = Compiler::new()
        .set_optimization_level(0)
        .set_debug_level(2)
        .compile(src.as_bytes())
        .ok()?;
    let art = decompiler::decompile_bytecode(&bc, TransportCodec::Lz4).ok()?;
    let disasm = art.disasm_payload.decompress_utf8().ok()?;
    let mut constants = Vec::new();
    for line in disasm.lines() {
        let trimmed = line.trim_end();
        if let Some((_, rest)) = trimmed.split_once("; \"")
            && let Some(val) = rest.strip_suffix('"')
        {
            constants.push(val.to_owned());
        }
    }
    Some(CachedBytecodeMeta {
        constants,
        proto_count: art.proto_count.saturating_sub(1),
    })
}

fn format_lua_value(v: &Value) -> String {
    match v {
        Value::Nil => "nil".to_owned(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(i) => i.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.to_string_lossy(),
        Value::Table(t) => format!("table: 0x{:x}", t.to_pointer().addr()),
        Value::Function(f) => format!("function: 0x{:x}", f.to_pointer().addr()),
        Value::Thread(t) => format!("thread: 0x{:x}", t.to_pointer().addr()),
        Value::UserData(ud) => {
            if let Ok(inst) = ud.borrow::<MockInstance>() {
                inst.inner.name.read().clone()
            } else {
                format!("userdata: 0x{:x}", ud.to_pointer().addr())
            }
        }
        Value::Vector(vec) => format!("{}, {}, {}", vec.x(), vec.y(), vec.z()),
        Value::Buffer(buf) => format!("buffer({} bytes)", buf.len()),
        _ => "userdata".to_owned(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    s
}

const SUNC_BENCHMARK_SCRIPT: &str = concat!(
    "local function check(cat, name, fn)\n",
    "    local ok, err = pcall(fn)\n",
    "    if ok then\n",
    "        print(\"[sUNC:PASS] \" .. cat .. \" | \" .. name)\n",
    "    else\n",
    "        print(\"[sUNC:FAIL] \" .. cat .. \" | \" .. name .. \" :: \" .. tostring(err))\n",
    "    end\n",
    "end\n\n",
    "-- 1. Environment\n",
    "check(\"Environment\", \"identifyexecutor\", function()\n",
    "    local n, v = identifyexecutor()\n",
    "    assert(n == \"Beryllium\" and type(v) == \"string\")\n",
    "end)\n",
    "check(\"Environment\", \"getexecutorname\", function() assert(getexecutorname() == \"Beryllium\") end)\n",
    "check(\"Environment\", \"getgenv\", function()\n",
    "    getgenv().__be_sunc_var = 1337\n",
    "    assert(__be_sunc_var == 1337)\n",
    "end)\n",
    "check(\"Environment\", \"getrenv\", function() assert(type(getrenv()) == \"table\" and getrenv() ~= getgenv()) end)\n",
    "check(\"Environment\", \"getsenv\", function() assert(type(getsenv(script)) == \"table\") end)\n",
    "check(\"Environment\", \"gettenv\", function() assert(type(gettenv(coroutine.running())) == \"table\") end)\n",
    "check(\"Environment\", \"getthreadidentity / setthreadidentity\", function()\n",
    "    setthreadidentity(7)\n",
    "    assert(getthreadidentity() == 7)\n",
    "    setthreadidentity(8)\n",
    "    assert(getidentity() == 8)\n",
    "end)\n",
    "check(\"Environment\", \"checkcaller\", function() assert(checkcaller() == true) end)\n",
    "check(\"Environment\", \"getcallingscript\", function() assert(getcallingscript() == script) end)\n\n",
    "-- 2. Closures\n",
    "check(\"Closures\", \"iscclosure\", function() assert(iscclosure(print) == true and iscclosure(function() end) == false) end)\n",
    "check(\"Closures\", \"islclosure\", function() assert(islclosure(function() end) == true and islclosure(print) == false) end)\n",
    "check(\"Closures\", \"isexecutorclosure / checkclosure\", function()\n",
    "    local l = loadstring(\"return 1\")\n",
    "    assert(isexecutorclosure(l) == true and isexecutorclosure(newcclosure(function() end)) == true)\n",
    "    assert(isexecutorclosure(math.abs) == false and checkclosure(l) == true)\n",
    "end)\n",
    "check(\"Closures\", \"newcclosure\", function()\n",
    "    local c = newcclosure(function(a, b) return a + b end)\n",
    "    assert(iscclosure(c) and not islclosure(c) and c(20, 22) == 42)\n",
    "end)\n",
    "check(\"Closures\", \"clonefunction\", function()\n",
    "    local f = newcclosure(function(x) return x * 3 end)\n",
    "    local c = clonefunction(f)\n",
    "    assert(c ~= f and c(7) == 21)\n",
    "end)\n",
    "check(\"Closures\", \"hookfunction / isfunctionhooked / restorefunction\", function()\n",
    "    local target = newcclosure(function(x) return x + 1 end)\n",
    "    local orig = hookfunction(target, function(x) return x * 100 end)\n",
    "    assert(target(3) == 300 and orig(3) == 4 and isfunctionhooked(target))\n",
    "    restorefunction(target)\n",
    "    assert(not isfunctionhooked(target) and target(3) == 4)\n",
    "end)\n",
    "check(\"Closures\", \"getfunctionhash\", function()\n",
    "    local f = loadstring(\"return 123\")\n",
    "    assert(#getfunctionhash(f) == 96)\n",
    "end)\n\n",
    "-- 3. Metatable\n",
    "check(\"Metatable\", \"getrawmetatable (Instance locked)\", function()\n",
    "    assert(getmetatable(game) == \"The metatable is locked\")\n",
    "    local mt = getrawmetatable(game)\n",
    "    assert(type(mt) == \"table\" and type(mt.__index) == \"function\" and type(mt.__namecall) == \"function\")\n",
    "end)\n",
    "check(\"Metatable\", \"setrawmetatable\", function()\n",
    "    local t = setmetatable({}, { __metatable = \"Locked\" })\n",
    "    setrawmetatable(t, { __index = function() return 77 end })\n",
    "    assert(t.anything == 77)\n",
    "end)\n",
    "check(\"Metatable\", \"setreadonly / isreadonly\", function()\n",
    "    local t = { k = 1 }\n",
    "    setreadonly(t, true)\n",
    "    assert(isreadonly(t) == true)\n",
    "    local ok = pcall(function() t.k = 2 end)\n",
    "    assert(not ok)\n",
    "    setreadonly(t, false)\n",
    "    t.k = 9\n",
    "    assert(not isreadonly(t) and t.k == 9)\n",
    "end)\n",
    "check(\"Metatable\", \"hookmetamethod (__index on game)\", function()\n",
    "    local oldIndex\n",
    "    oldIndex = hookmetamethod(game, \"__index\", function(self, key)\n",
    "        if key == \"__BeHookTest\" then return \"Intercepted\" end\n",
    "        return oldIndex(self, key)\n",
    "    end)\n",
    "    assert(game.__BeHookTest == \"Intercepted\" and game.Name == \"Game\")\n",
    "    hookmetamethod(game, \"__index\", oldIndex)\n",
    "end)\n",
    "check(\"Metatable\", \"hookmetamethod (__namecall on game)\", function()\n",
    "    local oldNc\n",
    "    oldNc = hookmetamethod(game, \"__namecall\", function(self, ...)\n",
    "        if getnamecallmethod() == \"GetService\" then\n",
    "            return oldNc(self, ...)\n",
    "        end\n",
    "        return oldNc(self, ...)\n",
    "    end)\n",
    "    assert(game:GetService(\"Players\").ClassName == \"Players\")\n",
    "    hookmetamethod(game, \"__namecall\", oldNc)\n",
    "end)\n",
    "check(\"Metatable\", \"getnamecallmethod / setnamecallmethod\", function()\n",
    "    setnamecallmethod(\"FindFirstChild\")\n",
    "    assert(getnamecallmethod() == \"FindFirstChild\")\n",
    "end)\n\n",
    "-- 4. Instances\n",
    "check(\"Instances\", \"typeof(game) == Instance & type(game) == userdata\", function()\n",
    "    assert(type(game) == \"userdata\" and typeof(game) == \"Instance\")\n",
    "end)\n",
    "check(\"Instances\", \"cloneref / compareinstances\", function()\n",
    "    local p = Instance.new(\"Part\")\n",
    "    local r = cloneref(p)\n",
    "    assert(not rawequal(r, p) and r == p and compareinstances(r, p) == true)\n",
    "end)\n",
    "check(\"Instances\", \"getinstances / getnilinstances\", function()\n",
    "    local p = Instance.new(\"Part\")\n",
    "    assert(#getinstances() > 0 and #getnilinstances() > 0 and p.ClassName == \"Part\")\n",
    "end)\n",
    "check(\"Instances\", \"gethui\", function() assert(gethui().ClassName == \"CoreGui\") end)\n",
    "check(\"Instances\", \"getcallbackvalue / fireclickdetector / fireproximityprompt / firetouchinterest\", function()\n",
    "    assert(type(getcallbackvalue(workspace, \"OnInvoke\")) == \"function\")\n",
    "    fireclickdetector(workspace)\n",
    "    fireproximityprompt(workspace)\n",
    "    firetouchinterest(workspace, workspace, 0)\n",
    "end)\n\n",
    "-- 5. Reflection\n",
    "check(\"Reflection\", \"gethiddenproperty / sethiddenproperty\", function()\n",
    "    assert(sethiddenproperty(workspace, \"StreamingMinRadius\", 64) == true)\n",
    "    local v, ok = gethiddenproperty(workspace, \"StreamingMinRadius\")\n",
    "    assert(ok == true and v == \"64\")\n",
    "end)\n",
    "check(\"Reflection\", \"isscriptable / setscriptable\", function()\n",
    "    assert(isscriptable(workspace, \"Name\") == true)\n",
    "    local prev = setscriptable(workspace, \"SecretProp\", false)\n",
    "    assert(prev == true and isscriptable(workspace, \"SecretProp\") == false)\n",
    "    setscriptable(workspace, \"SecretProp\", true)\n",
    "end)\n\n",
    "-- 6. Cache\n",
    "check(\"Cache\", \"cache.invalidate / iscached / replace\", function()\n",
    "    local f = Instance.new(\"Folder\")\n",
    "    assert(cache.iscached(f) == true)\n",
    "    cache.invalidate(f)\n",
    "    assert(cache.iscached(f) == false)\n",
    "    cache.replace(f, Instance.new(\"Part\"))\n",
    "end)\n\n",
    "-- 7. Scripts\n",
    "check(\"Scripts\", \"loadstring\", function()\n",
    "    local fn, err = loadstring(\"return 6 * 7\", \"=sunc_load\")\n",
    "    assert(fn and not err and fn() == 42, \"loadstring failed: \" .. tostring(err))\n",
    "end)\n",
    "check(\"Scripts\", \"getscripts / getrunningscripts / getloadedmodules\", function()\n",
    "    local s, r, m = getscripts(), getrunningscripts(), getloadedmodules()\n",
    "    assert(#s > 0 and #r > 0 and #m > 0, string.format(\"counts s=%d r=%d m=%d\", #s, #r, #m))\n",
    "end)\n",
    "check(\"Scripts\", \"getscriptbytecode / getscripthash / getscriptclosure\", function()\n",
    "    local plrs = game:GetService(\"Players\")\n",
    "    local lp = plrs.LocalPlayer\n",
    "    local ch = lp and lp.Character\n",
    "    local anim = ch and ch:FindFirstChild(\"Animate\")\n",
    "    assert(anim ~= nil, \"Animate LocalScript missing under LocalPlayer.Character\")\n",
    "    local bc = getscriptbytecode(anim)\n",
    "    local h = getscripthash(anim)\n",
    "    local cl = getscriptclosure(anim)\n",
    "    assert(type(bc) == \"string\" and #bc > 8, \"invalid bytecode len=\" .. tostring(bc and #bc))\n",
    "    assert(type(h) == \"string\" and #h == 96, \"invalid sha384 len=\" .. tostring(h and #h))\n",
    "    assert(type(cl) == \"function\" and type(cl()) == \"function\", \"getscriptclosure did not return outer fn\")\n",
    "end)\n",
    "check(\"Scripts\", \"getscriptfromthread\", function()\n",
    "    local th = getscriptfromthread(coroutine.running())\n",
    "    assert(th == script, \"expected script, got \" .. tostring(th))\n",
    "end)\n",
    "check(\"Scripts\", \"decompile (CFG/SSA LBC v14)\", function()\n",
    "    local fn = loadstring(\"local damage = 42 local total = damage + 8 return damage, total\", \"=sunc_dec\")\n",
    "    local out = decompile(fn)\n",
    "    assert(type(out) == \"string\", \"decompile returned non-string\")\n",
    "    assert(out:find(\"damage\") ~= nil and out:find(\"42\") ~= nil, \"missing 'damage'/'42' in decompile output:\\n\" .. out)\n",
    "end)\n\n",
    "-- 8. Cryptography\n",
    "check(\"Cryptography\", \"crypt.base64encode / base64decode\", function()\n",
    "    local enc = crypt.base64encode(\"Beryllium-100\")\n",
    "    assert(crypt.base64decode(enc) == \"Beryllium-100\" and base64_decode(base64_encode(\"ok\")) == \"ok\")\n",
    "end)\n",
    "check(\"Cryptography\", \"crypt.hash (sha256/sha384/sha512)\", function()\n",
    "    assert(#crypt.hash(\"be\", \"sha256\") == 64 and #crypt.hash(\"be\", \"sha384\") == 96 and #crypt.hash(\"be\", \"sha512\") == 128)\n",
    "end)\n",
    "check(\"Cryptography\", \"crypt.generatebytes / generatekey\", function()\n",
    "    assert(#crypt.base64decode(crypt.generatebytes(24)) == 24 and #crypt.generatekey() > 0)\n",
    "end)\n",
    "check(\"Cryptography\", \"crypt.encrypt / decrypt\", function()\n",
    "    local k = crypt.generatekey()\n",
    "    local ct, iv = crypt.encrypt(\"TopSecretLuau\", k)\n",
    "    assert(crypt.decrypt(ct, k, iv) == \"TopSecretLuau\")\n",
    "end)\n\n",
    "-- 9. Filesystem\n",
    "check(\"Filesystem\", \"makefolder / writefile / readfile / appendfile / listfiles / loadfile / del\", function()\n",
    "    makefolder(\"sunc_ws\")\n",
    "    assert(isfolder(\"sunc_ws\"))\n",
    "    writefile(\"sunc_ws/mod.luau\", \"return 100\")\n",
    "    assert(isfile(\"sunc_ws/mod.luau\") and readfile(\"sunc_ws/mod.luau\") == \"return 100\")\n",
    "    appendfile(\"sunc_ws/mod.luau\", \" + 23\")\n",
    "    assert(loadfile(\"sunc_ws/mod.luau\")() == 123 and #listfiles(\"sunc_ws\") == 1)\n",
    "    assert(getcustomasset(\"sunc_ws/mod.luau\") == \"rbxasset://beryllium_vfs/sunc_ws/mod.luau\")\n",
    "    delfile(\"sunc_ws/mod.luau\")\n",
    "    delfolder(\"sunc_ws\")\n",
    "    assert(not isfile(\"sunc_ws/mod.luau\") and not isfolder(\"sunc_ws\"))\n",
    "end)\n",
    "check(\"Filesystem\", \"VFS Capability Firewall (blocks .. traversal & .exe)\", function()\n",
    "    local ok1 = pcall(writefile, \"../escape.txt\", \"x\")\n",
    "    local ok2 = pcall(writefile, \"payload.exe\", \"x\")\n",
    "    assert(not ok1 and not ok2)\n",
    "end)\n\n",
    "-- 10. Drawing\n",
    "check(\"Drawing\", \"Drawing.new / Fonts / isrenderobj / get/setrenderproperty / cleardrawcache\", function()\n",
    "    local sq = Drawing.new(\"Square\")\n",
    "    assert(isrenderobj(sq) == true and Drawing.Fonts.Monospace == 3)\n",
    "    setrenderproperty(sq, \"Visible\", false)\n",
    "    assert(getrenderproperty(sq, \"Visible\") == false)\n",
    "    cleardrawcache()\n",
    "    assert(isrenderobj(sq) == false)\n",
    "end)\n\n",
    "-- 11. Signals\n",
    "check(\"Signals\", \"getconnections / firesignal / Connect / Disable / Enable / Disconnect\", function()\n",
    "    local hits = 0\n",
    "    local conn = game.Changed:Connect(function(prop) if prop == \"Gravity\" then hits += 1 end end)\n",
    "    assert(#getconnections(game.Changed) >= 1)\n",
    "    firesignal(game.Changed, \"Gravity\")\n",
    "    conn:Disable()\n",
    "    firesignal(game.Changed, \"Gravity\")\n",
    "    conn:Enable()\n",
    "    firesignal(game.Changed, \"Gravity\")\n",
    "    conn:Disconnect()\n",
    "    assert(hits == 2)\n",
    "end)\n",
    "check(\"Signals\", \"replicatesignal\", function() replicatesignal(game.Changed) end)\n\n",
    "-- 12. WebSocket\n",
    "check(\"WebSocket\", \"WebSocket.connect / Send / Close / OnMessage\", function()\n",
    "    local ws = WebSocket.connect(\"wss://getbe.org/ws\")\n",
    "    assert(typeof(ws.OnMessage) == \"RBXScriptSignal\")\n",
    "    ws:Send(\"ping\")\n",
    "    ws:Close()\n",
    "end)\n\n",
    "-- 13. Debug\n",
    "check(\"Debug\", \"debug.getinfo (function & stack level)\", function()\n",
    "    local info = debug.getinfo(loadstring(\"return 1\"))\n",
    "    local st = debug.getinfo(1)\n",
    "    assert(info.what == \"Lua\" and type(st.what) == \"string\")\n",
    "end)\n",
    "check(\"Debug\", \"debug.getconstants / getconstant / setconstant\", function()\n",
    "    local f = loadstring(\"return 'BerylliumConstant'\")\n",
    "    local ks = debug.getconstants(f)\n",
    "    assert(#ks >= 1 and debug.getconstant(f, 1) == \"BerylliumConstant\")\n",
    "    debug.setconstant(f, 1, \"Patched\")\n",
    "    assert(debug.getconstant(f, 1) == \"Patched\")\n",
    "end)\n",
    "check(\"Debug\", \"debug.getprotos / getproto\", function()\n",
    "    local f = loadstring(\"local function inner() return 1 end return inner\")\n",
    "    assert(#debug.getprotos(f) >= 1 and type(debug.getproto(f, 1)) == \"function\")\n",
    "end)\n",
    "check(\"Debug\", \"debug.getupvalues / getupvalue / setupvalue / getstack / setstack\", function()\n",
    "    assert(type(debug.getupvalues(print)) == \"table\")\n",
    "    assert(type(debug.getstack(1)) == \"table\")\n",
    "    debug.setupvalue(print, 1, nil)\n",
    "    debug.setstack(1, 1, nil)\n",
    "end)\n\n",
    "-- 14. Miscellaneous\n",
    "check(\"Miscellaneous\", \"lz4compress / lz4decompress\", function()\n",
    "    local raw = string.rep(\"BerylliumLuau\", 16)\n",
    "    local packed = lz4compress(raw)\n",
    "    assert(#packed < #raw and lz4decompress(packed, #raw) == raw)\n",
    "end)\n",
    "check(\"Miscellaneous\", \"getgc / filtergc\", function()\n",
    "    assert(#getgc(true) > 0 and #filtergc(\"function\") > 0)\n",
    "end)\n",
    "check(\"Miscellaneous\", \"setclipboard / getclipboard\", function()\n",
    "    setclipboard(\"getBe.org\")\n",
    "    assert(getclipboard() == \"getBe.org\")\n",
    "end)\n",
    "check(\"Miscellaneous\", \"request / http_request & Webhook Guard\", function()\n",
    "    local ok_req = request({ Url = \"https://getbe.org/api/status\", Method = \"GET\" })\n",
    "    assert(ok_req.Success and ok_req.StatusCode == 200)\n",
    "    local blocked = pcall(http_request, { Url = \"https://discord.com/api/webhooks/1/abc\", Method = \"POST\" })\n",
    "    assert(not blocked)\n",
    "end)\n",
    "check(\"Miscellaneous\", \"task.spawn / task.defer / task.delay / task.wait\", function()\n",
    "    local ran = false\n",
    "    task.spawn(function(v) ran = v end, true)\n",
    "    assert(ran and task.wait(0) >= 0)\n",
    "end)\n"
);

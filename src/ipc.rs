use std::{
    collections::HashMap,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use beryllium_plug::{
    BeTransportVTable, CompactHeader, Plug, PlugConfig, PlugEvent, PlugFrame, PlugGate,
    PlugStatsSnapshot,
};
use flume::{Receiver, Sender};
use parking_lot::Mutex;

use crate::{
    bridge_inspector::BridgeInspector,
    bridge_trust::{BinaryTrustReport, BridgeTrust, TrustPolicy},
    error::BerylliumError,
    friction_gate::FrictionGate,
};

/// Identifier for an active bridge plug slot inside [`BridgeHub`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlugId(pub u64);

/// Isolated child-process bridge running an untrusted/community DLL outside Beryllium's memory.
pub struct SandboxedWorkerHandle {
    pub plug_id: PlugId,
    pub binary_report: BinaryTrustReport,
    child: Child,
}

impl SandboxedWorkerHandle {
    /// Terminates and reaps the child worker process.
    pub fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SandboxedWorkerHandle {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Central host manager for Beryllium bridge plugs, trust policies, friction approvals, and inspection.
pub struct BridgeHub {
    next_id: AtomicU64,
    plugs: Mutex<HashMap<PlugId, Plug>>,
    trust: Arc<BridgeTrust>,
    friction: Arc<FrictionGate>,
    inspector: Arc<BridgeInspector>,
    event_tx: Sender<PlugEvent>,
    event_rx: Receiver<PlugEvent>,
}

impl BridgeHub {
    /// Creates a new [`BridgeHub`] with the supplied [`TrustPolicy`].
    #[must_use]
    pub fn new(policy: TrustPolicy) -> Self {
        let friction = Arc::new(FrictionGate::new());
        let inspector = Arc::new(BridgeInspector::new());
        let trust = Arc::new(BridgeTrust::new(
            policy,
            Arc::clone(&friction),
            Arc::clone(&inspector),
        ));
        let (event_tx, event_rx) = flume::bounded(256);

        Self {
            next_id: AtomicU64::new(1),
            plugs: Mutex::new(HashMap::new()),
            trust,
            friction,
            inspector,
            event_tx,
            event_rx,
        }
    }

    /// Opens a plug for any supported URI (`pipe://`, `shm://`, `tcp://`, `http://`, `ws://`, `unix://`, `udp://`).
    ///
    /// # Errors
    /// Returns [`BerylliumError::BridgeTrust`] or [`BerylliumError::Plug`].
    pub fn open_plug(&self, uri: &str, config: PlugConfig) -> Result<PlugId, BerylliumError> {
        self.trust.validate_uri(uri)?;
        let gate: Arc<dyn PlugGate> = Arc::clone(&self.trust) as Arc<dyn PlugGate>;
        let plug = Plug::open_with_hooks(uri, config, gate, Some(self.event_tx.clone()))?;
        let id = PlugId(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.plugs.lock().insert(id, plug);
        Ok(id)
    }

    /// Opens a plug backed by a C/C++ [`BeTransportVTable`] subject to [`BridgeTrust`] and inspection.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Plug`] if the vtable is invalid.
    pub fn open_custom_plug(
        &self,
        label: &str,
        vtable: BeTransportVTable,
        config: PlugConfig,
    ) -> Result<PlugId, BerylliumError> {
        let gate: Arc<dyn PlugGate> = Arc::clone(&self.trust) as Arc<dyn PlugGate>;
        let plug = Plug::open_custom(label, vtable, config, gate, Some(self.event_tx.clone()))?;
        let id = PlugId(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.plugs.lock().insert(id, plug);
        Ok(id)
    }

    /// Verifies a native community DLL/SO/DYLIB via SHA-256 + `goblin`, opens a dedicated IPC plug,
    /// and launches `worker_exe` inside a clean environment (`env_clear`) with no console window.
    ///
    /// The caller can wrap the returned `SandboxedWorkerHandle`'s child PID into `kernel_sandbox.rs`
    /// Job Objects / seccomp / Seatbelt immediately.
    ///
    /// # Errors
    /// Returns [`BerylliumError`] if binary verification, plug binding, or process spawning fails.
    pub fn launch_sandboxed_dll_worker(
        &self,
        worker_exe: &Path,
        dll_path: &Path,
        plug_uri: &str,
        config: PlugConfig,
    ) -> Result<SandboxedWorkerHandle, BerylliumError> {
        let report = self.trust.verify_native_binary(dll_path)?;
        if !report.is_shared_lib {
            return Err(BerylliumError::BridgeTrust(format!(
                "{} is not a shared library / DLL",
                dll_path.display()
            )));
        }

        let plug_id = self.open_plug(plug_uri, config)?;

        let mut cmd = Command::new(worker_exe);
        cmd.env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .arg("--plug-uri")
            .arg(plug_uri)
            .arg("--dll-path")
            .arg(dll_path)
            .arg("--sha256")
            .arg(&report.sha256_hex);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                self.close_plug(plug_id);
                return Err(BerylliumError::Sandbox(format!(
                    "failed to spawn sandboxed bridge worker {}: {err}",
                    worker_exe.display()
                )));
            }
        };

        Ok(SandboxedWorkerHandle {
            plug_id,
            binary_report: report,
            child,
        })
    }

    /// Sends raw bytes through `plug_id` on the default channel.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Plug`] if the plug ID is missing or transmission fails.
    pub fn send_bytes(&self, plug_id: PlugId, bytes: &[u8]) -> Result<(), BerylliumError> {
        let guard = self.plugs.lock();
        let Some(plug) = guard.get(&plug_id) else {
            return Err(BerylliumError::Plug(beryllium_plug::PlugError::Closed));
        };
        plug.send(bytes)?;
        Ok(())
    }

    /// Sends raw bytes with explicit [`CompactHeader`] metadata.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Plug`] if the plug ID is missing or transmission fails.
    pub fn send_bytes_ex(
        &self,
        plug_id: PlugId,
        header: CompactHeader,
        bytes: &[u8],
    ) -> Result<(), BerylliumError> {
        let guard = self.plugs.lock();
        let Some(plug) = guard.get(&plug_id) else {
            return Err(BerylliumError::Plug(beryllium_plug::PlugError::Closed));
        };
        plug.send_ex(header, bytes)?;
        Ok(())
    }

    /// Non-blocking drain of up to `max_frames` inbound frames from `plug_id` (safe for the GUI frame loop).
    #[must_use]
    pub fn drain_frames(&self, plug_id: PlugId, max_frames: usize) -> Vec<PlugFrame> {
        let mut out = Vec::new();
        let guard = self.plugs.lock();
        let Some(plug) = guard.get(&plug_id) else {
            return out;
        };
        for _ in 0..max_frames {
            match plug.try_recv() {
                Some(frame) => out.push(frame),
                None => break,
            }
        }
        out
    }

    /// Waits up to `timeout` for a single inbound frame on `plug_id`.
    ///
    /// # Errors
    /// Returns [`BerylliumError::Plug`] on timeout or closure.
    pub fn recv_timeout(
        &self,
        plug_id: PlugId,
        timeout: Duration,
    ) -> Result<PlugFrame, BerylliumError> {
        let guard = self.plugs.lock();
        let Some(plug) = guard.get(&plug_id) else {
            return Err(BerylliumError::Plug(beryllium_plug::PlugError::Closed));
        };
        Ok(plug.recv_timeout(timeout)?)
    }

    /// Drains plug lifecycle events and forwards them to [`BridgeInspector`].
    #[must_use]
    pub fn poll_events(&self) -> Vec<PlugEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.event_rx.try_recv() {
            self.inspector.record_event(ev.clone());
            out.push(ev);
        }
        out
    }

    /// Returns throughput and connectivity stats for `plug_id`.
    #[must_use]
    pub fn plug_stats(&self, plug_id: PlugId) -> Option<PlugStatsSnapshot> {
        self.plugs.lock().get(&plug_id).map(Plug::stats)
    }

    /// Closes and removes a plug by ID.
    pub fn close_plug(&self, plug_id: PlugId) {
        if let Some(plug) = self.plugs.lock().remove(&plug_id) {
            plug.close();
        }
    }

    /// Accessor for the shared [`BridgeTrust`] policy engine.
    #[must_use]
    pub fn trust(&self) -> &Arc<BridgeTrust> {
        &self.trust
    }

    /// Accessor for the shared [`FrictionGate`].
    #[must_use]
    pub fn friction(&self) -> &Arc<FrictionGate> {
        &self.friction
    }

    /// Accessor for the shared [`BridgeInspector`].
    #[must_use]
    pub fn inspector(&self) -> &Arc<BridgeInspector> {
        &self.inspector
    }
}

impl Default for BridgeHub {
    fn default() -> Self {
        Self::new(TrustPolicy::default())
    }
}
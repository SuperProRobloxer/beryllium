use std::{
    collections::VecDeque,
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use beryllium_plug::{CompactHeader, PlugEvent, PlugFrame};
use parking_lot::Mutex;

const MAX_CAPTURED_PACKETS: usize = 512;
const MAX_EVENTS: usize = 256;
const HEX_PREVIEW_BYTES: usize = 32;

/// Direction of an inspected byte frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    Rx,
    Tx,
}

/// Lightweight metadata + hex preview captured for each inspected frame.
#[derive(Debug, Clone)]
pub struct InspectedPacket {
    pub seq: u64,
    pub direction: TrafficDirection,
    pub peer_label: String,
    pub channel: u16,
    pub flags: u8,
    pub meta: u16,
    pub payload_len: usize,
    pub hex_preview: String,
    pub timestamp: Instant,
}

/// Lock-free counter + bounded ring log for inspecting bridge plug traffic in the GUI.
pub struct BridgeInspector {
    next_seq: AtomicU64,
    total_rx_bytes: AtomicU64,
    total_tx_bytes: AtomicU64,
    packets: Mutex<VecDeque<InspectedPacket>>,
    events: Mutex<VecDeque<(Instant, PlugEvent)>>,
}

impl BridgeInspector {
    /// Creates a new [`BridgeInspector`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            total_rx_bytes: AtomicU64::new(0),
            total_tx_bytes: AtomicU64::new(0),
            packets: Mutex::new(VecDeque::with_capacity(MAX_CAPTURED_PACKETS)),
            events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS)),
        }
    }

    /// Records an inbound frame without cloning its full payload.
    pub fn record_rx(&self, peer_label: &str, frame: &PlugFrame) {
        let bytes = frame.as_bytes();
        self.total_rx_bytes
            .fetch_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.push_packet(TrafficDirection::Rx, peer_label, frame.header, bytes);
    }

    /// Records an outbound frame without cloning its full payload.
    pub fn record_tx(&self, peer_label: &str, header: CompactHeader, payload: &[u8]) {
        self.total_tx_bytes.fetch_add(
            u64::try_from(payload.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.push_packet(TrafficDirection::Tx, peer_label, header, payload);
    }

    /// Records a plug lifecycle event.
    pub fn record_event(&self, ev: PlugEvent) {
        let mut guard = self.events.lock();
        if guard.len() >= MAX_EVENTS {
            guard.pop_front();
        }
        guard.push_back((Instant::now(), ev));
    }

    /// Returns total RX and TX payload bytes seen across inspected plugs.
    #[must_use]
    pub fn totals(&self) -> (u64, u64) {
        (
            self.total_rx_bytes.load(Ordering::Relaxed),
            self.total_tx_bytes.load(Ordering::Relaxed),
        )
    }

    /// Copies the most recent packets for UI rendering.
    #[must_use]
    pub fn snapshot_packets(&self) -> Vec<InspectedPacket> {
        self.packets.lock().iter().cloned().collect()
    }

    /// Drains queued lifecycle events.
    #[must_use]
    pub fn drain_events(&self) -> Vec<(Instant, PlugEvent)> {
        self.events.lock().drain(..).collect()
    }

    /// Clears captured packet history.
    pub fn clear(&self) {
        self.packets.lock().clear();
        self.events.lock().clear();
    }

    fn push_packet(
        &self,
        direction: TrafficDirection,
        peer_label: &str,
        header: CompactHeader,
        payload: &[u8],
    ) {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let entry = InspectedPacket {
            seq,
            direction,
            peer_label: peer_label.to_owned(),
            channel: header.channel,
            flags: header.flags,
            meta: header.meta,
            payload_len: payload.len(),
            hex_preview: format_hex_preview(payload),
            timestamp: Instant::now(),
        };

        let mut guard = self.packets.lock();
        if guard.len() >= MAX_CAPTURED_PACKETS {
            guard.pop_front();
        }
        guard.push_back(entry);
    }
}

impl Default for BridgeInspector {
    fn default() -> Self {
        Self::new()
    }
}

fn format_hex_preview(bytes: &[u8]) -> String {
    let preview_len = bytes.len().min(HEX_PREVIEW_BYTES);
    let mut out = String::with_capacity(preview_len * 3 + 4);
    for (idx, b) in bytes[..preview_len].iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    if bytes.len() > HEX_PREVIEW_BYTES {
        out.push_str(" ...");
    }
    out
}
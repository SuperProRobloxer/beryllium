# ◆ Beryllium Workstation

**Free, Open-Source, High-Performance Luau IDE, Bytecode Pipeline & Sandboxed Execution Deck**

[![License: GPL-3.0 + Bridge Exception](https://img.shields.io/badge/License-GPL--3.0%20%2B%20Bridge%20Exception-4ADE80.svg)](LICENSE)
[![sUNC Score: 96%](https://img.shields.io/badge/sUNC%20Coverage-96%25-4ADE80.svg)](#sunc--isolated-mlua-sandbox)
[![Footprint: 13.5 MB](https://img.shields.io/badge/Binary%20Size-13.5%20MB-60A5FA.svg)](#performance--resource-footprint)
[![RAM Usage: <100 MB](https://img.shields.io/badge/Memory%20Usage-%3C100%20MB%20Idle%20%26%20Active-60A5FA.svg)](#performance--resource-footprint)
[![Built with Rust](https://img.shields.io/badge/Core-Rust%202024%20%2B%20Luau%20v14-FDBA74.svg)](#tech-stack)

**Official Domain:** · **License:** GNU GPL-3.0 with `bridge_api.h` Free Community Bridge Exception

> **Scope & Affiliation Notice:** Beryllium is engineered strictly for local **Roblox Studio** (`RobloxStudioBeta`) development, toolbox auditing, and isolated `mlua` Luau sandboxes. The Beryllium maintainers have zero affiliation with, and neither host nor endorse, any third-party bridges targeting the live player client (`RobloxPlayerBeta`).

---

## Why Beryllium?

Most script workspaces and executors rely on bloated Electron/WebView2 or .NET/C# shells that consume 400–900+ MB of RAM, spawn slow external CLI compilers, and trust untrusted code by default.

**Beryllium** is written in native **Rust** with an embedded **C++ Luau** engine and a hardware-accelerated **Liquid Glass (`eframe`/`egui`)** interface—delivering a full workstation inside a single **13.5 MB portable `.exe`** while staying **under 100 MB of RAM both on idle and under active workloads**.

---

## Performance & Resource Footprint

| Metric | Beryllium (`--release`) | Typical Electron / .NET Workstations |
| :--- | :--- | :--- |
| **Install Footprint** | **~13.5 MB** portable `.exe` (no installer bloat) | 120 – 450+ MB |
| **RAM Usage (Idle & Active)** | **< 100 MB** total | 350 – 950+ MB |
| **Luau Compile + Compress** | **Sub-millisecond** (`~350 – 750 µs` typical) | 15 – 80 ms (subprocess IPC) |
| **Bytecode Disasm & Decompile** | **Sub-millisecond** (`~50 – 250 µs` typical) | 50 – 500+ ms |
| **UI Rendering** | **100+ FPS** GPU-accelerated (`glow` OpenGL), ~0% idle CPU | Heavy Chromium / WPF overhead |

---

## Core Features

### 1. Liquid Glass IDE & Roblox Studio Editor
* **Unified Smoked-Obsidian Liquid Glass:** Hardware-accelerated translucent panels, subtle pointer parallax, always-on-top compact cursor highlight, smooth boot/tab/exit transitions, and custom vector icons (`0` bitmap/emoji bloat).
* **Authentic Roblox Studio Color Scheme:** Full context-aware highlighting for keywords, functions, `:Methods`, `.Properties`, Roblox globals, strings, numbers, and comments—paired with a live **right-side code minimap**.
* **Ergonomic Workspace:** Resizable Explorer sidebar, draggable terminal splitter, double-click tab renaming, live `Ln, Col` tracking, **1.5s debounced auto-save** + file deletion in `./workspace/`, and color-coded terminal output (**Green** OK · **Red** Error · **Yellow** Warning · **White** Print/Info) with search and severity filters.

### 2. Custom Luau Compiler, Compression & CFG/SSA Decompiler
* **In-Process Luau v14 Compiler:** Uses Roblox's official Luau compiler (`O0` / `O1` / `O2`) directly in memory with zero process-spawning overhead.
* **Zero-Allocation Streaming Lexer & `rayon` Parallelism:** Strips comments/whitespace while preserving 1:1 line mappings, prunes dead branches, folds constants, and parallelizes multi-megabyte script scans across all CPU cores.
* **Dual-Codec Memory Compression (`LZ4` + `Zstd`):** Automatically selects `LZ4` ($\le 64\text{ KiB}$) for sub-millisecond transport or `Zstd` ($> 64\text{ KiB}$) for huge scripts, immediately dropping raw multi-MB buffers from RAM with SHA-256 integrity checks.
* **Production CFG/SSA Bytecode Decompiler (LBC v3–v14):** Zero-copy `Cow<'a, str>` string interning, Cooper–Harvey–Kennedy post-dominator control-flow recovery (`if/elseif/else`, `while`, `repeat..until`, numeric/generic `for`), short-circuit boolean folding, compound assignments (`+=`, `-=`), and a fixed 256-slot panic-proof register file.

### 3. 96% sUNC & Isolated `mlua` Sandbox
* **High Compatibility Out of the Box:** Delivers **96% sUNC** coverage across 14 core libraries (`Environment`, `Closures`, `Metatable`, `Instances`, `Reflection`, `Cache`, `Scripts`, `Cryptography`, `Filesystem`, `Drawing`, `Signals`, `WebSocket`, `Debug`, and `Miscellaneous`).
* **Hardened Runtime Quotas:** Every script executes inside a headless `mlua` Luau VM with a strict **64 MiB memory cap** and **500 ms interrupt watchdog**—preventing infinite loops or memory bombs from freezing the workstation.
* **Built-In Live Benchmark & Demo Card:** Inspect category-by-category sUNC pass/fail breakdowns, view deep failure diagnostics, and run read-only live samples directly inside the `sUNC` tab.

### 4. Dual-Stage Deobfuscator, Backdoor Auditor & Static Analyzer
* **Real-Time AST Static Analyzer (`full_moon`):** Instant syntax diagnostics, security alerts (`getfenv`, `loadstring`, `HttpService`, numeric `require(assetId)`), and a hot-loop performance heatmap (uncached `:GetService()`, loop string concatenation, loop `Instance.new` parenting).
* **Stage 1 — Iterative Fixed-Point Static Deobfuscation:**
  * Decodes `\104\116\116\112`, `\x68`, `\u{68}` string escapes and hex/binary literals.
  * Folds `string.*`, `table.concat`, `bit32.*`, `math.*`, `tonumber`, and constant/table propagation across up to 10 converging passes.
  * Unflattens `while true` state-machine control flow into clean sequential code, prunes opaque predicates, eliminates dead stores, and renames obfuscated identifiers (`lIllIlIl`, `_0x4f2a`) into semantic names (`players_1`, `http_service_1`).
* **Stage 2 — Dynamic `mlua` Honeypot Unpacking:** Executes obfuscated or VM-packed scripts in a locked Honeypot VM with recursive Roblox proxy objects to intercept decrypted strings, hidden URLs, `require(assetId)` calls, remotes, and dynamic `loadstring` payloads—producing a **0–100 Backdoor Risk Score & Audit Report**.

### 5. Zero-Trust Security Architecture
* **OS-Kernel Process Isolation (`kernel_sandbox`):**
  * **Windows:** Live Win32 `JobObject` (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit = 1`, `BasicUIRestrictions`), Restricted Low-Integrity Token (`WinLowLabelSid`), and `AppContainer` (`Beryllium.IsolatedWorker.v1` with **0 network capabilities**).
  * **macOS / Linux:** Encapsulated Apple Seatbelt (`sandbox_init`) and Linux Namespaces (`CLONE_NEWNET`) + Landlock LSM profiles.
* **Rust Capability Firewall (`firewall`):**
  * **Canonicalized VFS Jail:** Confines filesystem operations inside `./workspace/<script_hash>/`, blocking `..` traversal, UNC paths, NTFS Alternate Data Streams (`:`), symlinks/junctions, and 30 executable/script-dropper extensions (`.exe`, `.bat`, `.ps1`, `.dll`, `.lnk`, etc.).
  * **Outbound HTTP & SSRF Guard:** Blocks Discord/Telegram/Slack webhooks, pastebin `POST` exfiltration, loopback (`127.0.0.1`, `::1`), RFC-1918 LAN ranges, and cloud metadata endpoints (`169.254.169.254`).
  * **Privacy & Purchase Guards:** Intercepts unauthorized `MarketplaceService` Robux prompts, blocks shell-injection clipboard hijacking, and spoofs deterministic per-script virtual HWIDs (`gethwid()`).

---

## Project Structure

```text
beryllium/
├── Cargo.toml                  # Lean dependencies & optimized release profile
├── LICENSE                     # Verbatim GNU GPL-3.0
├── EXCEPTION.txt               # GPL-3.0 Section 7 Free Community Bridge Exception
├── include/
│   └── bridge_api.h            # Public C/C++ plugin ABI boundary
├── themes/
│   └── fluent-obsidian.toml    # Smoked obsidian Liquid Glass theme config
├── bridges/
│   ├── bridge.manifest.toml    # Bridge capabilities & trust config
│   └── scripts/                # PowerShell GPL-3.0 lint & local build scripts
└── src/
    ├── main.rs                 # Entry point, SHA-256 self-hash, window vibrancy & panic logger
    ├── app.rs                  # Liquid Glass UI, Explorer, Terminal, Editor & tabs
    ├── theme.rs                # Vector icons, animated Be atom, gradients & SDF taskbar icon
    ├── highlighter.rs          # Roblox Studio color scheme syntax highlighter
    ├── analyzer.rs             # Real-time full_moon AST & performance heatmap
    ├── compiler.rs             # Streaming lexer, minifier, LZ4/Zstd & Luau bytecode compiler
    ├── decompiler.rs           # LBC v3–v14 disassembler & CFG/SSA Luau decompiler
    ├── deobfuscator.rs         # Stage 1 static + Stage 2 Honeypot backdoor auditor
    ├── sandbox.rs              # Isolated mlua VM & 96% sUNC runtime
    ├── firewall.rs             # VFS jail, SSRF/Webhook, Robux, Clipboard & HWID firewall
    ├── kernel_sandbox.rs       # Windows AppContainer/JobObject/Low-IL & POSIX probes
    └── error.rs                # Typed error handling (thiserror)
```

---

## Building From Source (Windows 10/11)

### Prerequisites
1. **Microsoft Visual Studio** (2022 or newer) with the **"Desktop development with C++"** workload installed (needed to compile the embedded C++ Luau VM).
2. **Rust (`>= 1.92`, Edition `2024`)** via [rustup.rs](https://rustup.rs/).
## Roblox Studio Setup

## Roblox Studio Setup

To connect **Beryllium** to your local **Roblox Studio** (`RobloxStudioBeta`) session using the Beryllium Studio Connector Plugin:

1. **Enable HTTP Requests in Roblox Studio:**
   * Open your place in **Roblox Studio**.
   * Go to **Home → Game Settings** (or **File → Game Settings**) → **Security**.
   * Toggle **Allow HTTP Requests** (`HttpService`) to **ON** and click **Save**.

2. **Install the Studio Connector Plugin:**
   * Save the Beryllium Studio Connector script into your Roblox Studio local plugins folder (`%LOCALAPPDATA%\Roblox\Plugins` on Windows), **or** paste it into a `Script` in Studio, right-click it in Explorer, and select **Save as Local Plugin...**.

3. **Connect Beryllium to Studio:**
   * Launch **Beryllium** (`target\release\beryllium.exe` or `cargo run --release`).
   * In the left **Explorer** sidebar, navigate to **Bridge** (or click **Attach** on the editor toolbar) to open the **Bridge** menu and ensure the local listener is active on `http://127.0.0.1:7780`.
   * In **Roblox Studio**, open the **Plugins** tab and click **BerylliumBridge** in the **Beryllium** toolbar to connect.
   * Select **Playtest Client** or **Playtest Server** in Beryllium's top bar and run your playtest—execution and Studio console logs will stream over `CompactHeader` + LZ4.

### Build & Run

The optimized executable is output to `target\release\beryllium.exe` (~13.5 MB standalone binary).

---

## License & Community Bridge Exception

Beryllium is **free and open-source** software licensed under the **GNU General Public License v3.0 (`LICENSE`)** with a **Section 7 Additional Permission (`EXCEPTION.txt`)**:

* **Beryllium Core:** Strictly **GPL-3.0-only**. Any modifications to Beryllium or `include/bridge_api.h` must remain open-source under GPL-3.0.
* **Custom Community Bridges:** Independent bridge modules communicating exclusively across `include/bridge_api.h` **may be obfuscated or distributed without source code ONLY if distributed completely free of charge** (zero paywalls, subscriptions, or paid keys). Monetized/paid bridges are excluded from this exception and remain subject to full GPL-3.0 copyleft.

this was vibecoded --Creator

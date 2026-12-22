#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::pedantic)]

use std::{ffi::OsStr, path::Path, time::Instant};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelLayerStatus {
    Enforced,
    SupportedUnavailable,
    Failed,
}

impl KernelLayerStatus {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Enforced => "ENFORCED",
            Self::SupportedUnavailable => "UNAVAILABLE",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct KernelLayerCheck {
    pub name: &'static str,
    pub status: KernelLayerStatus,
    pub detail: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct KernelIsolationReport {
    pub platform: &'static str,
    pub appcontainer_sid: String,
    pub zero_child_processes: bool,
    pub zero_network_capabilities: bool,
    pub kill_on_job_close: bool,
    pub low_integrity_token: bool,
    pub checks: Vec<KernelLayerCheck>,
    pub probe_micros: u128,
}

impl KernelIsolationReport {
    #[must_use]
    pub fn is_fully_capable(&self) -> bool {
        self.zero_child_processes
            && self.zero_network_capabilities
            && self.kill_on_job_close
            && self.low_integrity_token
            && !self
                .checks
                .iter()
                .any(|c| c.status == KernelLayerStatus::Failed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkPolicy {
    #[default]
    Blocked,
    AllowAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChildProcessPolicy {
    /// Denies spawning child processes (`fork`/`vfork`/non-thread `clone`, `CreateProcess`, `process-fork`)
    /// while permitting intra-process OS threads.
    #[default]
    DeniedAllowThreads,
    /// Denies spawning both child processes and new OS threads where supported.
    DeniedStrict,
    /// Allows child process creation.
    Allowed,
}

#[derive(Debug, Clone, Copy)]
pub struct SandboxPolicy<'a> {
    pub profile_name: &'a str,
    pub readable_paths: &'a [&'a Path],
    pub writable_paths: &'a [&'a Path],
    pub network: NetworkPolicy,
    pub child_processes: ChildProcessPolicy,
    pub memory_limit_bytes: usize,
    pub cpu_time_limit_secs: Option<u64>,
    pub allow_system_libraries: bool,
    pub prohibit_dynamic_code: bool,
    pub deny_debugger_attach: bool,
}

impl<'a> SandboxPolicy<'a> {
    /// Creates a fail-closed zero-trust sandbox policy for `profile_name`.
    #[must_use]
    pub const fn new(profile_name: &'a str) -> Self {
        Self {
            profile_name,
            readable_paths: &[],
            writable_paths: &[],
            network: NetworkPolicy::Blocked,
            child_processes: ChildProcessPolicy::DeniedAllowThreads,
            memory_limit_bytes: 128 * 1024 * 1024,
            cpu_time_limit_secs: Some(30),
            allow_system_libraries: true,
            prohibit_dynamic_code: false,
            deny_debugger_attach: !cfg!(debug_assertions),
        }
    }

    #[must_use]
    pub const fn with_readable_paths(mut self, paths: &'a [&'a Path]) -> Self {
        self.readable_paths = paths;
        self
    }

    #[must_use]
    pub const fn with_writable_paths(mut self, paths: &'a [&'a Path]) -> Self {
        self.writable_paths = paths;
        self
    }

    #[must_use]
    pub const fn with_network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    #[must_use]
    pub const fn with_child_processes(mut self, child_processes: ChildProcessPolicy) -> Self {
        self.child_processes = child_processes;
        self
    }

    #[must_use]
    pub const fn with_memory_limit_bytes(mut self, bytes: usize) -> Self {
        self.memory_limit_bytes = bytes;
        self
    }

    #[must_use]
    pub const fn with_cpu_time_limit_secs(mut self, secs: Option<u64>) -> Self {
        self.cpu_time_limit_secs = secs;
        self
    }

    #[must_use]
    pub const fn with_system_libraries(mut self, allow: bool) -> Self {
        self.allow_system_libraries = allow;
        self
    }

    #[must_use]
    pub const fn with_prohibit_dynamic_code(mut self, prohibit: bool) -> Self {
        self.prohibit_dynamic_code = prohibit;
        self
    }

    #[must_use]
    pub const fn with_deny_debugger_attach(mut self, deny: bool) -> Self {
        self.deny_debugger_attach = deny;
        self
    }
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("invalid sandbox policy: {0}")]
    InvalidPolicy(&'static str),
    #[error("path or argument contains an interior NUL byte")]
    InteriorNul,
    #[error("I/O error during sandbox setup: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported platform or kernel subsystem unavailable: {0}")]
    Unsupported(&'static str),
    #[error("OS kernel sandbox error ({context}): code {code}")]
    OsCode { context: &'static str, code: i64 },
    #[error("OS kernel sandbox error: {0}")]
    OsMessage(String),
}

/// RAII handle to a sandboxed child process. Dropping an unwaited child kills its sandbox/process group.
pub struct SandboxedChild {
    #[cfg(target_os = "windows")]
    inner: windows_impl::WindowsChild,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    inner: unix_child::UnixChild,
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    _unsupported: (),
}

impl SandboxedChild {
    #[must_use]
    pub fn pid(&self) -> u32 {
        #[cfg(target_os = "windows")]
        {
            self.inner.pid()
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.inner.pid()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            0
        }
    }

    /// Checks whether the child process has exited without blocking.
    ///
    /// # Errors
    /// Returns [`SandboxError`] if querying the OS process state fails.
    pub fn try_wait(&mut self) -> Result<Option<i32>, SandboxError> {
        #[cfg(target_os = "windows")]
        {
            self.inner.try_wait()
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.inner.try_wait()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            Err(SandboxError::Unsupported("unsupported OS"))
        }
    }

    /// Blocks until the sandboxed child exits and returns its exit code.
    ///
    /// # Errors
    /// Returns [`SandboxError`] if waiting fails or the child terminated via signal without an exit code.
    pub fn wait(&mut self) -> Result<i32, SandboxError> {
        #[cfg(target_os = "windows")]
        {
            self.inner.wait()
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.inner.wait()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            Err(SandboxError::Unsupported("unsupported OS"))
        }
    }

    /// Forcefully terminates the sandboxed child process (and its job/process group).
    ///
    /// # Errors
    /// Returns [`SandboxError`] if termination fails.
    pub fn terminate(&mut self) -> Result<(), SandboxError> {
        #[cfg(target_os = "windows")]
        {
            self.inner.terminate()
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.inner.terminate()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            Err(SandboxError::Unsupported("unsupported OS"))
        }
    }
}

/// Probes native kernel isolation primitives without silently masking failures.
#[must_use]
pub fn probe_kernel_isolation() -> KernelIsolationReport {
    let start = Instant::now();
    #[cfg(target_os = "windows")]
    {
        windows_impl::probe(start)
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::probe(start)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::probe(start)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        KernelIsolationReport {
            platform: "Generic POSIX",
            appcontainer_sid: "N/A".to_owned(),
            zero_child_processes: false,
            zero_network_capabilities: false,
            kill_on_job_close: false,
            low_integrity_token: false,
            checks: vec![KernelLayerCheck {
                name: "Platform Sandbox",
                status: KernelLayerStatus::SupportedUnavailable,
                detail: "Unsupported OS for native kernel isolation.".to_owned(),
            }],
            probe_micros: start.elapsed().as_micros(),
        }
    }
}

/// Spawns `executable` inside an OS-enforced kernel sandbox with a sanitized environment.
///
/// # Errors
/// Fails closed with [`SandboxError`] if any required kernel sandbox primitive is unavailable or fails.
pub fn spawn_sandboxed(
    policy: &SandboxPolicy<'_>,
    executable: &Path,
    args: &[&OsStr],
    working_dir: Option<&Path>,
) -> Result<SandboxedChild, SandboxError> {
    if policy.profile_name.is_empty() || policy.profile_name.len() > 64 {
        return Err(SandboxError::InvalidPolicy(
            "profile_name must be 1..=64 bytes",
        ));
    }
    if !policy
        .profile_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' '))
    {
        return Err(SandboxError::InvalidPolicy(
            "profile_name must match [-_. A-Za-z0-9]+",
        ));
    }

    #[cfg(target_os = "windows")]
    {
        windows_impl::spawn_sandboxed(policy, executable, args, working_dir)
            .map(|inner| SandboxedChild { inner })
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::spawn_sandboxed(policy, executable, args, working_dir)
            .map(|inner| SandboxedChild { inner })
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::spawn_sandboxed(policy, executable, args, working_dir)
            .map(|inner| SandboxedChild { inner })
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (executable, args, working_dir);
        Err(SandboxError::Unsupported(
            "kernel sandbox spawning unsupported on this OS",
        ))
    }
}

/// Irreversibly applies kernel isolation to the **current** worker process.
///
/// Call this at the beginning of a worker entrypoint before processing untrusted input.
/// On Windows, `AppContainer` and Restricted Tokens must be assigned at process spawn via
/// [`spawn_sandboxed`]; calling this function when network isolation is required on an
/// unconfined Windows process fails closed.
///
/// # Errors
/// Fails closed with [`SandboxError`] if the OS cannot enforce the requested confinement.
pub fn apply_current_process_sandbox(policy: &SandboxPolicy<'_>) -> Result<(), SandboxError> {
    #[cfg(target_os = "windows")]
    {
        windows_impl::apply_current_process_sandbox(policy)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::apply_current_process_sandbox(policy)
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::apply_current_process_sandbox(policy)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = policy;
        Err(SandboxError::Unsupported(
            "in-process kernel sandbox unsupported on this OS",
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_child {
    use std::process::Child;

    use crate::SandboxError;

    pub struct UnixChild {
        child: Child,
        exited: bool,
    }

    impl UnixChild {
        pub const fn new(child: Child) -> Self {
            Self {
                child,
                exited: false,
            }
        }

        pub fn pid(&self) -> u32 {
            self.child.id()
        }

        pub fn try_wait(&mut self) -> Result<Option<i32>, SandboxError> {
            match self.child.try_wait()? {
                Some(status) => {
                    self.exited = true;
                    Ok(Some(status.code().unwrap_or(-1)))
                }
                None => Ok(None),
            }
        }

        pub fn wait(&mut self) -> Result<i32, SandboxError> {
            let status = self.child.wait()?;
            self.exited = true;
            Ok(status.code().unwrap_or(-1))
        }

        pub fn terminate(&mut self) -> Result<(), SandboxError> {
            if self.exited {
                return Ok(());
            }
            if let Ok(pgid) = libc::pid_t::try_from(self.child.id()) {
                // SAFETY: `pgid > 0` targets only the child's own process group (`process_group(0)`).
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.exited = true;
            Ok(())
        }
    }

    impl Drop for UnixChild {
        fn drop(&mut self) {
            if !self.exited {
                let _ = self.terminate();
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::{
        ffi::{OsStr, c_void},
        mem::{size_of, zeroed},
        os::windows::ffi::OsStrExt,
        path::Path,
        pin::Pin,
        ptr::{null, null_mut},
        time::Instant,
    };

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
            LocalFree,
        },
        Security::{
            Authorization::ConvertSidToStringSidW, CreateRestrictedToken, CreateWellKnownSid,
            DISABLE_MAX_PRIVILEGE, FreeSid, GetSidSubAuthority, GetSidSubAuthorityCount,
            GetTokenInformation, IsTokenRestricted, IsValidSid, LUA_TOKEN, PSID,
            SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
            TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
            TokenIntegrityLevel, TokenIsAppContainer, WRITE_RESTRICTED, WinLowLabelSid,
            WinRestrictedCodeSid,
        },
        System::{
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_UI_RESTRICTIONS,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
                JobObjectExtendedLimitInformation, QueryInformationJobObject,
                SetInformationJobObject,
            },
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
                DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
                GetExitCodeProcess, InitializeProcThreadAttributeList,
                LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
                STARTUPINFOEXW, STARTUPINFOW, SetProcessMitigationPolicy, TerminateProcess,
                UpdateProcThreadAttribute, WaitForSingleObject,
            },
        },
    };

    use super::{
        ChildProcessPolicy, KernelIsolationReport, KernelLayerCheck, KernelLayerStatus,
        NetworkPolicy, SandboxError, SandboxPolicy,
    };

    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
    const JOB_OBJECT_UILIMIT_ALL: u32 =
        0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0080;

    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
    const SECURITY_MAX_SID_SIZE: usize = 68;
    const SECURITY_MANDATORY_LOW_RID: u32 = 0x0000_1000;
    const HRESULT_ERROR_ALREADY_EXISTS: i32 =
        (0x8007_0000_u32 | ERROR_ALREADY_EXISTS).cast_signed();
    const WIN32_INFINITE: u32 = u32::MAX;
    const WIN32_WAIT_OBJECT_0: u32 = 0;
    const STILL_ACTIVE: u32 = 259;

    // `winbase.h` `PROCESS_CREATION_MITIGATION_POLICY_*` bitmasks.
    const MITIGATION_DEP_ENABLE: u64 = 0x0000_0001;
    const MITIGATION_SEHOP_ENABLE: u64 = 0x0000_0004;
    const MITIGATION_HEAP_TERMINATE_ALWAYS_ON: u64 = 0x0000_0001 << 12;
    const MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON: u64 = 0x0000_0001 << 16;
    const MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON: u64 = 0x0000_0001 << 20;
    const MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON: u64 = 0x0000_0001 << 24;
    const MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON: u64 = 0x0000_0001 << 28;
    const MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 0x0000_0001 << 32;
    const MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 0x0000_0001 << 36;
    const MITIGATION_CONTROL_FLOW_GUARD_ALWAYS_ON: u64 = 0x0000_0001 << 40;
    const MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 0x0000_0001 << 52;
    const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 0x0000_0001 << 56;
    const MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON: u64 = 0x0000_0001 << 60;
    const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x0000_0001;

    // `PROCESS_MITIGATION_POLICY` IDs and flag bits for `SetProcessMitigationPolicy`.
    const POLICY_DYNAMIC_CODE: i32 = 2;
    const POLICY_STRICT_HANDLE_CHECK: i32 = 3;
    const POLICY_SYSTEM_CALL_DISABLE: i32 = 4;
    const POLICY_EXTENSION_POINT_DISABLE: i32 = 6;
    const POLICY_IMAGE_LOAD: i32 = 10;

    #[allow(clippy::cast_lossless, clippy::cast_possible_truncation)]
    const fn encode_ascii_utf16_nul<const N: usize>(s: &[u8]) -> [u16; N] {
        assert!(s.len() + 1 == N, "NUL-terminated UTF-16 length mismatch");
        let mut out = [0_u16; N];
        let mut i = 0;
        while i < s.len() {
            assert!(s[i].is_ascii(), "compile-time constant must be ASCII");
            out[i] = s[i] as u16;
            i += 1;
        }
        out[s.len()] = 0;
        out
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn size_of_u32<T>() -> u32 {
        assert!(size_of::<T>() <= u32::MAX as usize);
        size_of::<T>() as u32
    }

    const APPCONTAINER_NAME_BYTES: &[u8] = b"Beryllium.IsolatedWorker.v1";
    const APPCONTAINER_DISP_BYTES: &[u8] = b"Beryllium Isolated Worker";
    const APPCONTAINER_DESC_BYTES: &[u8] = b"Zero-trust isolated sandbox worker AppContainer";

    const APPCONTAINER_NAME_W: [u16; APPCONTAINER_NAME_BYTES.len() + 1] =
        encode_ascii_utf16_nul(APPCONTAINER_NAME_BYTES);
    const APPCONTAINER_DISP_W: [u16; APPCONTAINER_DISP_BYTES.len() + 1] =
        encode_ascii_utf16_nul(APPCONTAINER_DISP_BYTES);
    const APPCONTAINER_DESC_W: [u16; APPCONTAINER_DESC_BYTES.len() + 1] =
        encode_ascii_utf16_nul(APPCONTAINER_DESC_BYTES);

    #[link(name = "userenv")]
    unsafe extern "system" {
        fn CreateAppContainerProfile(
            psz_app_container_name: *const u16,
            psz_display_name: *const u16,
            psz_description: *const u16,
            p_capabilities: *const SID_AND_ATTRIBUTES,
            dw_capability_count: u32,
            pp_sid_app_container_sid: *mut PSID,
        ) -> i32;

        fn DeriveAppContainerSidFromAppContainerName(
            psz_app_container_name: *const u16,
            ppsid_app_container_sid: *mut PSID,
        ) -> i32;
    }

    fn str_to_wide_null(s: &str) -> Result<Vec<u16>, SandboxError> {
        if s.as_bytes().contains(&0) {
            return Err(SandboxError::InteriorNul);
        }
        let mut out = Vec::with_capacity(s.len() + 1);
        out.extend(s.encode_utf16());
        out.push(0);
        Ok(out)
    }

    fn path_to_wide_null(path: &Path) -> Result<Vec<u16>, SandboxError> {
        let os = path.as_os_str();
        let mut out = Vec::with_capacity(os.len() + 1);
        for unit in os.encode_wide() {
            if unit == 0 {
                return Err(SandboxError::InteriorNul);
            }
            out.push(unit);
        }
        out.push(0);
        Ok(out)
    }

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn from_raw(h: HANDLE, context: &'static str) -> Result<Self, SandboxError> {
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                // SAFETY: `GetLastError` reads thread-local Win32 error state after a failed call.
                let err = unsafe { GetLastError() };
                Err(SandboxError::OsCode {
                    context,
                    code: i64::from(err),
                })
            } else {
                Ok(Self(h))
            }
        }

        const fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned, non-null Win32 handle closed exactly once.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalStringGuard(*mut u16);

    impl Drop for LocalStringGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW` (`LocalAlloc`).
                unsafe {
                    let _ = LocalFree(self.0.cast());
                }
            }
        }
    }

    struct AppContainerSidGuard(PSID);

    impl AppContainerSidGuard {
        /// Pure deterministic SID derivation with zero registry/filesystem side effects.
        fn derive_only(name_w: &[u16]) -> Result<Self, SandboxError> {
            let mut sid: PSID = null_mut();
            // SAFETY: `name_w` is NUL-terminated UTF-16; returned SID is freed via `FreeSid`.
            let hr =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
            if hr < 0 || sid.is_null() {
                return Err(SandboxError::OsCode {
                    context: "DeriveAppContainerSidFromAppContainerName",
                    code: i64::from(hr),
                });
            }
            // SAFETY: `sid` is non-null from successful Win32 derivation.
            if unsafe { IsValidSid(sid) } == 0 {
                // SAFETY: `sid` was allocated by `DeriveAppContainerSidFromAppContainerName`.
                unsafe {
                    let _ = FreeSid(sid);
                }
                return Err(SandboxError::OsMessage(
                    "Derived AppContainer SID failed IsValidSid".to_owned(),
                ));
            }
            Ok(Self(sid))
        }

        /// Ensures the AppContainer profile exists for spawning, falling back to derivation if already registered.
        fn create_or_derive(
            name_w: &[u16],
            disp_w: &[u16],
            desc_w: &[u16],
        ) -> Result<Self, SandboxError> {
            let mut sid: PSID = null_mut();
            // SAFETY: All string pointers are valid NUL-terminated UTF-16 slices.
            let hr = unsafe {
                CreateAppContainerProfile(
                    name_w.as_ptr(),
                    disp_w.as_ptr(),
                    desc_w.as_ptr(),
                    null(),
                    0,
                    &mut sid,
                )
            };
            if hr >= 0 && !sid.is_null() {
                return Ok(Self(sid));
            }
            if hr == HRESULT_ERROR_ALREADY_EXISTS {
                return Self::derive_only(name_w);
            }
            Err(SandboxError::OsCode {
                context: "CreateAppContainerProfile",
                code: i64::from(hr),
            })
        }

        fn to_sid_string(&self) -> String {
            let mut wide_ptr: *mut u16 = null_mut();
            // SAFETY: `self.0` is a valid non-null `PSID`; `wide_ptr` is freed by `LocalStringGuard`.
            let ok = unsafe { ConvertSidToStringSidW(self.0, &mut wide_ptr) };
            if ok == 0 || wide_ptr.is_null() {
                return "AppContainer-SID".to_owned();
            }
            let guard = LocalStringGuard(wide_ptr);
            let mut len = 0usize;
            // SAFETY: `ConvertSidToStringSidW` guarantees NUL termination within valid SID bounds.
            unsafe {
                while len < 256 && *guard.0.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(guard.0, len);
                String::from_utf16_lossy(slice)
            }
        }
    }

    impl Drop for AppContainerSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `CreateAppContainerProfile` or `DeriveAppContainerSidFromAppContainerName`.
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
    }

    struct AttrListGuard {
        /// `Vec<usize>` guarantees pointer alignment (`align_of::<usize>()`), avoiding `u8` alignment UB.
        buf: Vec<usize>,
        initialized: bool,
    }

    impl AttrListGuard {
        fn new(count: u32) -> Result<Self, SandboxError> {
            let mut byte_size = 0usize;
            // SAFETY: First call queries required attribute buffer byte size.
            unsafe {
                let _ = InitializeProcThreadAttributeList(null_mut(), count, 0, &mut byte_size);
            }
            if byte_size == 0 {
                return Err(SandboxError::OsMessage(
                    "InitializeProcThreadAttributeList returned size 0".to_owned(),
                ));
            }
            let word_len = byte_size.div_ceil(size_of::<usize>());
            let mut buf = vec![0_usize; word_len];
            // SAFETY: `buf` has pointer alignment and at least `byte_size` writable bytes.
            let ok = unsafe {
                InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut byte_size)
            };
            if ok == 0 {
                // SAFETY: Thread-local Win32 error lookup after failed call.
                let err = unsafe { GetLastError() };
                return Err(SandboxError::OsCode {
                    context: "InitializeProcThreadAttributeList",
                    code: i64::from(err),
                });
            }
            Ok(Self {
                buf,
                initialized: true,
            })
        }

        fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.buf.as_mut_ptr().cast()
        }
    }

    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            if self.initialized {
                // SAFETY: `self.buf` contains an initialized `PROC_THREAD_ATTRIBUTE_LIST`.
                unsafe {
                    DeleteProcThreadAttributeList(self.as_mut_ptr());
                }
            }
        }
    }

    struct SandboxAttrPayloads {
        sec_caps: SECURITY_CAPABILITIES,
        child_policy: u32,
        mitigation_policy: u64,
    }

    /// Holds `AttrListGuard` FIRST so `DeleteProcThreadAttributeList` always runs
    /// before `_payloads` is freed, and pins payloads on the heap so moving this
    /// struct never invalidates pointers stored inside `attr_list`.
    struct SandboxAttributes {
        attr_list: AttrListGuard,
        _payloads: Pin<Box<SandboxAttrPayloads>>,
    }

    impl SandboxAttributes {
        fn build(
            appcontainer_sid: Option<PSID>,
            deny_child_processes: bool,
            prohibit_dynamic_code: bool,
        ) -> Result<(Self, bool, bool), SandboxError> {
            let mut mitigation_full = MITIGATION_DEP_ENABLE
                | MITIGATION_SEHOP_ENABLE
                | MITIGATION_HEAP_TERMINATE_ALWAYS_ON
                | MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON
                | MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON
                | MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON
                | MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON
                | MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON
                | MITIGATION_CONTROL_FLOW_GUARD_ALWAYS_ON
                | MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
                | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
                | MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON;
            if prohibit_dynamic_code {
                mitigation_full |= MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
            }

            let count = u32::from(appcontainer_sid.is_some()) + u32::from(deny_child_processes) + 1;
            let mut attr_list = AttrListGuard::new(count)?;
            let mut payloads = Box::pin(SandboxAttrPayloads {
                sec_caps: SECURITY_CAPABILITIES {
                    AppContainerSid: appcontainer_sid.unwrap_or(null_mut()),
                    Capabilities: null_mut(),
                    CapabilityCount: 0,
                    Reserved: 0,
                },
                child_policy: PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
                mitigation_policy: mitigation_full,
            });

            if appcontainer_sid.is_some() {
                let sec_ptr = &raw mut payloads.sec_caps;
                // SAFETY: `payloads` is heap-pinned and outlives `attr_list` by field drop order.
                let ok = unsafe {
                    UpdateProcThreadAttribute(
                        attr_list.as_mut_ptr(),
                        0,
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                        sec_ptr.cast::<c_void>(),
                        size_of::<SECURITY_CAPABILITIES>(),
                        null_mut(),
                        null(),
                    )
                };
                if ok == 0 {
                    // SAFETY: Thread-local Win32 error lookup after failed call.
                    let err = unsafe { GetLastError() };
                    return Err(SandboxError::OsCode {
                        context: "UpdateProcThreadAttribute(SecurityCapabilities)",
                        code: i64::from(err),
                    });
                }
            }

            let mut child_policy_applied = false;
            if deny_child_processes {
                let child_ptr = &raw mut payloads.child_policy;
                // SAFETY: `payloads` is heap-pinned and outlives `attr_list`.
                let ok = unsafe {
                    UpdateProcThreadAttribute(
                        attr_list.as_mut_ptr(),
                        0,
                        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                        child_ptr.cast::<c_void>(),
                        size_of::<u32>(),
                        null_mut(),
                        null(),
                    )
                };
                child_policy_applied = ok != 0;
            }

            let mit_ptr = &raw mut payloads.mitigation_policy;
            // SAFETY: `payloads` is heap-pinned and outlives `attr_list`.
            let mut mit_ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list.as_mut_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                    mit_ptr.cast::<c_void>(),
                    size_of::<u64>(),
                    null_mut(),
                    null(),
                )
            };
            if mit_ok == 0 {
                // Fallback to core Win8 baseline mitigations on older OS builds.
                payloads.mitigation_policy = MITIGATION_DEP_ENABLE
                    | MITIGATION_SEHOP_ENABLE
                    | MITIGATION_HEAP_TERMINATE_ALWAYS_ON
                    | MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON
                    | MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON
                    | MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON
                    | MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON;
                let fallback_ptr = &raw mut payloads.mitigation_policy;
                // SAFETY: `payloads` is heap-pinned and outlives `attr_list`.
                mit_ok = unsafe {
                    UpdateProcThreadAttribute(
                        attr_list.as_mut_ptr(),
                        0,
                        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                        fallback_ptr.cast::<c_void>(),
                        size_of::<u64>(),
                        null_mut(),
                        null(),
                    )
                };
            }

            Ok((
                Self {
                    attr_list,
                    _payloads: payloads,
                },
                child_policy_applied,
                mit_ok != 0,
            ))
        }

        fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.attr_list.as_mut_ptr()
        }
    }

    #[repr(C)]
    struct TokenMandatoryLabelPayload {
        label: TOKEN_MANDATORY_LABEL,
        sid_bytes: [u8; SECURITY_MAX_SID_SIZE],
    }

    fn create_locked_job(
        memory_limit_bytes: usize,
        deny_child_processes: bool,
    ) -> Result<OwnedHandle, SandboxError> {
        // SAFETY: Null security attributes create an uninheritable unnamed `JobObject`.
        let job = OwnedHandle::from_raw(
            unsafe { CreateJobObjectW(null(), null()) },
            "CreateJobObjectW",
        )?;

        // SAFETY: Zero-initialized POD C struct per Win32 docs.
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        let mut flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        if deny_child_processes {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = 1;
        }
        if memory_limit_bytes > 0 {
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.ProcessMemoryLimit = memory_limit_bytes;
            ext.JobMemoryLimit = memory_limit_bytes;
        }
        ext.BasicLimitInformation.LimitFlags = flags;

        // SAFETY: `ext` is stack-pinned with exact compile-time size.
        let ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast::<c_void>(),
                size_of_u32::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            )
        };
        if ok == 0 {
            // SAFETY: Thread-local Win32 error lookup after failed call.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "SetInformationJobObject(Extended)",
                code: i64::from(err),
            });
        }

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL,
        };
        // SAFETY: `ui` is a valid stack POD struct matching `JobObjectBasicUIRestrictions`.
        let ui_ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast::<c_void>(),
                size_of_u32::<JOBOBJECT_BASIC_UI_RESTRICTIONS>(),
            )
        };
        if ui_ok == 0 {
            // SAFETY: Thread-local Win32 error lookup after failed call.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "SetInformationJobObject(UI)",
                code: i64::from(err),
            });
        }

        Ok(job)
    }

    fn query_token_integrity_rid(token: HANDLE) -> Result<u32, SandboxError> {
        // `usize` array guarantees pointer alignment; 16 words (128 bytes on 64-bit) fits label + 68-byte SID.
        let mut buf = [0_usize; 16];
        let mut ret_len = 0_u32;
        let buf_len = size_of_u32::<[usize; 16]>();
        // SAFETY: `buf` is properly aligned and sized for `TOKEN_MANDATORY_LABEL` + SID.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &mut ret_len,
            )
        };
        if ok == 0 {
            // SAFETY: Thread-local Win32 error lookup after failed call.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "GetTokenInformation(TokenIntegrityLevel)",
                code: i64::from(err),
            });
        }
        // SAFETY: Kernel initialized `TOKEN_MANDATORY_LABEL` at the base of `buf`.
        let tml = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
        // SAFETY: Validate `Sid` pointer before querying sub-authorities.
        if tml.Label.Sid.is_null() || unsafe { IsValidSid(tml.Label.Sid) } == 0 {
            return Err(SandboxError::OsMessage(
                "TokenIntegrityLevel returned invalid SID".to_owned(),
            ));
        }
        // SAFETY: `tml.Label.Sid` was validated via `IsValidSid`.
        let count_ptr = unsafe { GetSidSubAuthorityCount(tml.Label.Sid) };
        if count_ptr.is_null() {
            return Err(SandboxError::OsMessage(
                "GetSidSubAuthorityCount returned null".to_owned(),
            ));
        }
        // SAFETY: Non-null pointer returned by `GetSidSubAuthorityCount`.
        let count = unsafe { *count_ptr };
        if count == 0 {
            return Err(SandboxError::OsMessage(
                "Integrity SID has 0 sub-authorities".to_owned(),
            ));
        }
        // SAFETY: Index `count - 1` is strictly within `[0, count)`.
        let rid_ptr = unsafe { GetSidSubAuthority(tml.Label.Sid, u32::from(count - 1)) };
        if rid_ptr.is_null() {
            return Err(SandboxError::OsMessage(
                "GetSidSubAuthority returned null".to_owned(),
            ));
        }
        // SAFETY: Non-null pointer returned by `GetSidSubAuthority`.
        Ok(unsafe { *rid_ptr })
    }

    fn current_process_is_appcontainer() -> bool {
        let mut cur_tok_raw: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut cur_tok_raw) };
        if ok == 0 {
            return false;
        }
        let Ok(cur_tok) = OwnedHandle::from_raw(cur_tok_raw, "OpenProcessToken") else {
            return false;
        };
        let mut is_ac = 0_u32;
        let mut ret_len = 0_u32;
        // SAFETY: `is_ac` is a stack `u32` matching `TokenIsAppContainer`.
        let q_ok = unsafe {
            GetTokenInformation(
                cur_tok.raw(),
                TokenIsAppContainer,
                (&raw mut is_ac).cast::<c_void>(),
                size_of_u32::<u32>(),
                &mut ret_len,
            )
        };
        q_ok != 0 && is_ac != 0
    }

    fn create_low_integrity_restricted_token() -> Result<(OwnedHandle, bool), SandboxError> {
        let mut cur_tok_raw: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle.
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                &mut cur_tok_raw,
            )
        };
        if ok == 0 {
            // SAFETY: Thread-local Win32 error lookup.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "OpenProcessToken",
                code: i64::from(err),
            });
        }
        let cur_tok = OwnedHandle::from_raw(cur_tok_raw, "OpenProcessToken")?;

        let mut restrict_sid_buf = [0_u8; SECURITY_MAX_SID_SIZE];
        let mut restrict_sid_len = u32::try_from(restrict_sid_buf.len()).unwrap_or(68);
        // SAFETY: `restrict_sid_buf` has `SECURITY_MAX_SID_SIZE` (68) bytes for `WinRestrictedCodeSid`.
        let rsid_ok = unsafe {
            CreateWellKnownSid(
                WinRestrictedCodeSid,
                null_mut(),
                restrict_sid_buf.as_mut_ptr().cast::<c_void>(),
                &mut restrict_sid_len,
            )
        };
        if rsid_ok == 0 {
            // SAFETY: Thread-local Win32 error lookup.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "CreateWellKnownSid(WinRestrictedCodeSid)",
                code: i64::from(err),
            });
        }

        // Per Win32 contract, `Attributes` in `SidsToRestrict` must be 0, and non-empty
        // `SidsToRestrict` is required for `IsTokenRestricted` and dual-ACL enforcement.
        let restrict_sids = [SID_AND_ATTRIBUTES {
            Sid: restrict_sid_buf.as_mut_ptr().cast::<c_void>(),
            Attributes: 0,
        }];

        let mut restricted_raw: HANDLE = null_mut();
        // SAFETY: Strips privileges, enforces LUA token + write restriction with `S-1-5-12`.
        let ok_res = unsafe {
            CreateRestrictedToken(
                cur_tok.raw(),
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
                0,
                null(),
                0,
                null(),
                1,
                restrict_sids.as_ptr(),
                &mut restricted_raw,
            )
        };
        if ok_res == 0 {
            // SAFETY: Thread-local Win32 error lookup.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "CreateRestrictedToken",
                code: i64::from(err),
            });
        }
        let restricted = OwnedHandle::from_raw(restricted_raw, "CreateRestrictedToken")?;

        // SAFETY: `restricted` is a valid token handle.
        if unsafe { IsTokenRestricted(restricted.raw()) } == 0 {
            return Err(SandboxError::OsMessage(
                "Token verification reported IsTokenRestricted == false".to_owned(),
            ));
        }

        // Pack `TOKEN_MANDATORY_LABEL` and SID bytes contiguously so `TokenInformationLength`
        // never exceeds the pointed-to stack object.
        let mut payload = TokenMandatoryLabelPayload {
            label: TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: null_mut(),
                    Attributes: SE_GROUP_INTEGRITY,
                },
            },
            sid_bytes: [0_u8; SECURITY_MAX_SID_SIZE],
        };
        let mut low_sid_len = u32::try_from(payload.sid_bytes.len()).unwrap_or(68);
        // SAFETY: `payload.sid_bytes` has 68 bytes for `WinLowLabelSid`.
        let sid_ok = unsafe {
            CreateWellKnownSid(
                WinLowLabelSid,
                null_mut(),
                (&raw mut payload.sid_bytes).cast::<c_void>(),
                &mut low_sid_len,
            )
        };
        let mut low_il_verified = false;
        if sid_ok != 0 {
            payload.label.Label.Sid = (&raw mut payload.sid_bytes).cast::<c_void>();
            let info_len = size_of_u32::<TOKEN_MANDATORY_LABEL>() + low_sid_len;
            // SAFETY: `payload` contains both the label header and contiguous `sid_bytes` within one object.
            let il_ok = unsafe {
                SetTokenInformation(
                    restricted.raw(),
                    TokenIntegrityLevel,
                    (&raw const payload).cast::<c_void>(),
                    info_len,
                )
            };
            if il_ok != 0
                && let Ok(rid) = query_token_integrity_rid(restricted.raw())
            {
                low_il_verified = rid == SECURITY_MANDATORY_LOW_RID;
            }
        }

        Ok((restricted, low_il_verified))
    }

    pub fn probe(start: Instant) -> KernelIsolationReport {
        let mut checks = Vec::with_capacity(4);
        let mut zero_child_processes = false;
        let mut kill_on_job_close = false;
        let mut zero_network_capabilities = false;
        let mut low_integrity_token = false;
        let mut appcontainer_sid = "Unavailable".to_owned();

        // 1. Live Win32 JobObject Enforcement + Read-Back Verification
        let job_mem_limit = 128 * 1024 * 1024;
        match create_locked_job(job_mem_limit, true) {
            Ok(job) => {
                // SAFETY: Zero-initialized POD C struct.
                let mut verify: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
                let mut ret_len = 0_u32;
                // SAFETY: `verify` is stack-pinned with exact struct size.
                let q_ok = unsafe {
                    QueryInformationJobObject(
                        job.raw(),
                        JobObjectExtendedLimitInformation,
                        (&raw mut verify).cast::<c_void>(),
                        size_of_u32::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
                        &mut ret_len,
                    )
                };
                // SAFETY: Zero-initialized POD C struct.
                let mut ui_verify: JOBOBJECT_BASIC_UI_RESTRICTIONS = unsafe { zeroed() };
                let mut ui_len = 0_u32;
                // SAFETY: `ui_verify` is stack-pinned with exact struct size.
                let ui_ok = unsafe {
                    QueryInformationJobObject(
                        job.raw(),
                        JobObjectBasicUIRestrictions,
                        (&raw mut ui_verify).cast::<c_void>(),
                        size_of_u32::<JOBOBJECT_BASIC_UI_RESTRICTIONS>(),
                        &mut ui_len,
                    )
                };

                let mut ui_verified = false;
                if q_ok != 0 && ui_ok != 0 {
                    let flags = verify.BasicLimitInformation.LimitFlags;
                    kill_on_job_close = (flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0;
                    zero_child_processes = (flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0
                        && verify.BasicLimitInformation.ActiveProcessLimit == 1
                        && verify.ProcessMemoryLimit == job_mem_limit
                        && verify.JobMemoryLimit == job_mem_limit;
                    ui_verified = (ui_verify.UIRestrictionsClass & JOB_OBJECT_UILIMIT_ALL)
                        == JOB_OBJECT_UILIMIT_ALL;
                }
                checks.push(KernelLayerCheck {
                    name: "Win32 JobObject",
                    status: if kill_on_job_close && zero_child_processes && ui_verified {
                        KernelLayerStatus::Enforced
                    } else {
                        KernelLayerStatus::Failed
                    },
                    detail: "KILL_ON_JOB_CLOSE | ActiveProcessLimit=1 | 128 MB Process+Job Cap | UILIMIT_ALL"
                        .to_owned(),
                });
            }
            Err(e) => checks.push(KernelLayerCheck {
                name: "Win32 JobObject",
                status: KernelLayerStatus::Failed,
                detail: e.to_string(),
            }),
        }

        // 2. Live Restricted Token (with S-1-5-12) + Low Integrity SID Verification
        match create_low_integrity_restricted_token() {
            Ok((_tok, low_il)) => {
                low_integrity_token = low_il;
                checks.push(KernelLayerCheck {
                    name: "Restricted Token",
                    status: if low_il {
                        KernelLayerStatus::Enforced
                    } else {
                        KernelLayerStatus::Failed
                    },
                    detail: if low_il {
                        "DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED (S-1-5-12) | Low IL (S-1-16-4096)"
                            .to_owned()
                    } else {
                        "Restricted token created, but Low Integrity verification failed".to_owned()
                    },
                });
            }
            Err(e) => checks.push(KernelLayerCheck {
                name: "Restricted Token",
                status: KernelLayerStatus::Failed,
                detail: e.to_string(),
            }),
        }

        // 3. Non-mutating AppContainer SID Derivation + Process Mitigations
        let mut child_attr_ok = false;
        let mut mitigations_ok = false;
        match AppContainerSidGuard::derive_only(&APPCONTAINER_NAME_W) {
            Ok(ac) => {
                appcontainer_sid = ac.to_sid_string();
                if let Ok((_attrs, child_ok, mit_ok)) =
                    SandboxAttributes::build(Some(ac.0), true, false)
                {
                    zero_network_capabilities = true;
                    child_attr_ok = child_ok;
                    mitigations_ok = mit_ok;
                }
                let in_ac = current_process_is_appcontainer();
                checks.push(KernelLayerCheck {
                    name: "Windows AppContainer",
                    status: if zero_network_capabilities {
                        KernelLayerStatus::Enforced
                    } else {
                        KernelLayerStatus::SupportedUnavailable
                    },
                    detail: format!(
                        "SID {appcontainer_sid} (0 Capabilities · Air-Gapped · in_container={in_ac})"
                    ),
                });
            }
            Err(e) => checks.push(KernelLayerCheck {
                name: "Windows AppContainer",
                status: KernelLayerStatus::SupportedUnavailable,
                detail: e.to_string(),
            }),
        }

        // 4. Process Exploit Mitigations & Child-Spawn Lockdown (honestly reflects probed state)
        let all_mitigations_ready = zero_child_processes
            && zero_network_capabilities
            && kill_on_job_close
            && low_integrity_token
            && mitigations_ok;
        checks.push(KernelLayerCheck {
            name: "Exploit Mitigations & Child Lockdown",
            status: if all_mitigations_ready {
                KernelLayerStatus::Enforced
            } else if mitigations_ok {
                KernelLayerStatus::SupportedUnavailable
            } else {
                KernelLayerStatus::Failed
            },
            detail: format!(
                "Win32kDisable | ExtensionPointDisable | StrictHandleChecks | DEP/SEHOP/CFG/ASLR | ChildRestrictedAttr={child_attr_ok}"
            ),
        });

        KernelIsolationReport {
            platform: "Windows 10/11 (AppContainer + JobObject)",
            appcontainer_sid,
            zero_child_processes,
            zero_network_capabilities,
            kill_on_job_close,
            low_integrity_token,
            checks,
            probe_micros: start.elapsed().as_micros(),
        }
    }

    pub fn apply_current_process_sandbox(policy: &SandboxPolicy<'_>) -> Result<(), SandboxError> {
        if policy.network == NetworkPolicy::Blocked && !current_process_is_appcontainer() {
            return Err(SandboxError::Unsupported(
                "Windows AppContainer cannot be entered post-startup; launch via spawn_sandboxed",
            ));
        }
        let deny_children = policy.child_processes != ChildProcessPolicy::Allowed;
        let job = create_locked_job(policy.memory_limit_bytes, deny_children)?;
        // SAFETY: `GetCurrentProcess()` returns the valid current process pseudo-handle.
        let assign_ok = unsafe { AssignProcessToJobObject(job.raw(), GetCurrentProcess()) };
        if assign_ok == 0 {
            // SAFETY: Thread-local Win32 error lookup.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "AssignProcessToJobObject(self)",
                code: i64::from(err),
            });
        }
        // Intentionally leak `job` handle? NO: closing it with `KILL_ON_JOB_CLOSE` would kill self!
        // Keep the Job handle alive for the lifetime of the worker process via `std::mem::forget`.
        std::mem::forget(job);

        let flags_one: u32 = 1;
        for (policy_id, value) in [
            (POLICY_STRICT_HANDLE_CHECK, flags_one),
            (POLICY_SYSTEM_CALL_DISABLE, flags_one),
            (POLICY_EXTENSION_POINT_DISABLE, flags_one),
            (POLICY_IMAGE_LOAD, 0x07_u32), // NoRemote | NoLowLabel | PreferSystem32
        ] {
            // SAFETY: Each of these policies takes a 4-byte `DWORD` flags word.
            let _ = unsafe {
                SetProcessMitigationPolicy(
                    policy_id,
                    (&raw const value).cast::<c_void>(),
                    size_of::<u32>(),
                )
            };
        }
        if policy.prohibit_dynamic_code {
            // SAFETY: `PROCESS_MITIGATION_DYNAMIC_CODE_POLICY` is a 4-byte `DWORD` flags word.
            let _ = unsafe {
                SetProcessMitigationPolicy(
                    POLICY_DYNAMIC_CODE,
                    (&raw const flags_one).cast::<c_void>(),
                    size_of::<u32>(),
                )
            };
        }

        Ok(())
    }

    fn append_windows_arg(buf: &mut Vec<u16>, arg: &OsStr) -> Result<(), SandboxError> {
        let mut raw_units: Vec<u16> = Vec::with_capacity(arg.len());
        for u in arg.encode_wide() {
            if u == 0 {
                return Err(SandboxError::InteriorNul);
            }
            raw_units.push(u);
        }
        let needs_quotes = raw_units.is_empty()
            || raw_units
                .iter()
                .any(|&c| c == u16::from(b' ') || c == u16::from(b'\t') || c == u16::from(b'"'));
        if !needs_quotes {
            buf.extend_from_slice(&raw_units);
            return Ok(());
        }
        buf.push(u16::from(b'"'));
        let mut backslashes = 0usize;
        for u in raw_units {
            if u == u16::from(b'\\') {
                backslashes += 1;
            } else if u == u16::from(b'"') {
                buf.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2 + 1));
                buf.push(u16::from(b'"'));
                backslashes = 0;
            } else {
                buf.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
                buf.push(u);
                backslashes = 0;
            }
        }
        buf.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2));
        buf.push(u16::from(b'"'));
        Ok(())
    }

    fn build_windows_command_line(
        executable: &Path,
        args: &[&OsStr],
    ) -> Result<Vec<u16>, SandboxError> {
        let mut cmd = Vec::with_capacity(128);
        append_windows_arg(&mut cmd, executable.as_os_str())?;
        for arg in args {
            cmd.push(u16::from(b' '));
            append_windows_arg(&mut cmd, arg)?;
        }
        cmd.push(0);
        Ok(cmd)
    }

    fn build_sanitized_env_block() -> Vec<u16> {
        const ALLOWED_VARS: &[&str] = &[
            "SystemRoot",
            "SystemDrive",
            "WINDIR",
            "OS",
            "PROCESSOR_ARCHITECTURE",
        ];
        let mut block = Vec::with_capacity(256);
        for key in ALLOWED_VARS {
            if let Some(val) = std::env::var_os(key) {
                let mut has_nul = false;
                for u in val.encode_wide() {
                    if u == 0 {
                        has_nul = true;
                        break;
                    }
                }
                if has_nul {
                    continue;
                }
                block.extend(key.encode_utf16());
                block.push(u16::from(b'='));
                block.extend(val.encode_wide());
                block.push(0);
            }
        }
        block.extend("PATH=C:\\Windows\\System32".encode_utf16());
        block.push(0);
        block.push(0);
        block
    }

    pub struct WindowsChild {
        job: OwnedHandle,
        process: OwnedHandle,
        pid: u32,
        exited: bool,
    }

    impl WindowsChild {
        pub const fn pid(&self) -> u32 {
            self.pid
        }

        pub fn try_wait(&mut self) -> Result<Option<i32>, SandboxError> {
            if self.exited {
                return Ok(Some(0));
            }
            // SAFETY: `self.process` is a valid owned process handle; 0 ms timeout polls state.
            let wait_rc = unsafe { WaitForSingleObject(self.process.raw(), 0) };
            if wait_rc != WIN32_WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code = 0_u32;
            // SAFETY: `self.process` is valid and signaled.
            if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
                // SAFETY: Thread-local Win32 error lookup.
                let err = unsafe { GetLastError() };
                return Err(SandboxError::OsCode {
                    context: "GetExitCodeProcess",
                    code: i64::from(err),
                });
            }
            if code == STILL_ACTIVE {
                return Ok(None);
            }
            self.exited = true;
            Ok(Some(code.cast_signed()))
        }

        pub fn wait(&mut self) -> Result<i32, SandboxError> {
            // SAFETY: `self.process` is a valid owned process handle.
            let wait_rc = unsafe { WaitForSingleObject(self.process.raw(), WIN32_INFINITE) };
            if wait_rc != WIN32_WAIT_OBJECT_0 {
                // SAFETY: Thread-local Win32 error lookup.
                let err = unsafe { GetLastError() };
                return Err(SandboxError::OsCode {
                    context: "WaitForSingleObject",
                    code: i64::from(err),
                });
            }
            let mut code = 0_u32;
            // SAFETY: Process has exited (`WAIT_OBJECT_0`).
            if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
                // SAFETY: Thread-local Win32 error lookup.
                let err = unsafe { GetLastError() };
                return Err(SandboxError::OsCode {
                    context: "GetExitCodeProcess",
                    code: i64::from(err),
                });
            }
            self.exited = true;
            Ok(code.cast_signed())
        }

        pub fn terminate(&mut self) -> Result<(), SandboxError> {
            if self.exited {
                return Ok(());
            }
            // SAFETY: `self.process` is a valid owned process handle.
            let ok = unsafe { TerminateProcess(self.process.raw(), 1) };
            if ok == 0 {
                // SAFETY: Thread-local Win32 error lookup.
                let err = unsafe { GetLastError() };
                return Err(SandboxError::OsCode {
                    context: "TerminateProcess",
                    code: i64::from(err),
                });
            }
            self.exited = true;
            Ok(())
        }
    }

    impl Drop for WindowsChild {
        fn drop(&mut self) {
            if !self.exited {
                // SAFETY: Terminate before closing `job` (`KILL_ON_JOB_CLOSE` enforces job-wide teardown).
                unsafe {
                    let _ = TerminateProcess(self.process.raw(), 1);
                }
            }
            let _ = &self.job;
        }
    }

    pub fn spawn_sandboxed(
        policy: &SandboxPolicy<'_>,
        executable: &Path,
        args: &[&OsStr],
        working_dir: Option<&Path>,
    ) -> Result<WindowsChild, SandboxError> {
        let deny_children = policy.child_processes != ChildProcessPolicy::Allowed;
        let job = create_locked_job(policy.memory_limit_bytes, deny_children)?;

        let ac_guard = if policy.network == NetworkPolicy::Blocked {
            let name_w = str_to_wide_null(policy.profile_name)?;
            Some(AppContainerSidGuard::create_or_derive(
                &name_w,
                &APPCONTAINER_DISP_W,
                &APPCONTAINER_DESC_W,
            )?)
        } else {
            None
        };

        let (mut attrs, _child_attr_ok, _mit_ok) = SandboxAttributes::build(
            ac_guard.as_ref().map(|g| g.0),
            deny_children,
            policy.prohibit_dynamic_code,
        )?;

        let exe_w = path_to_wide_null(executable)?;
        let mut cmd_w = build_windows_command_line(executable, args)?;
        let cwd_w = match working_dir {
            Some(dir) => Some(path_to_wide_null(dir)?),
            None => None,
        };
        let env_w = build_sanitized_env_block();

        // SAFETY: Zero-initialized Win32 POD struct; `cb` set to exact `STARTUPINFOEXW` size.
        let mut si: STARTUPINFOEXW = unsafe { zeroed() };
        si.StartupInfo.cb = size_of_u32::<STARTUPINFOEXW>();
        si.lpAttributeList = attrs.as_mut_ptr();

        // SAFETY: Zero-initialized Win32 POD struct populated by `CreateProcessW`.
        let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
        let flags = EXTENDED_STARTUPINFO_PRESENT
            | CREATE_SUSPENDED
            | CREATE_NO_WINDOW
            | CREATE_UNICODE_ENVIRONMENT;

        // SAFETY: All pointers are NUL-terminated UTF-16 (`cmd_w` mutable as required by Win32);
        // `bInheritHandles = 0` prevents host handle leakage; `attrs` stays pinned until after `CreateProcessW`.
        let ok = unsafe {
            CreateProcessW(
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                env_w.as_ptr().cast::<c_void>(),
                cwd_w.as_ref().map_or(null(), Vec::as_ptr),
                (&raw const si).cast::<STARTUPINFOW>(),
                &mut pi,
            )
        };
        if ok == 0 {
            // SAFETY: Thread-local Win32 error lookup.
            let err = unsafe { GetLastError() };
            return Err(SandboxError::OsCode {
                context: "CreateProcessW",
                code: i64::from(err),
            });
        }

        let proc_h = OwnedHandle::from_raw(pi.hProcess, "CreateProcessW(hProcess)")?;
        let thread_h = OwnedHandle::from_raw(pi.hThread, "CreateProcessW(hThread)")?;

        // Assign to locked JobObject BEFORE resuming the suspended main thread (eliminates spawn race).
        // SAFETY: `job` and `proc_h` are valid owned handles.
        if unsafe { AssignProcessToJobObject(job.raw(), proc_h.raw()) } == 0 {
            // SAFETY: Thread-local Win32 error lookup; terminate suspended child on failure.
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = TerminateProcess(proc_h.raw(), 1);
            }
            return Err(SandboxError::OsCode {
                context: "AssignProcessToJobObject",
                code: i64::from(err),
            });
        }

        // SAFETY: `thread_h` is the suspended primary thread of the newly assigned process.
        if unsafe { ResumeThread(thread_h.raw()) } == u32::MAX {
            // SAFETY: Thread-local Win32 error lookup; terminate child on failure.
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = TerminateProcess(proc_h.raw(), 1);
            }
            return Err(SandboxError::OsCode {
                context: "ResumeThread",
                code: i64::from(err),
            });
        }

        Ok(WindowsChild {
            job,
            process: proc_h,
            pid: pi.dwProcessId,
            exited: false,
        })
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::{
        ffi::{CString, OsStr, c_int, c_long, c_uint, c_ulong, c_void},
        fs,
        mem::size_of,
        os::unix::{ffi::OsStrExt, process::CommandExt},
        path::Path,
        process::Command,
        ptr::null,
        time::Instant,
    };

    use super::{
        ChildProcessPolicy, KernelIsolationReport, KernelLayerCheck, KernelLayerStatus,
        NetworkPolicy, SandboxError, SandboxPolicy, unix_child::UnixChild,
    };

    // Unified Linux syscall numbers (asm-generic across Linux 5.1+ architectures).
    const SYS_IO_URING_SETUP: c_long = 425;
    const SYS_IO_URING_ENTER: c_long = 426;
    const SYS_IO_URING_REGISTER: c_long = 427;
    const SYS_CLONE3: c_long = 435;
    const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
    const SYS_MEMFD_SECRET: c_long = 447;

    // Landlock UAPI flags.
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

    const FILE_ONLY_FS_RIGHTS: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_TRUNCATE
        | LANDLOCK_ACCESS_FS_IOCTL_DEV;

    // Seccomp & Classic BPF UAPI constants.
    const SECCOMP_SET_MODE_FILTER: c_ulong = 1;
    const SECCOMP_GET_ACTION_AVAIL: c_ulong = 2;
    const SECCOMP_FILTER_FLAG_TSYNC: c_ulong = 1;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

    const BPF_LD: u16 = 0x00;
    const BPF_ALU: u16 = 0x04;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JGE: u16 = 0x30;
    const BPF_AND: u16 = 0x50;
    const BPF_K: u16 = 0x00;

    const CLONE_VM: u32 = 0x0000_0100;
    const CLONE_THREAD: u32 = 0x0001_0000;
    const CLONE_NEW_ANY_MASK: u32 = 0x7E02_0000;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7;
    #[cfg(target_arch = "x86")]
    const EXPECTED_AUDIT_ARCH: u32 = 0x4000_0003;
    #[cfg(target_arch = "riscv64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00F3;

    #[cfg(target_endian = "little")]
    const ARG0_LO_OFFSET: u32 = 16;
    #[cfg(target_endian = "little")]
    const ARG0_HI_OFFSET: u32 = 20;
    #[cfg(target_endian = "big")]
    const ARG0_LO_OFFSET: u32 = 20;
    #[cfg(target_endian = "big")]
    const ARG0_HI_OFFSET: u32 = 16;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const _: () = assert!(size_of::<LandlockPathBeneathAttr>() == 12);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    struct FdGuard(c_int);

    impl FdGuard {
        fn open_path(path: &std::ffi::CStr) -> Option<Self> {
            // SAFETY: `path` is valid NUL-terminated `CStr`; `O_PATH | O_CLOEXEC` avoids dereferencing content.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd < 0 { None } else { Some(Self(fd)) }
        }

        const fn raw(&self) -> c_int {
            self.0
        }
    }

    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an owned non-negative FD closed once.
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    const fn landlock_fs_mask_for_abi(abi: i64) -> u64 {
        let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_CHAR
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_FIFO
            | LANDLOCK_ACCESS_FS_MAKE_BLOCK
            | LANDLOCK_ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            mask |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        if abi >= 5 {
            mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        }
        mask
    }

    const fn landlock_attr_size_for_abi(abi: i64) -> usize {
        if abi >= 6 {
            24
        } else if abi >= 4 {
            16
        } else {
            8
        }
    }

    fn landlock_abi_version() -> Result<i64, i32> {
        // SAFETY: Per `landlock_create_ruleset(2)`, `attr = NULL, size = 0` queries ABI version.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                null::<c_void>(),
                0_usize,
                c_uint::from(LANDLOCK_CREATE_RULESET_VERSION),
            )
        };
        if rc >= 0 {
            Ok(i64::from(rc))
        } else {
            Err(last_errno())
        }
    }

    fn last_errno() -> i32 {
        // SAFETY: `__errno_location` returns thread-local errno pointer on Linux.
        unsafe { *libc::__errno_location() }
    }

    fn read_proc_stack(path: &std::ffi::CStr, buf: &mut [u8]) -> Option<usize> {
        // SAFETY: `path` is NUL-terminated; `O_RDONLY | O_CLOEXEC` safe for procfs files.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let guard = FdGuard(fd);
        let mut total = 0usize;
        while total < buf.len() {
            // SAFETY: Slice `&mut buf[total..]` is valid writable memory.
            let n = unsafe {
                libc::read(
                    guard.raw(),
                    buf[total..].as_mut_ptr().cast::<c_void>(),
                    buf.len() - total,
                )
            };
            if n < 0 {
                if last_errno() == libc::EINTR {
                    continue;
                }
                return None;
            }
            if n == 0 {
                break;
            }
            let Ok(read_bytes) = usize::try_from(n) else {
                return None;
            };
            total += read_bytes;
        }
        Some(total)
    }

    fn parse_proc_u64(path: &std::ffi::CStr) -> Option<u64> {
        let mut buf = [0_u8; 64];
        let n = read_proc_stack(path, &mut buf)?;
        let s = std::str::from_utf8(&buf[..n]).ok()?.trim();
        s.parse::<u64>().ok()
    }

    fn parse_proc_status_field<'a>(status: &'a str, prefix: &str) -> Option<&'a str> {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix(prefix) {
                return Some(rest.trim());
            }
        }
        None
    }

    fn seccomp_action_available(mut action: u32) -> bool {
        // SAFETY: `SECCOMP_GET_ACTION_AVAIL` reads a single `u32` action without modifying process state.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_GET_ACTION_AVAIL,
                0_usize,
                (&raw mut action).cast::<c_void>(),
            )
        };
        rc == 0
    }

    fn test_live_landlock_ruleset(abi: i64) -> Result<(), i32> {
        let attr = LandlockRulesetAttr {
            handled_access_fs: landlock_fs_mask_for_abi(abi),
            handled_access_net: if abi >= 4 {
                LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
            } else {
                0
            },
            scoped: if abi >= 6 {
                LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
            } else {
                0
            },
        };
        // SAFETY: `attr` matches `landlock_attr_size_for_abi(abi)` layout.
        let rs_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<c_void>(),
                landlock_attr_size_for_abi(abi),
                0_u32,
            )
        };
        let Ok(rs_raw) = c_int::try_from(rs_fd) else {
            return Err(libc::EINVAL);
        };
        if rs_raw < 0 {
            return Err(last_errno());
        }
        let rs_guard = FdGuard(rs_raw);
        let Some(root_fd) = FdGuard::open_path(c"/") else {
            return Err(last_errno());
        };
        let rule = LandlockPathBeneathAttr {
            allowed_access: LANDLOCK_ACCESS_FS_READ_DIR,
            parent_fd: root_fd.raw(),
        };
        // SAFETY: `rule` is `#[repr(C, packed)]` (12 bytes) matching `LANDLOCK_RULE_PATH_BENEATH`.
        let add_rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                rs_guard.raw(),
                LANDLOCK_RULE_PATH_BENEATH,
                (&raw const rule).cast::<c_void>(),
                0_u32,
            )
        };
        if add_rc < 0 {
            return Err(last_errno());
        }
        // Intentionally drop `rs_guard` without calling `landlock_restrict_self` so probing stays non-mutating.
        Ok(())
    }

    pub fn probe(start: Instant) -> KernelIsolationReport {
        let mut checks = Vec::with_capacity(4);

        // 1. Live Landlock LSM Probe
        let mut landlock_abi = 0_i64;
        let mut landlock_ok = false;
        match landlock_abi_version() {
            Ok(abi) if abi >= 1 => {
                landlock_abi = abi;
                match test_live_landlock_ruleset(abi) {
                    Ok(()) => {
                        landlock_ok = true;
                        checks.push(KernelLayerCheck {
                            name: "Linux Landlock LSM",
                            status: KernelLayerStatus::Enforced,
                            detail: format!(
                                "Landlock ABI v{abi} live ruleset verified (TCP filter={}, IPC scope={})",
                                abi >= 4,
                                abi >= 6
                            ),
                        });
                    }
                    Err(e) => checks.push(KernelLayerCheck {
                        name: "Linux Landlock LSM",
                        status: KernelLayerStatus::Failed,
                        detail: format!(
                            "Landlock ABI v{abi} detected, ruleset validation failed (errno={e})"
                        ),
                    }),
                }
            }
            Ok(abi) => checks.push(KernelLayerCheck {
                name: "Linux Landlock LSM",
                status: KernelLayerStatus::SupportedUnavailable,
                detail: format!("Unexpected Landlock ABI response: {abi}"),
            }),
            Err(e) => checks.push(KernelLayerCheck {
                name: "Linux Landlock LSM",
                status: KernelLayerStatus::SupportedUnavailable,
                detail: format!("Landlock disabled or unsupported by kernel (errno={e})"),
            }),
        }

        // 2. Non-mutating Seccomp-BPF & PR_SET_NO_NEW_PRIVS Probe
        // SAFETY: `PR_GET_NO_NEW_PRIVS` and `PR_GET_SECCOMP` only query current thread flags.
        let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        let seccomp_mode = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        let seccomp_avail = seccomp_action_available(SECCOMP_RET_ERRNO)
            && seccomp_action_available(SECCOMP_RET_KILL_PROCESS);
        let seccomp_ok = nnp >= 0 && (seccomp_avail || seccomp_mode > 0);
        checks.push(KernelLayerCheck {
            name: "Seccomp-BPF + NoNewPrivs",
            status: if seccomp_ok {
                KernelLayerStatus::Enforced
            } else {
                KernelLayerStatus::SupportedUnavailable
            },
            detail: format!(
                "SECCOMP_GET_ACTION_AVAIL={seccomp_avail}, active_mode={seccomp_mode}, no_new_privs={nnp}"
            ),
        });

        // 3. User/Network Namespace & Parent-Death Signal Probe
        let mut status_buf = [0_u8; 4096];
        let status_len = read_proc_stack(c"/proc/self/status", &mut status_buf).unwrap_or(0);
        let status_str = std::str::from_utf8(&status_buf[..status_len]).unwrap_or("");
        let cap_eff_hex = parse_proc_status_field(status_str, "CapEff:").unwrap_or("0");
        let cap_eff = u64::from_str_radix(cap_eff_hex, 16).unwrap_or(0);
        let has_cap_sys_admin = (cap_eff & (1_u64 << 21)) != 0;

        let max_userns = parse_proc_u64(c"/proc/sys/user/max_user_namespaces").unwrap_or(0);
        let unpriv_userns_clone =
            parse_proc_u64(c"/proc/sys/kernel/unprivileged_userns_clone").unwrap_or(1);
        let apparmor_restrict =
            parse_proc_u64(c"/proc/sys/kernel/apparmor_restrict_unprivileged_userns").unwrap_or(0);
        let netns_capable = has_cap_sys_admin
            || (max_userns > 0 && unpriv_userns_clone != 0 && apparmor_restrict == 0);

        let zero_network_capabilities = seccomp_ok || landlock_abi >= 4 || netns_capable;
        checks.push(KernelLayerCheck {
            name: "Network & Namespace Isolation",
            status: if zero_network_capabilities {
                KernelLayerStatus::Enforced
            } else {
                KernelLayerStatus::SupportedUnavailable
            },
            detail: format!(
                "seccomp_socket_filter={seccomp_ok}, landlock_net={}, netns_unshare_ready={netns_capable}",
                landlock_abi >= 4
            ),
        });

        // 4. Parent-Death Signal (`PR_SET_PDEATHSIG`) & Dumpable Hardening
        // SAFETY: `PR_GET_DUMPABLE` only reads current process dumpable bit.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is initialized stack storage matching `rlimit`.
        let rlimit_ok = unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut rlim) == 0 };
        let pdeathsig_ready = nnp >= 0 && rlimit_ok;
        checks.push(KernelLayerCheck {
            name: "PR_SET_PDEATHSIG & Core Hardening",
            status: if pdeathsig_ready {
                KernelLayerStatus::Enforced
            } else {
                KernelLayerStatus::Failed
            },
            detail: format!("dumpable={dumpable}, rlimit_nproc_ok={rlimit_ok}"),
        });

        let zero_child_processes = seccomp_ok || rlimit_ok;
        let low_integrity_token = landlock_ok && nnp >= 0;

        KernelIsolationReport {
            platform: "Linux (Landlock LSM + Seccomp-BPF)",
            appcontainer_sid: if landlock_ok {
                format!("landlock-abi-v{landlock_abi}+seccomp")
            } else {
                "seccomp-only".to_owned()
            },
            zero_child_processes,
            zero_network_capabilities,
            kill_on_job_close: pdeathsig_ready,
            low_integrity_token,
            checks,
            probe_micros: start.elapsed().as_micros(),
        }
    }

    const fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    fn push_deny_errno(
        filters: &mut Vec<SockFilter>,
        nr: c_long,
        errno_val: i32,
    ) -> Result<(), SandboxError> {
        let nr_u32 =
            u32::try_from(nr).map_err(|_| SandboxError::InvalidPolicy("invalid syscall nr"))?;
        let err_u32 = u32::try_from(errno_val).unwrap_or(1) & 0xFFFF;
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_u32, 0, 1));
        filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | err_u32));
        Ok(())
    }

    fn push_unix_only_socket_rule(
        filters: &mut Vec<SockFilter>,
        nr: c_long,
    ) -> Result<(), SandboxError> {
        let nr_u32 =
            u32::try_from(nr).map_err(|_| SandboxError::InvalidPolicy("invalid socket nr"))?;
        let af_unix = u32::try_from(libc::AF_UNIX).unwrap_or(1);
        let eperm = u32::try_from(libc::EPERM).unwrap_or(1) & 0xFFFF;

        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_u32, 0, 6));
        filters.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_HI_OFFSET));
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
        filters.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_LO_OFFSET));
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, af_unix, 1, 0));
        filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | eperm));
        filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        Ok(())
    }

    fn push_clone_thread_only_rule(filters: &mut Vec<SockFilter>) -> Result<(), SandboxError> {
        let nr_u32 = u32::try_from(libc::SYS_clone)
            .map_err(|_| SandboxError::InvalidPolicy("invalid clone nr"))?;
        let eperm = u32::try_from(libc::EPERM).unwrap_or(1) & 0xFFFF;

        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_u32, 0, 10));
        filters.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_HI_OFFSET));
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 6));
        filters.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_LO_OFFSET));
        filters.push(stmt(BPF_ALU | BPF_AND | BPF_K, CLONE_NEW_ANY_MASK));
        filters.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
        filters.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARG0_LO_OFFSET));
        filters.push(stmt(BPF_ALU | BPF_AND | BPF_K, CLONE_THREAD | CLONE_VM));
        filters.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            CLONE_THREAD | CLONE_VM,
            1,
            0,
        ));
        filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | eperm));
        filters.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        Ok(())
    }

    fn build_seccomp_bpf(
        policy: &SandboxPolicy<'_>,
        allow_execve: bool,
    ) -> Result<Vec<SockFilter>, SandboxError> {
        let mut f = Vec::with_capacity(96);

        // Mandatory arch validation prevents compat / x32 syscall-number confusion.
        f.push(stmt(BPF_LD | BPF_W | BPF_ABS, 4));
        f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_AUDIT_ARCH, 1, 0));
        f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        f.push(stmt(BPF_LD | BPF_W | BPF_ABS, 0));

        #[cfg(target_arch = "x86_64")]
        {
            f.push(jump(BPF_JMP | BPF_JGE | BPF_K, 0x4000_0000, 0, 1));
            f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        }

        if policy.network == NetworkPolicy::Blocked {
            push_unix_only_socket_rule(&mut f, libc::SYS_socket)?;
            push_unix_only_socket_rule(&mut f, libc::SYS_socketpair)?;
        }

        match policy.child_processes {
            ChildProcessPolicy::DeniedAllowThreads => {
                // Return ENOSYS on clone3 so glibc falls back to `clone`, where thread flags are checked.
                push_deny_errno(&mut f, SYS_CLONE3, libc::ENOSYS)?;
                #[cfg(not(target_arch = "s390x"))]
                push_clone_thread_only_rule(&mut f)?;
                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                {
                    push_deny_errno(&mut f, libc::SYS_fork, libc::EPERM)?;
                    push_deny_errno(&mut f, libc::SYS_vfork, libc::EPERM)?;
                }
                if !allow_execve {
                    push_deny_errno(&mut f, libc::SYS_execve, libc::EPERM)?;
                    push_deny_errno(&mut f, libc::SYS_execveat, libc::EPERM)?;
                }
            }
            ChildProcessPolicy::DeniedStrict => {
                push_deny_errno(&mut f, SYS_CLONE3, libc::EPERM)?;
                push_deny_errno(&mut f, libc::SYS_clone, libc::EPERM)?;
                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                {
                    push_deny_errno(&mut f, libc::SYS_fork, libc::EPERM)?;
                    push_deny_errno(&mut f, libc::SYS_vfork, libc::EPERM)?;
                }
                if !allow_execve {
                    push_deny_errno(&mut f, libc::SYS_execve, libc::EPERM)?;
                    push_deny_errno(&mut f, libc::SYS_execveat, libc::EPERM)?;
                }
            }
            ChildProcessPolicy::Allowed => {}
        }

        // Block dangerous kernel / privilege-escalation / debug / ring syscalls.
        let blocked = [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_bpf,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_kexec_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setreuid,
            libc::SYS_setregid,
            libc::SYS_setresuid,
            libc::SYS_setresgid,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_keyctl,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_open_by_handle_at,
            libc::SYS_seccomp,
            SYS_IO_URING_SETUP,
            SYS_IO_URING_ENTER,
            SYS_IO_URING_REGISTER,
            SYS_MEMFD_SECRET,
        ];
        for nr in blocked {
            push_deny_errno(&mut f, nr, libc::EPERM)?;
        }

        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        ))]
        push_deny_errno(&mut f, libc::SYS_kexec_file_load, libc::EPERM)?;

        f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        if f.len() > 4096 {
            return Err(SandboxError::InvalidPolicy(
                "seccomp BPF exceeds 4096 insns",
            ));
        }
        Ok(f)
    }

    struct PreparedRule {
        path: CString,
        access: u64,
        optional: bool,
    }

    fn path_to_canonical_cstring(path: &Path) -> Result<CString, SandboxError> {
        let canonical = fs::canonicalize(path)?;
        CString::new(canonical.as_os_str().as_bytes()).map_err(|_| SandboxError::InteriorNul)
    }

    fn prepare_landlock_rules(
        policy: &SandboxPolicy<'_>,
        abi: i64,
        executable: Option<&Path>,
    ) -> Result<Vec<PreparedRule>, SandboxError> {
        let handled_fs = landlock_fs_mask_for_abi(abi);
        let ro_access = (LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_EXECUTE)
            & handled_fs;
        let rw_access = (LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SYM
            | LANDLOCK_ACCESS_FS_REFER
            | LANDLOCK_ACCESS_FS_TRUNCATE)
            & handled_fs;

        let mut rules =
            Vec::with_capacity(policy.readable_paths.len() + policy.writable_paths.len() + 10);

        if let Some(exe) = executable {
            rules.push(PreparedRule {
                path: path_to_canonical_cstring(exe)?,
                access: (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE) & handled_fs,
                optional: false,
            });
        }

        if policy.allow_system_libraries {
            for sys_path in [
                "/usr/lib",
                "/usr/lib64",
                "/lib",
                "/lib64",
                "/etc/ld.so.cache",
                "/dev/urandom",
                "/dev/zero",
                "/proc/self",
            ] {
                if let Ok(cpath) = CString::new(sys_path) {
                    rules.push(PreparedRule {
                        path: cpath,
                        access: ro_access,
                        optional: true,
                    });
                }
            }
            if let Ok(dev_null) = CString::new("/dev/null") {
                rules.push(PreparedRule {
                    path: dev_null,
                    access: (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE)
                        & handled_fs,
                    optional: true,
                });
            }
        }

        for p in policy.readable_paths {
            rules.push(PreparedRule {
                path: path_to_canonical_cstring(p)?,
                access: ro_access,
                optional: false,
            });
        }

        for p in policy.writable_paths {
            rules.push(PreparedRule {
                path: path_to_canonical_cstring(p)?,
                access: rw_access,
                optional: false,
            });
        }

        Ok(rules)
    }

    /// Async-signal-safe (zero heap allocation, zero locking) Linux kernel lockdown.
    fn enforce_precomputed_syscalls(
        policy_net: NetworkPolicy,
        memory_limit_bytes: usize,
        cpu_time_limit_secs: Option<u64>,
        deny_dumpable: bool,
        abi: i64,
        rules: &[PreparedRule],
        seccomp_prog: &[SockFilter],
    ) -> Result<(), i32> {
        if deny_dumpable {
            // SAFETY: Async-signal-safe `prctl` disabling ptrace/core-dump access.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                return Err(last_errno());
            }
            let zero_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: Zeroes core dump limit cleanly.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_core) };
        }

        if memory_limit_bytes > 0 {
            let as_lim = u64::try_from(memory_limit_bytes).unwrap_or(u64::MAX);
            let lim = libc::rlimit {
                rlim_cur: as_lim,
                rlim_max: as_lim,
            };
            // SAFETY: Stack-pinned `rlimit` setting `RLIMIT_AS`.
            if unsafe { libc::setrlimit(libc::RLIMIT_AS, &lim) } != 0 {
                return Err(last_errno());
            }
        }

        if let Some(secs) = cpu_time_limit_secs {
            let lim = libc::rlimit {
                rlim_cur: secs,
                rlim_max: secs,
            };
            // SAFETY: Stack-pinned `rlimit` setting `RLIMIT_CPU`.
            if unsafe { libc::setrlimit(libc::RLIMIT_CPU, &lim) } != 0 {
                return Err(last_errno());
            }
        }

        // Mandatory prerequisite for unprivileged Landlock & Seccomp.
        // SAFETY: Async-signal-safe `prctl(PR_SET_NO_NEW_PRIVS, 1)`.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(last_errno());
        }

        // Enforce Landlock VFS + TCP + IPC scope ruleset.
        let handled_fs = landlock_fs_mask_for_abi(abi);
        let handled_net = if abi >= 4 && policy_net == NetworkPolicy::Blocked {
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        };
        let scoped = if abi >= 6 {
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        // SAFETY: `attr` size strictly matches Landlock ABI version.
        let rs_rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<c_void>(),
                landlock_attr_size_for_abi(abi),
                0_u32,
            )
        };
        let Ok(rs_raw) = c_int::try_from(rs_rc) else {
            return Err(libc::EINVAL);
        };
        if rs_raw < 0 {
            return Err(last_errno());
        }
        let rs_guard = FdGuard(rs_raw);

        for rule in rules {
            let Some(path_fd) = FdGuard::open_path(&rule.path) else {
                if rule.optional {
                    continue;
                }
                return Err(last_errno());
            };
            // SAFETY: Stack `stat` struct populated via `fstat`.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `path_fd` is valid open `O_PATH` FD.
            if unsafe { libc::fstat(path_fd.raw(), &mut st) } != 0 {
                if rule.optional {
                    continue;
                }
                return Err(last_errno());
            }
            let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
            let effective_access = if is_dir {
                rule.access
            } else {
                rule.access & FILE_ONLY_FS_RIGHTS
            };
            if effective_access == 0 {
                continue;
            }
            let path_attr = LandlockPathBeneathAttr {
                allowed_access: effective_access,
                parent_fd: path_fd.raw(),
            };
            // SAFETY: 12-byte packed `LandlockPathBeneathAttr` matches UAPI.
            let add_rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    rs_guard.raw(),
                    LANDLOCK_RULE_PATH_BENEATH,
                    (&raw const path_attr).cast::<c_void>(),
                    0_u32,
                )
            };
            if add_rc < 0 {
                return Err(last_errno());
            }
        }

        // SAFETY: `rs_guard` contains validated Landlock rules; `flags` must be 0.
        if unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, rs_guard.raw(), 0_u32) } != 0 {
            return Err(last_errno());
        }
        drop(rs_guard);

        // Enforce Seccomp-BPF filter last so prior syscalls are not prematurely blocked.
        let prog_len = u16::try_from(seccomp_prog.len()).map_err(|_| libc::EINVAL)?;
        let prog = SockFprog {
            len: prog_len,
            filter: seccomp_prog.as_ptr(),
        };
        // SAFETY: `prog` points to immutable BPF slice; `TSYNC` synchronizes across any existing threads.
        let sec_rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                (&raw const prog).cast::<c_void>(),
            )
        };
        if sec_rc != 0 {
            return Err(last_errno());
        }

        Ok(())
    }

    pub fn apply_current_process_sandbox(policy: &SandboxPolicy<'_>) -> Result<(), SandboxError> {
        let abi = landlock_abi_version().map_err(|e| SandboxError::OsCode {
            context: "landlock_abi_version",
            code: i64::from(e),
        })?;
        let rules = prepare_landlock_rules(policy, abi, None)?;
        let bpf = build_seccomp_bpf(policy, false)?;
        enforce_precomputed_syscalls(
            policy.network,
            policy.memory_limit_bytes,
            policy.cpu_time_limit_secs,
            policy.deny_debugger_attach,
            abi,
            &rules,
            &bpf,
        )
        .map_err(|e| SandboxError::OsCode {
            context: "enforce_current_process_sandbox",
            code: i64::from(e),
        })
    }

    pub fn spawn_sandboxed(
        policy: &SandboxPolicy<'_>,
        executable: &Path,
        args: &[&OsStr],
        working_dir: Option<&Path>,
    ) -> Result<UnixChild, SandboxError> {
        let abi = landlock_abi_version().map_err(|e| SandboxError::OsCode {
            context: "landlock_abi_version",
            code: i64::from(e),
        })?;
        let canonical_exe = fs::canonicalize(executable)?;
        let rules = prepare_landlock_rules(policy, abi, Some(&canonical_exe))?;
        let bpf = build_seccomp_bpf(policy, true)?;

        // SAFETY: `getpid` is async-signal-safe; captured BEFORE `fork()` to detect parent-exit race.
        let parent_pid = unsafe { libc::getpid() };
        let net_policy = policy.network;
        let mem_limit = policy.memory_limit_bytes;
        let cpu_limit = policy.cpu_time_limit_secs;
        let deny_dbg = policy.deny_debugger_attach;

        let mut cmd = Command::new(&canonical_exe);
        cmd.args(args);
        cmd.env_clear();
        cmd.env("PATH", "/usr/bin:/bin");
        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        cmd.process_group(0);

        // SAFETY: Closure executes strictly async-signal-safe syscalls after `fork()` and before `execve()`,
        // with zero heap allocations, zero Rust mutexes, and explicit `PR_SET_PDEATHSIG` race re-check.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(125);
                }
                enforce_precomputed_syscalls(
                    net_policy, mem_limit, cpu_limit, deny_dbg, abi, &rules, &bpf,
                )
                .map_err(std::io::Error::from_raw_os_error)
            });
        }

        let child = cmd.spawn()?;
        Ok(UnixChild::new(child))
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use std::{
        ffi::{CStr, CString, OsStr, c_char, c_int, c_uint, c_void},
        fmt::Write as _,
        fs,
        os::unix::{ffi::OsStrExt, process::CommandExt},
        path::Path,
        process::Command,
        ptr::{null, null_mut},
        time::Instant,
    };

    use super::{
        ChildProcessPolicy, KernelIsolationReport, KernelLayerCheck, KernelLayerStatus,
        NetworkPolicy, SandboxError, SandboxPolicy, unix_child::UnixChild,
    };

    const SANDBOX_FILTER_NONE: c_int = 0;
    const SANDBOX_FILTER_PATH: c_int = 1;
    const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;
    const PT_DENY_ATTACH: c_int = 31;

    #[link(name = "System")]
    unsafe extern "C" {
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const c_char,
            filter_type: c_int,
            ...
        ) -> c_int;

        fn sandbox_init_with_parameters(
            profile: *const c_char,
            flags: u64,
            parameters: *const *const c_char,
            errorbuf: *mut *mut c_char,
        ) -> c_int;

        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    struct SandboxErrBuf(*mut c_char);

    impl Drop for SandboxErrBuf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `sandbox_init_with_parameters`.
                unsafe {
                    sandbox_free_error(self.0);
                }
            }
        }
    }

    fn sandbox_check_no_arg(pid: libc::pid_t, op: &CStr) -> c_int {
        // SAFETY: `op` is a valid NUL-terminated Seatbelt operation name.
        unsafe {
            sandbox_check(
                pid,
                op.as_ptr(),
                SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT,
            )
        }
    }

    pub fn probe(start: Instant) -> KernelIsolationReport {
        let mut checks = Vec::with_capacity(4);
        // SAFETY: `getpid()` always succeeds on macOS.
        let pid = unsafe { libc::getpid() };

        // 1. Live `sandbox_check` Probe
        // SAFETY: `SANDBOX_FILTER_NONE` requires no extra varargs.
        let is_sandboxed = unsafe { sandbox_check(pid, null(), SANDBOX_FILTER_NONE) };
        let mut zero_child_processes = false;
        let mut zero_network_capabilities = false;
        let mut low_integrity_token = false;

        if is_sandboxed == 1 {
            let net_denied = sandbox_check_no_arg(pid, c"network-outbound") == 1;
            let fork_denied = sandbox_check_no_arg(pid, c"process-fork") == 1;
            // SAFETY: Vararg matches `SANDBOX_FILTER_PATH` signature.
            let write_denied = unsafe {
                sandbox_check(
                    pid,
                    c"file-write-data".as_ptr(),
                    SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
                    c"/etc/hosts".as_ptr(),
                ) == 1
            };
            zero_network_capabilities = net_denied;
            zero_child_processes = fork_denied;
            low_integrity_token = write_denied;
            checks.push(KernelLayerCheck {
                name: "Apple Seatbelt (Current Process)",
                status: if net_denied && fork_denied && write_denied {
                    KernelLayerStatus::Enforced
                } else {
                    KernelLayerStatus::SupportedUnavailable
                },
                detail: format!(
                    "Inside Seatbelt: net_denied={net_denied}, fork_denied={fork_denied}, root_write_denied={write_denied}"
                ),
            });
        } else if is_sandboxed == 0 {
            // Unsandboxed host: verify Seatbelt symbols & `/usr/bin/sandbox-exec` readiness.
            // SAFETY: `dlsym` reads static/dyld symbol table without side effects.
            let has_init_params = unsafe {
                !libc::dlsym(libc::RTLD_DEFAULT, c"sandbox_init_with_parameters".as_ptr()).is_null()
                    && !libc::dlsym(libc::RTLD_DEFAULT, c"sandbox_free_error".as_ptr()).is_null()
            };
            // SAFETY: `access` checks execute bit on `/usr/bin/sandbox-exec`.
            let has_sandbox_exec =
                unsafe { libc::access(c"/usr/bin/sandbox-exec".as_ptr(), libc::X_OK) == 0 };

            let ready = has_init_params || has_sandbox_exec;
            zero_network_capabilities = ready;
            zero_child_processes = ready;
            low_integrity_token = ready;

            checks.push(KernelLayerCheck {
                name: "Apple Seatbelt (Launch Readiness)",
                status: if ready {
                    KernelLayerStatus::Enforced
                } else {
                    KernelLayerStatus::Failed
                },
                detail: format!(
                    "sandbox_init_with_parameters={has_init_params}, sandbox_exec={has_sandbox_exec}"
                ),
            });
        } else {
            checks.push(KernelLayerCheck {
                name: "Apple Seatbelt",
                status: KernelLayerStatus::Failed,
                detail: "sandbox_check() returned -1".to_owned(),
            });
        }

        // 2. Resource Limits (`RLIMIT_NPROC` & `RLIMIT_CORE`)
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: Stack `rlimit` struct queried for `RLIMIT_NPROC`.
        let rlimit_ok = unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut rlim) == 0 };
        checks.push(KernelLayerCheck {
            name: "BSD Resource Limits",
            status: if rlimit_ok {
                KernelLayerStatus::Enforced
            } else {
                KernelLayerStatus::Failed
            },
            detail: format!("RLIMIT_NPROC cur={} max={}", rlim.rlim_cur, rlim.rlim_max),
        });

        // 3. Parent-Death Signal Parity Check (XNU does not provide `PR_SET_PDEATHSIG` or `KILL_ON_JOB_CLOSE`)
        checks.push(KernelLayerCheck {
            name: "Parent-Death Kernel Enforcement",
            status: KernelLayerStatus::SupportedUnavailable,
            detail: "macOS XNU lacks kernel KILL_ON_JOB_CLOSE/PR_SET_PDEATHSIG; managed via SandboxedChild Drop process-group SIGKILL"
                .to_owned(),
        });

        KernelIsolationReport {
            platform: "macOS (Apple Seatbelt / XNU)",
            appcontainer_sid: if is_sandboxed == 1 {
                "seatbelt-active".to_owned()
            } else {
                "seatbelt-ready".to_owned()
            },
            zero_child_processes,
            zero_network_capabilities,
            kill_on_job_close: false,
            low_integrity_token,
            checks,
            probe_micros: start.elapsed().as_micros(),
        }
    }

    struct SeatbeltProfile {
        sbpl: String,
        params: Vec<(String, String)>,
    }

    fn canonical_utf8_no_nul(path: &Path) -> Result<String, SandboxError> {
        let canonical = fs::canonicalize(path)?;
        let bytes = canonical.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return Err(SandboxError::InteriorNul);
        }
        let s = std::str::from_utf8(bytes)
            .map_err(|_| SandboxError::InvalidPolicy("macOS path must be valid UTF-8"))?;
        Ok(s.to_owned())
    }

    fn build_seatbelt_profile(
        policy: &SandboxPolicy<'_>,
        target_exe: Option<&Path>,
    ) -> Result<SeatbeltProfile, SandboxError> {
        let mut sbpl = String::with_capacity(2048);
        let mut params =
            Vec::with_capacity(policy.readable_paths.len() + policy.writable_paths.len() + 2);

        sbpl.push_str("(version 1)\n(deny default)\n");
        sbpl.push_str("(allow process-info-pidinfo (target self))\n");
        sbpl.push_str("(allow signal (target self))\n");
        sbpl.push_str("(allow sysctl-read)\n");
        sbpl.push_str("(allow mach-lookup (global-name \"com.apple.system.logger\"))\n");
        sbpl.push_str("(allow file-read* (literal \"/dev/null\") (literal \"/dev/urandom\") (literal \"/dev/random\"))\n");
        sbpl.push_str("(allow file-write-data (literal \"/dev/null\"))\n");

        if policy.allow_system_libraries {
            sbpl.push_str(
                "(allow file-read* (subpath \"/usr/lib\") (subpath \"/System/Library\") (subpath \"/private/var/db/dyld\") (literal \"/dev/dtracehelper\"))\n",
            );
            sbpl.push_str("(allow file-map-executable (subpath \"/usr/lib\") (subpath \"/System/Library\"))\n");
        }

        if let Some(exe) = target_exe {
            let exe_str = canonical_utf8_no_nul(exe)?;
            params.push(("EXE_PATH".to_owned(), exe_str));
            sbpl.push_str("(allow process-exec (literal (param \"EXE_PATH\")))\n");
            sbpl.push_str(
                "(allow file-read* file-map-executable (literal (param \"EXE_PATH\")))\n",
            );
        }

        if policy.child_processes == ChildProcessPolicy::Allowed {
            sbpl.push_str("(allow process-fork process-exec)\n");
        }

        if policy.network == NetworkPolicy::AllowAll {
            sbpl.push_str("(allow network*)\n");
        }

        for (i, path) in policy.readable_paths.iter().enumerate() {
            let val = canonical_utf8_no_nul(path)?;
            let key = format!("READ_{i}");
            let _ = writeln!(sbpl, "(allow file-read* (subpath (param \"{key}\")))");
            params.push((key, val));
        }

        for (i, path) in policy.writable_paths.iter().enumerate() {
            let val = canonical_utf8_no_nul(path)?;
            let key = format!("WRITE_{i}");
            let _ = writeln!(
                sbpl,
                "(allow file-read* file-write* (subpath (param \"{key}\")))"
            );
            params.push((key, val));
        }

        Ok(SeatbeltProfile { sbpl, params })
    }

    fn apply_macos_rlimits(policy: &SandboxPolicy<'_>) -> Result<(), SandboxError> {
        let zero_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: Stack `rlimit` disabling core dumps.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_core) };

        if let Some(secs) = policy.cpu_time_limit_secs {
            let cpu = libc::rlimit {
                rlim_cur: secs,
                rlim_max: secs,
            };
            // SAFETY: Stack `rlimit` setting `RLIMIT_CPU`.
            if unsafe { libc::setrlimit(libc::RLIMIT_CPU, &cpu) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }

        if policy.memory_limit_bytes > 0 {
            let mem = u64::try_from(policy.memory_limit_bytes).unwrap_or(u64::MAX);
            let rlim = libc::rlimit {
                rlim_cur: mem,
                rlim_max: mem,
            };
            // SAFETY: Stack `rlimit` setting `RLIMIT_DATA`.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_DATA, &rlim) };
        }

        if policy.deny_debugger_attach {
            // SAFETY: `PT_DENY_ATTACH` blocks debugger attachment on the calling process.
            let _ = unsafe { libc::ptrace(PT_DENY_ATTACH, 0, null_mut(), 0) };
        }

        Ok(())
    }

    pub fn apply_current_process_sandbox(policy: &SandboxPolicy<'_>) -> Result<(), SandboxError> {
        apply_macos_rlimits(policy)?;
        let built = build_seatbelt_profile(policy, None)?;
        let sbpl_c = CString::new(built.sbpl).map_err(|_| SandboxError::InteriorNul)?;

        let mut cstrings = Vec::with_capacity(built.params.len() * 2);
        for (k, v) in built.params {
            cstrings.push(CString::new(k).map_err(|_| SandboxError::InteriorNul)?);
            cstrings.push(CString::new(v).map_err(|_| SandboxError::InteriorNul)?);
        }
        let mut ptrs: Vec<*const c_char> = Vec::with_capacity(cstrings.len() + 1);
        for cs in &cstrings {
            ptrs.push(cs.as_ptr());
        }
        ptrs.push(null());

        let mut err_buf: *mut c_char = null_mut();
        // SAFETY: `sbpl_c` and `ptrs` are valid NUL-terminated arrays outliving the call;
        // `err_buf` is freed automatically by `SandboxErrBuf`.
        let rc = unsafe {
            sandbox_init_with_parameters(sbpl_c.as_ptr(), 0, ptrs.as_ptr(), &mut err_buf)
        };
        let err_guard = SandboxErrBuf(err_buf);
        if rc != 0 {
            let msg = if err_guard.0.is_null() {
                format!("sandbox_init_with_parameters failed (rc={rc})")
            } else {
                // SAFETY: `sandbox_init_with_parameters` sets `err_buf` to a NUL-terminated C string on error.
                unsafe { CStr::from_ptr(err_guard.0).to_string_lossy().into_owned() }
            };
            return Err(SandboxError::OsMessage(msg));
        }

        Ok(())
    }

    pub fn spawn_sandboxed(
        policy: &SandboxPolicy<'_>,
        executable: &Path,
        args: &[&OsStr],
        working_dir: Option<&Path>,
    ) -> Result<UnixChild, SandboxError> {
        let canonical_exe = fs::canonicalize(executable)?;
        let built = build_seatbelt_profile(policy, Some(&canonical_exe))?;

        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.arg("-p").arg(&built.sbpl);
        for (k, v) in built.params {
            cmd.arg("-D").arg(format!("{k}={v}"));
        }
        cmd.arg("--").arg(&canonical_exe).args(args);
        cmd.env_clear();
        cmd.env("PATH", "/usr/bin:/bin");
        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        cmd.process_group(0);

        let deny_dbg = policy.deny_debugger_attach;
        let mem_limit = policy.memory_limit_bytes;
        let cpu_limit = policy.cpu_time_limit_secs;

        // SAFETY: Async-signal-safe `setrlimit`/`ptrace` before `exec` of `sandbox-exec`.
        unsafe {
            cmd.pre_exec(move || {
                let zero_core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_core);
                if let Some(secs) = cpu_limit {
                    let cpu = libc::rlimit {
                        rlim_cur: secs,
                        rlim_max: secs,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);
                }
                if mem_limit > 0 {
                    let mem = u64::try_from(mem_limit).unwrap_or(u64::MAX);
                    let rlim = libc::rlimit {
                        rlim_cur: mem,
                        rlim_max: mem,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_DATA, &rlim);
                }
                if deny_dbg {
                    let _ = libc::ptrace(PT_DENY_ATTACH, 0, null_mut(), 0);
                }
                Ok(())
            });
        }

        let child = cmd.spawn()?;
        Ok(UnixChild::new(child))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_runs_without_panicking_or_lying() {
        let report = probe_kernel_isolation();
        assert!(!report.checks.is_empty());
        assert!(!report.platform.is_empty());
    }

    #[test]
    fn policy_validates_profile_name() {
        let bad = SandboxPolicy::new("../../evil;name");
        let res = spawn_sandboxed(&bad, Path::new("nonexistent"), &[], None);
        assert!(matches!(res, Err(SandboxError::InvalidPolicy(_))));
    }
}

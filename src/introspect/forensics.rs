use crate::introspect::windows::get_process_name;
use crate::types::ProcessTelemetry;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GR_GDIOBJECTS, GR_USEROBJECTS, GetExitCodeProcess, GetGuiResources, GetProcessTimes,
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

const STILL_ACTIVE_CODE: u32 = 259;

struct TrackedProc {
    pid: u32,
    name: String,
    handle: HANDLE,
    baseline_gdi: u32,
    baseline_user: u32,
    last_gdi: u32,
    last_user: u32,
    last_cpu_100ns: u64,
    last_sample_at: Instant,
    exited: bool,
    exit_code: Option<u32>,
}

unsafe impl Send for TrackedProc {}

impl Drop for TrackedProc {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = HANDLE::default();
        }
    }
}

struct ProcessTreeCache {
    updated_at: Instant,
    parent_by_pid: HashMap<u32, u32>,
    children_by_parent: HashMap<u32, Vec<u32>>,
}

/// ~3-microsecond per-PID OS process forensics tracker.
/// Keeps lightweight `PROCESS_QUERY_LIMITED_INFORMATION` handles so crash exit codes
/// (`STATUS_ACCESS_VIOLATION`, etc.) survive process death, computes CPU% deltas to distinguish
/// spin-hangs from 0%-CPU deadlocks, detects GDI/USER handle leaks, and resolves child PID trees
/// (such as `msedgewebview2.exe` and `xlide-engine.exe` spawned by `EXCEL.EXE`).
pub struct ProcessForensicsTracker {
    tracked: Mutex<HashMap<u32, TrackedProc>>,
    tree_cache: Mutex<Option<ProcessTreeCache>>,
}

impl ProcessForensicsTracker {
    pub fn new() -> Self {
        Self {
            tracked: Mutex::new(HashMap::new()),
            tree_cache: Mutex::new(None),
        }
    }

    /// Expands `root_pids` to include all live descendant child PIDs (e.g., WebView2 renderer/GPU
    /// processes and out-of-process analyzers spawned under an authorized Office host).
    pub fn expand_descendant_pids(&self, root_pids: &[u32]) -> HashSet<u32> {
        let mut expanded: HashSet<u32> = root_pids.iter().copied().filter(|&p| p != 0).collect();
        if expanded.is_empty() {
            return expanded;
        }
        let children_map = self.snapshot_children_map();
        let mut stack: Vec<u32> = expanded.iter().copied().collect();
        while let Some(pid) = stack.pop() {
            if let Some(kids) = children_map.get(&pid) {
                for &kid in kids {
                    if expanded.insert(kid) {
                        stack.push(kid);
                    }
                }
            }
        }
        expanded
    }

    /// Returns whether `pid` is equal to or a descendant of any PID in `ancestors`.
    pub fn is_pid_in_tree(&self, pid: u32, ancestors: &[u32]) -> bool {
        if pid == 0 || ancestors.is_empty() {
            return false;
        }
        if ancestors.contains(&pid) {
            return true;
        }
        let parent_map = self.snapshot_parent_map();
        let mut cur = pid;
        for _ in 0..8 {
            let Some(&ppid) = parent_map.get(&cur) else {
                break;
            };
            if ppid == 0 || ppid == cur {
                break;
            }
            if ancestors.contains(&ppid) {
                return true;
            }
            cur = ppid;
        }
        false
    }

    /// Samples telemetry for all `active_pids` plus any previously tracked PIDs (detecting exits
    /// and crash NTSTATUS codes immediately!).
    pub fn sample_pids(
        &self,
        active_pids: &[u32],
        blocked_pids: &HashSet<u32>,
    ) -> (Vec<ProcessTelemetry>, Vec<String>) {
        let now = Instant::now();
        let mut map = self.tracked.lock();
        let mut alerts = Vec::new();
        let mut out = Vec::with_capacity(active_pids.len());

        // Ensure every currently active PID has a cached query handle.
        for &pid in active_pids {
            if pid == 0 || map.contains_key(&pid) {
                continue;
            }
            if let Ok(handle) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            {
                let gdi = query_gdi_handles(handle);
                let user = query_user_handles(handle);
                let cpu_100ns = query_cpu_100ns(handle).unwrap_or(0);
                let name = get_process_name(pid);
                map.insert(
                    pid,
                    TrackedProc {
                        pid,
                        name,
                        handle,
                        baseline_gdi: gdi,
                        baseline_user: user,
                        last_gdi: gdi,
                        last_user: user,
                        last_cpu_100ns: cpu_100ns,
                        last_sample_at: now,
                        exited: false,
                        exit_code: None,
                    },
                );
            }
        }

        let active_set: HashSet<u32> = active_pids.iter().copied().collect();
        let mut to_remove = Vec::new();
        let children_map = self.snapshot_children_map();

        for (&pid, tp) in map.iter_mut() {
            let mut exit_code = STILL_ACTIVE_CODE;
            let got_exit = unsafe { GetExitCodeProcess(tp.handle, &mut exit_code) }.is_ok();
            let alive = got_exit && exit_code == STILL_ACTIVE_CODE;

            if !alive {
                tp.exited = true;
                tp.exit_code = Some(exit_code);
                let status_str = format_exit_status(exit_code);
                if exit_code != 0 {
                    alerts.push(format!(
                        "[PROCESS_CRASHED] pid={} [{}] {}",
                        tp.pid, tp.name, status_str
                    ));
                } else {
                    alerts.push(format!(
                        "[PROCESS_EXITED] pid={} [{}] {}",
                        tp.pid, tp.name, status_str
                    ));
                }
                out.push(ProcessTelemetry {
                    pid: tp.pid,
                    process_name: tp.name.clone(),
                    alive: false,
                    exit_code: Some(exit_code),
                    status: status_str,
                    cpu_percent: 0.0,
                    working_set_kb: 0,
                    gdi_handles: 0,
                    user_handles: 0,
                    gdi_delta: 0,
                    user_delta: 0,
                    gdi_baseline_delta: 0,
                    user_baseline_delta: 0,
                    child_pid_count: 0,
                    hang_classification: None,
                });
                to_remove.push(pid);
                continue;
            }

            // Skip querying stale previously-tracked PIDs that are no longer in the requested workspace filter
            // (keep handle alive up to 64 tracked processes so sudden crashes are still detected).
            if !active_set.contains(&pid) {
                continue;
            }

            let gdi = query_gdi_handles(tp.handle);
            let user = query_user_handles(tp.handle);
            let ws_kb = query_working_set_kb(tp.handle);
            let cpu_100ns = query_cpu_100ns(tp.handle).unwrap_or(tp.last_cpu_100ns);

            let dt_100ns = now.duration_since(tp.last_sample_at).as_nanos() as u64 / 100;
            let d_cpu = cpu_100ns.saturating_sub(tp.last_cpu_100ns);
            let cpu_pct = if dt_100ns >= 10_000 {
                ((d_cpu as f64 / dt_100ns as f64) * 100.0).clamp(0.0, 1600.0) as f32
            } else {
                0.0
            };

            let gdi_delta = (gdi as i32) - (tp.last_gdi as i32);
            let user_delta = (user as i32) - (tp.last_user as i32);
            let gdi_base_delta = (gdi as i32) - (tp.baseline_gdi as i32);
            let user_base_delta = (user as i32) - (tp.baseline_user as i32);

            tp.last_gdi = gdi;
            tp.last_user = user;
            tp.last_cpu_100ns = cpu_100ns;
            tp.last_sample_at = now;

            let hang_classification = if blocked_pids.contains(&pid) {
                let kind = if cpu_pct >= 35.0 {
                    format!("SPIN_HANG (CPU={cpu_pct:.0}%, busy loop or parser stall)")
                } else {
                    format!("WAIT_DEADLOCK (CPU={cpu_pct:.1}%, blocked on kernel wait / mutex / sync COM)")
                };
                alerts.push(format!(
                    "[HANG_CLASSIFICATION] pid={} [{}] {}",
                    tp.pid, tp.name, kind
                ));
                Some(kind)
            } else {
                None
            };

            if gdi_delta >= 25 || gdi_base_delta >= 60 || gdi >= 2500 {
                alerts.push(format!(
                    "[GDI_HANDLE_LEAK] pid={} [{}] GDI={} (step {:+}, since_start {:+})",
                    tp.pid, tp.name, gdi, gdi_delta, gdi_base_delta
                ));
            }
            if user_delta >= 25 || user_base_delta >= 60 || user >= 2500 {
                alerts.push(format!(
                    "[USER_HANDLE_LEAK] pid={} [{}] USER={} (step {:+}, since_start {:+})",
                    tp.pid, tp.name, user, user_delta, user_base_delta
                ));
            }

            let child_pid_count = children_map.get(&pid).map(|v| v.len()).unwrap_or(0);
            out.push(ProcessTelemetry {
                pid: tp.pid,
                process_name: tp.name.clone(),
                alive: true,
                exit_code: None,
                status: "alive".into(),
                cpu_percent: (cpu_pct * 10.0).round() / 10.0,
                working_set_kb: ws_kb,
                gdi_handles: gdi,
                user_handles: user,
                gdi_delta,
                user_delta,
                gdi_baseline_delta: gdi_base_delta,
                user_baseline_delta: user_base_delta,
                child_pid_count,
                hang_classification,
            });
        }

        for dead_pid in to_remove {
            map.remove(&dead_pid);
        }
        // Cap tracked map to avoid retaining long-abandoned PIDs.
        if map.len() > 64 {
            let stale: Vec<u32> = map
                .keys()
                .copied()
                .filter(|p| !active_set.contains(p))
                .take(map.len() - 64)
                .collect();
            for p in stale {
                map.remove(&p);
            }
        }

        out.sort_by_key(|p| (!p.alive, p.pid));
        (out, alerts)
    }

    fn refresh_tree_if_stale(&self) {
        let mut guard = self.tree_cache.lock();
        if let Some(c) = guard.as_ref() {
            if c.updated_at.elapsed() < Duration::from_millis(250) {
                return;
            }
        }
        let (parent_by_pid, children_by_parent) = build_process_tree_maps();
        *guard = Some(ProcessTreeCache {
            updated_at: Instant::now(),
            parent_by_pid,
            children_by_parent,
        });
    }

    fn snapshot_parent_map(&self) -> HashMap<u32, u32> {
        self.refresh_tree_if_stale();
        self.tree_cache
            .lock()
            .as_ref()
            .map(|c| c.parent_by_pid.clone())
            .unwrap_or_default()
    }

    fn snapshot_children_map(&self) -> HashMap<u32, Vec<u32>> {
        self.refresh_tree_if_stale();
        self.tree_cache
            .lock()
            .as_ref()
            .map(|c| c.children_by_parent.clone())
            .unwrap_or_default()
    }
}

fn build_process_tree_maps() -> (HashMap<u32, u32>, HashMap<u32, Vec<u32>>) {
    let mut parent_by_pid = HashMap::with_capacity(256);
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::with_capacity(128);
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return (parent_by_pid, children_by_parent);
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                if pid != 0 {
                    parent_by_pid.insert(pid, ppid);
                    children_by_parent.entry(ppid).or_default().push(pid);
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    (parent_by_pid, children_by_parent)
}

fn query_gdi_handles(handle: HANDLE) -> u32 {
    unsafe { GetGuiResources(handle, GR_GDIOBJECTS) }
}

fn query_user_handles(handle: HANDLE) -> u32 {
    unsafe { GetGuiResources(handle, GR_USEROBJECTS) }
}

fn query_working_set_kb(handle: HANDLE) -> u64 {
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let ok = unsafe { K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb) }.as_bool();
    if ok {
        (pmc.WorkingSetSize as u64) / 1024
    } else {
        0
    }
}

fn query_cpu_100ns(handle: HANDLE) -> Option<u64> {
    let mut create = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user).ok()? };
    let k = ((kernel.dwHighDateTime as u64) << 32) | (kernel.dwLowDateTime as u64);
    let u = ((user.dwHighDateTime as u64) << 32) | (user.dwLowDateTime as u64);
    Some(k.saturating_add(u))
}

pub fn format_exit_status(code: u32) -> String {
    let label = match code {
        0 => "NORMAL_EXIT",
        0xC000_0005 => "STATUS_ACCESS_VIOLATION",
        0xC000_00FD => "STATUS_STACK_OVERFLOW",
        0xC000_0374 => "STATUS_HEAP_CORRUPTION",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0xC000_001D => "STATUS_ILLEGAL_INSTRUCTION",
        0xC000_0094 => "STATUS_INTEGER_DIVIDE_BY_ZERO",
        0xC000_013A => "STATUS_CONTROL_C_EXIT",
        0x4000_0015 => "STATUS_FATAL_APP_EXIT",
        0x8000_0003 => "STATUS_BREAKPOINT",
        0xE043_4352 => "CLR_UNHANDLED_EXCEPTION",
        _ if (code & 0xC000_0000) == 0xC000_0000 => "NTSTATUS_FATAL_CRASH",
        _ => "NON_ZERO_EXIT",
    };
    if code == 0 {
        format!("exited(0 {label})")
    } else {
        format!("crashed(0x{code:08X} {label})")
    }
}

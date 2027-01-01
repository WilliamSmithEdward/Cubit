use crate::introspect::windows::get_window_title;
use crate::types::{DesktopEvent, now_unix_ms};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, EVENT_OBJECT_CREATE, EVENT_OBJECT_DESTROY, EVENT_OBJECT_FOCUS,
    EVENT_OBJECT_SHOW, EVENT_SYSTEM_DIALOGEND, EVENT_SYSTEM_DIALOGSTART, EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MENUPOPUPEND, EVENT_SYSTEM_MENUPOPUPSTART, EVENT_SYSTEM_MOVESIZEEND, GetMessageW,
    GetWindowThreadProcessId, MSG, OBJID_WINDOW, TranslateMessage, WINEVENT_OUTOFCONTEXT,
    WINEVENT_SKIPOWNPROCESS,
};

const MAX_EVENT_HISTORY: usize = 512;

struct SharedEventLog {
    seq: AtomicU64,
    events: Mutex<VecDeque<DesktopEvent>>,
}

static GLOBAL_LOG: OnceLock<SharedEventLog> = OnceLock::new();

fn global_log() -> &'static SharedEventLog {
    GLOBAL_LOG.get_or_init(|| SharedEventLog {
        seq: AtomicU64::new(0),
        events: Mutex::new(VecDeque::with_capacity(MAX_EVENT_HISTORY)),
    })
}

unsafe extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    _id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    // Filter noisy non-window create/destroy/show events.
    let is_window_lifecycle = matches!(
        event,
        EVENT_OBJECT_CREATE | EVENT_OBJECT_DESTROY | EVENT_OBJECT_SHOW
    );
    if is_window_lifecycle && id_object != OBJID_WINDOW.0 {
        return;
    }

    let kind = match event {
        EVENT_SYSTEM_FOREGROUND => "foreground_changed",
        EVENT_OBJECT_FOCUS => "focus_changed",
        EVENT_SYSTEM_DIALOGSTART => "dialog_start",
        EVENT_SYSTEM_DIALOGEND => "dialog_end",
        EVENT_SYSTEM_MENUPOPUPSTART => "menu_open",
        EVENT_SYSTEM_MENUPOPUPEND => "menu_close",
        EVENT_SYSTEM_MOVESIZEEND => "window_moved",
        EVENT_OBJECT_CREATE => "window_created",
        EVENT_OBJECT_DESTROY => "window_destroyed",
        EVENT_OBJECT_SHOW => "window_shown",
        _ => return,
    };

    let mut pid = 0u32;
    if !hwnd.0.is_null() {
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
    }
    let title = if !hwnd.0.is_null() && event != EVENT_OBJECT_DESTROY {
        let t = get_window_title(hwnd);
        if t.is_empty() { None } else { Some(t) }
    } else {
        None
    };

    // Skip nameless internal helper window churn.
    if is_window_lifecycle && title.is_none() {
        return;
    }

    let log = global_log();
    let seq = log.seq.fetch_add(1, Ordering::AcqRel) + 1;
    let ev = DesktopEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        kind: kind.to_string(),
        hwnd: hwnd.0 as u64,
        pid,
        title,
    };

    let mut guard = log.events.lock();
    if guard.len() >= MAX_EVENT_HISTORY {
        guard.pop_front();
    }
    guard.push_back(ev);
}

/// Background desktop event monitor recording focus, foreground, dialog, menu, and window events
/// in real time so agents detect transient popups, modals, and instant UI reactions.
pub struct EventMonitor {
    last_read_seq: AtomicU64,
}

static HOOK_STARTED: OnceLock<()> = OnceLock::new();

impl EventMonitor {
    pub fn start() -> Self {
        let _ = global_log();
        HOOK_STARTED.get_or_init(|| {
            let _ = thread::Builder::new()
                .name("cubit-winevent".into())
                .spawn(|| unsafe {
                    let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
                    let hooks = [
                        SetWinEventHook(
                            EVENT_SYSTEM_FOREGROUND,
                            EVENT_SYSTEM_FOREGROUND,
                            None,
                            Some(win_event_proc),
                            0,
                            0,
                            flags,
                        ),
                        SetWinEventHook(
                            EVENT_SYSTEM_MENUPOPUPSTART,
                            EVENT_SYSTEM_MENUPOPUPEND,
                            None,
                            Some(win_event_proc),
                            0,
                            0,
                            flags,
                        ),
                        SetWinEventHook(
                            EVENT_SYSTEM_MOVESIZEEND,
                            EVENT_SYSTEM_MOVESIZEEND,
                            None,
                            Some(win_event_proc),
                            0,
                            0,
                            flags,
                        ),
                        SetWinEventHook(
                            EVENT_SYSTEM_DIALOGSTART,
                            EVENT_SYSTEM_DIALOGEND,
                            None,
                            Some(win_event_proc),
                            0,
                            0,
                            flags,
                        ),
                        SetWinEventHook(
                            EVENT_OBJECT_CREATE,
                            EVENT_OBJECT_SHOW,
                            None,
                            Some(win_event_proc),
                            0,
                            0,
                            flags,
                        ),
                        SetWinEventHook(
                            EVENT_OBJECT_FOCUS,
                            EVENT_OBJECT_FOCUS,
                            None,
                            Some(win_event_proc),
                            0,
                            0,
                            flags,
                        ),
                    ];

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }

                    for h in hooks {
                        if !h.is_invalid() {
                            let _ = UnhookWinEvent(h);
                        }
                    }
                });
        });

        Self {
            last_read_seq: AtomicU64::new(global_log().seq.load(Ordering::Acquire)),
        }
    }

    pub fn current_seq(&self) -> u64 {
        global_log().seq.load(Ordering::Acquire)
    }

    /// Checks whether any desktop event newer than `since_seq` occurred (optionally filtered to
    /// `target_pid` so unrelated background apps never stall window-scoped settlement), returning
    /// `(matched, latest_global_seq)`.
    pub fn has_event_since_for_pid(&self, since_seq: u64, target_pid: Option<u32>) -> (bool, u64) {
        let log = global_log();
        let cur = log.seq.load(Ordering::Acquire);
        if cur == since_seq {
            return (false, cur);
        }
        let Some(pid) = target_pid.filter(|&p| p != 0) else {
            return (true, cur);
        };
        let guard = log.events.lock();
        let matched = guard.iter().rev().take_while(|e| e.seq > since_seq).any(|e| e.pid == pid);
        (matched, cur)
    }

    /// Checks whether any window-lifecycle event (`window_created`, `window_shown`, `dialog_start`,
    /// `window_destroyed`, `foreground_changed`) or any event from `tracked_pids` occurred since
    /// `since_seq`, returning `(matched, latest_global_seq)` for sub-10ms `watch_workspace` wakeups.
    pub fn has_workspace_event_since(
        &self,
        since_seq: u64,
        tracked_pids: &std::collections::HashSet<u32>,
    ) -> (bool, u64) {
        let log = global_log();
        let cur = log.seq.load(Ordering::Acquire);
        if cur == since_seq {
            return (false, cur);
        }
        let guard = log.events.lock();
        let matched = guard.iter().rev().take_while(|e| e.seq > since_seq).any(|e| {
            tracked_pids.is_empty()
                || tracked_pids.contains(&e.pid)
                || matches!(
                    e.kind.as_str(),
                    "window_created" | "window_shown" | "dialog_start" | "window_destroyed"
                )
        });
        (matched, cur)
    }

    /// Returns events newer than the last drain call and advances the read cursor.
    pub fn drain_recent(&self, max_items: usize) -> Vec<DesktopEvent> {
        let since = self.last_read_seq.load(Ordering::Acquire);
        let log = global_log();
        let guard = log.events.lock();
        let mut out: Vec<DesktopEvent> = guard
            .iter()
            .filter(|e| e.seq > since)
            .cloned()
            .collect();
        if let Some(last) = out.last() {
            self.last_read_seq.store(last.seq, Ordering::Release);
        }
        if out.len() > max_items {
            out.drain(0..out.len() - max_items);
        }
        out
    }

    /// Returns the last `limit` events without advancing the drain cursor.
    pub fn peek_recent(&self, limit: usize) -> Vec<DesktopEvent> {
        let guard = global_log().events.lock();
        let n = guard.len();
        let skip = n.saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    pub fn clear(&self) {
        let mut guard = global_log().events.lock();
        guard.clear();
        self.last_read_seq
            .store(global_log().seq.load(Ordering::Acquire), Ordering::Release);
    }
}

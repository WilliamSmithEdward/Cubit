pub mod keys;

use crate::dpi::{init_dpi_awareness, precise_sleep, to_virtual_desktop_normalized};
use crate::input::keys::{KeySpec, parse_key_chord, parse_single_key};
use crate::introspect::forensics::ProcessForensicsTracker;
use crate::introspect::windows::{
    WindowAuthInfo, auth_info_at_point, auth_info_for_hwnd, fast_foreground_hwnd_pid,
    get_cursor_state, get_window_title, hwnd_thread_id, list_windows,
};
use crate::types::{GuardrailsConfig, MouseButton, Point};
use anyhow::{Result, anyhow};
use parking_lot::{Mutex, RwLock};
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSE_EVENT_FLAGS,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
    MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_ESCAPE, VK_F4, VK_LCONTROL,
    VK_LMENU, VK_LWIN, VK_MENU, VK_PAUSE, VK_RCONTROL, VK_RMENU, VK_RWIN, VK_SPACE, VK_TAB,
};

use windows::Win32::UI::WindowsAndMessaging::SetCursorPos;
const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;
const WHEEL_DELTA: i32 = 120;

/// Ultra-low-latency Win32 SendInput controller with DPI-exact virtual-desktop mapping,
/// batched single-syscall Unicode typing, post-move verification, and safety guardrails.
pub struct InputController {
    guardrails: RwLock<GuardrailsConfig>,
    guardrails_locked: AtomicBool,
    forensics: Arc<ProcessForensicsTracker>,
    /// Tracks where Cubit last intentionally positioned the cursor AND explicit pre-script idle host
    /// cursors (to avoid false positives when VM/RDP/Parsec drivers snap back to idle host coords).
    last_agent_cursor: Mutex<Option<(Point, Instant)>>,
    idle_host_cursors: Mutex<Vec<Point>>,
    /// Tracks held mouse buttons and held keys so any mid-drag/mid-chord abort or human takeover
    /// automatically releases stuck inputs cleanly!
    held_mouse_buttons: Mutex<Vec<MouseButton>>,
    held_keys: Mutex<Vec<KeySpec>>,
}

impl InputController {
    pub fn new() -> Self {
        Self::new_with_forensics(Arc::new(ProcessForensicsTracker::new()))
    }

    pub fn new_with_forensics(forensics: Arc<ProcessForensicsTracker>) -> Self {
        init_dpi_awareness();
        Self {
            guardrails: RwLock::new(GuardrailsConfig::default()),
            guardrails_locked: AtomicBool::new(false),
            forensics,
            last_agent_cursor: Mutex::new(None),
            idle_host_cursors: Mutex::new(Vec::new()),
            held_mouse_buttons: Mutex::new(Vec::new()),
            held_keys: Mutex::new(Vec::new()),
        }
    }

    /// Releases any logically held mouse buttons or keyboard keys (prevents stuck drag / stuck Ctrl on abort!).
    pub fn release_all_held_inputs(&self) {
        let btns: Vec<MouseButton> = std::mem::take(&mut *self.held_mouse_buttons.lock());
        let keys: Vec<KeySpec> = std::mem::take(&mut *self.held_keys.lock());
        if btns.is_empty() && keys.is_empty() {
            return;
        }
        let mut batch = Vec::with_capacity(btns.len() + keys.len());
        for b in btns {
            let (_, up_flag, data) = Self::mouse_button_flags(b);
            batch.push(Self::mouse_btn_input(up_flag, data));
        }
        for k in keys.into_iter().rev() {
            batch.push(Self::key_input(k, true));
        }
        let _ = Self::send_inputs(&batch);
    }

    /// Resets the human mouse-takeover tracking baseline (call at start of a script or user handoff).
    pub fn clear_takeover_baseline(&self) {
        *self.last_agent_cursor.lock() = None;
        let cur = get_cursor_state().pos;
        let mut idles = self.idle_host_cursors.lock();
        if !idles
            .iter()
            .any(|p| (p.x - cur.x).abs() <= 4 && (p.y - cur.y).abs() <= 4)
        {
            if idles.len() >= 3 {
                idles.remove(1); // Keep index 0 (session-start host cursor) + most recent handoffs
            }
            idles.push(cur);
        }
    }

    /// Records the cursor position last intentionally set by Cubit.
    pub fn record_agent_cursor(&self, pt: Point) {
        *self.last_agent_cursor.lock() = Some((pt, Instant::now()));
    }

    /// Checks whether the human user has physically moved the mouse away from Cubit's last position.
    pub fn check_user_takeover(&self) -> Result<()> {
        let cfg = self.guardrails.read().clone();
        if !cfg.abort_on_user_mouse_move {
            return Ok(());
        }
        let threshold = if cfg.user_move_threshold_px > 0 {
            cfg.user_move_threshold_px
        } else {
            50
        };
        if let Some((expected, at)) = *self.last_agent_cursor.lock() {
            if at.elapsed() < Duration::from_secs(5) {
                let cur = get_cursor_state().pos;
                // Ignore exact snap-backs to recorded pre-script idle host cursors on VM/Parsec/RDP hosts.
                if self
                    .idle_host_cursors
                    .lock()
                    .iter()
                    .any(|idle| (cur.x - idle.x).abs() <= 4 && (cur.y - idle.y).abs() <= 4)
                {
                    return Ok(());
                }
                let dx = (cur.x - expected.x).abs();
                let dy = (cur.y - expected.y).abs();
                if dx > threshold || dy > threshold {
                    return Err(anyhow!(
                        "USER_TAKEOVER_DETECTED: human moved cursor from ({},{}) to ({},{}) (delta {},{}); yielding control immediately",
                        expected.x, expected.y, cur.x, cur.y, dx, dy
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn get_guardrails(&self) -> GuardrailsConfig {
        let mut g = self.guardrails.read().clone();
        g.locked = self.guardrails_locked.load(Ordering::Acquire);
        if Self::check_kill_hotkey() {
            g.kill_switch_tripped = true;
        }
        g
    }

    pub fn is_guardrails_locked(&self) -> bool {
        self.guardrails_locked.load(Ordering::Acquire)
    }

    /// Permanently locks guardrails for the lifetime of this process (one-way latch).
    pub fn lock_guardrails(&self) {
        let mut g = self.guardrails.write();
        g.locked = true;
        self.guardrails_locked.store(true, Ordering::Release);
    }

    /// Updates guardrails unless permanently locked. If `cfg.locked` is true, applies `cfg` and
    /// immediately engages the irreversible one-way lock (also enforcing fail-closed auth).
    pub fn set_guardrails(&self, mut cfg: GuardrailsConfig) -> Result<GuardrailsConfig> {
        if self.guardrails_locked.load(Ordering::Acquire) {
            return Err(anyhow!(
                "Guardrails are LOCKED for the lifetime of this daemon; restart daemon to change authorization policy"
            ));
        }
        let engage_lock = cfg.locked;
        if engage_lock {
            cfg.require_authorization = true;
        }
        *self.guardrails.write() = cfg.clone();
        if engage_lock {
            self.guardrails_locked.store(true, Ordering::Release);
        }
        Ok(cfg)
    }

    /// Lightweight boolean check used by read-only window/event filters (`restrict_observe_to_authorized`).
    pub fn is_hwnd_authorized(&self, target_hwnd: u64) -> bool {
        if target_hwnd == 0 {
            return false;
        }
        let cfg = self.guardrails.read().clone();
        let Some(info) = auth_info_for_hwnd(target_hwnd) else {
            return false;
        };
        let title = if cfg.authorized_title_patterns.is_empty() {
            String::new()
        } else {
            get_window_title(windows::Win32::Foundation::HWND(
                info.root_hwnd as *mut std::ffi::c_void,
            ))
        };
        self.is_auth_info_authorized(&cfg, &info, &title)
    }

    /// Lightweight PID authorization check used to filter WinEvents when `restrict_observe_to_authorized` is active.
    pub fn is_pid_authorized(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let cfg = self.guardrails.read().clone();
        let has_explicit_rules = Self::has_explicit_auth_rules(&cfg);
        if !cfg.require_authorization && !has_explicit_rules {
            return true;
        }
        if !has_explicit_rules {
            return false;
        }
        if cfg.allowed_pid == Some(pid) || cfg.authorized_pids.contains(&pid) {
            return true;
        }
        if cfg.include_child_processes {
            let mut root_pids = cfg.authorized_pids.clone();
            if let Some(p) = cfg.allowed_pid {
                root_pids.push(p);
            }
            if !root_pids.is_empty() && self.forensics.is_pid_in_tree(pid, &root_pids) {
                return true;
            }
        }
        false
    }

    /// Validates that a key combination (including any currently held modifier keys) is not a
    /// blocked OS shell-escape shortcut (`Win+*`, `Ctrl+Esc`, `Ctrl+Shift+Esc`, `Alt+Tab`,
    /// `Alt+Esc`, `Alt+F4`, `Alt+Space`) when `cfg.block_os_shortcuts` is enabled.
    fn validate_key_specs_allowed(&self, cfg: &GuardrailsConfig, specs: &[KeySpec], label: &str) -> Result<()> {
        if !cfg.block_os_shortcuts {
            return Ok(());
        }
        let held = self.held_keys.lock();
        let all_vks = |pred: &dyn Fn(VIRTUAL_KEY) -> bool| -> bool {
            specs.iter().any(|s| pred(s.vk)) || held.iter().any(|s| pred(s.vk))
        };
        let has_win = all_vks(&|vk| vk == VK_LWIN || vk == VK_RWIN);
        if has_win {
            return Err(anyhow!(
                "Guardrail blocked OS shortcut '{label}': Windows key chords are disabled (block_os_shortcuts=true)"
            ));
        }
        let has_ctrl = all_vks(&|vk| vk == VK_CONTROL || vk == VK_LCONTROL || vk == VK_RCONTROL);
        let has_alt = all_vks(&|vk| vk == VK_MENU || vk == VK_LMENU || vk == VK_RMENU);
        let has_esc = all_vks(&|vk| vk == VK_ESCAPE);
        let has_tab = all_vks(&|vk| vk == VK_TAB);
        let has_f4 = all_vks(&|vk| vk == VK_F4);
        let has_space = all_vks(&|vk| vk == VK_SPACE);

        if has_ctrl && has_esc {
            return Err(anyhow!(
                "Guardrail blocked OS shortcut '{label}': Ctrl+Esc / Task Manager chords are disabled (block_os_shortcuts=true)"
            ));
        }
        if has_alt && (has_tab || has_esc || has_f4 || has_space) {
            return Err(anyhow!(
                "Guardrail blocked OS shortcut '{label}': Alt+Tab/Esc/F4/Space window-escape chords are disabled (block_os_shortcuts=true)"
            ));
        }
        Ok(())
    }

    /// Detects emergency user kill-switch (`Ctrl+Alt+Pause`) at any instant.
    fn check_kill_hotkey() -> bool {
        unsafe {
            let ctrl = (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0;
            let alt = (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0;
            let pause = (GetAsyncKeyState(VK_PAUSE.0 as i32) as u16 & 0x8000) != 0;
            ctrl && alt && pause
        }
    }

    pub fn has_explicit_guardrails(&self) -> bool {
        let cfg = self.guardrails.read();
        Self::has_explicit_auth_rules(&cfg) || cfg.require_authorization
    }

    fn has_explicit_auth_rules(cfg: &GuardrailsConfig) -> bool {
        cfg.allowed_hwnd.is_some()
            || cfg.allowed_pid.is_some()
            || !cfg.authorized_hwnds.is_empty()
            || !cfg.authorized_pids.is_empty()
            || !cfg.authorized_title_patterns.is_empty()
    }

    /// Checks whether a resolved `WindowAuthInfo` satisfies the active authorization policy,
    /// including owned child dialogs (`GA_ROOTOWNER` / `GW_OWNER`), same-thread transient menus/dropdowns,
    /// and descendant child processes (`msedgewebview2.exe`, `xlide-engine.exe`) when enabled.
    fn is_auth_info_authorized(&self, cfg: &GuardrailsConfig, info: &WindowAuthInfo, title: &str) -> bool {
        let has_explicit_rules = Self::has_explicit_auth_rules(cfg);

        if !cfg.require_authorization && !has_explicit_rules {
            return true;
        }
        if !has_explicit_rules {
            // require_authorization=true with empty allowlist blocks everything safely.
            return false;
        }
        let matches_hwnd = |h: u64| -> bool {
            h != 0 && (cfg.allowed_hwnd == Some(h) || cfg.authorized_hwnds.contains(&h))
        };
        if matches_hwnd(info.root_hwnd) {
            return true;
        }
        if info.root_owner_hwnd != info.root_hwnd && matches_hwnd(info.root_owner_hwnd) {
            return true;
        }
        if info.is_transient_popup && info.thread_id != 0 {
            let same_tid = cfg
                .allowed_hwnd
                .into_iter()
                .chain(cfg.authorized_hwnds.iter().copied())
                .any(|ah| hwnd_thread_id(ah) == info.thread_id);
            if same_tid {
                return true;
            }
        }
        if cfg.allowed_pid == Some(info.pid) || cfg.authorized_pids.contains(&info.pid) {
            return true;
        }
        if cfg.include_child_processes && info.pid != 0 {
            let mut root_pids = cfg.authorized_pids.clone();
            if let Some(p) = cfg.allowed_pid {
                root_pids.push(p);
            }
            if !root_pids.is_empty() && self.forensics.is_pid_in_tree(info.pid, &root_pids) {
                return true;
            }
        }
        if !cfg.authorized_title_patterns.is_empty() {
            let matches_title = |t: &str| -> bool {
                let lower = t.to_ascii_lowercase();
                cfg.authorized_title_patterns
                    .iter()
                    .any(|p| !p.is_empty() && lower.contains(&p.to_ascii_lowercase()))
            };
            if matches_title(title) {
                return true;
            }
            if info.root_owner_hwnd != info.root_hwnd && info.root_owner_hwnd != 0 {
                let owner_title = get_window_title(windows::Win32::Foundation::HWND(
                    info.root_owner_hwnd as *mut std::ffi::c_void,
                ));
                if matches_title(&owner_title) {
                    return true;
                }
            }
            if info.is_transient_popup && info.thread_id != 0 {
                if let Some((fg_h, _)) = fast_foreground_hwnd_pid() {
                    if hwnd_thread_id(fg_h) == info.thread_id {
                        let fg_title = get_window_title(windows::Win32::Foundation::HWND(
                            fg_h as *mut std::ffi::c_void,
                        ));
                        if matches_title(&fg_title) {
                            return true;
                        }
                    }
                }
                if list_windows()
                    .into_iter()
                    .any(|w| w.thread_id == info.thread_id && matches_title(&w.title))
                {
                    return true;
                }
            }
        }
        false
    }

    /// Public authorization gate for UIA / native Win32 mutations and focus changes.
    pub fn enforce_window_authorized(&self, target_hwnd: u64, action_label: &str) -> Result<GuardrailsConfig> {
        if Self::check_kill_hotkey() {
            self.guardrails.write().kill_switch_tripped = true;
        }
        let cfg = self.guardrails.read().clone();
        if cfg.kill_switch_tripped {
            return Err(anyhow!(
                "Emergency kill-switch (Ctrl+Alt+Pause) is tripped; call set_guardrails(kill_switch_tripped=false) to resume"
            ));
        }
        let must_verify = cfg.require_authorization || Self::has_explicit_auth_rules(&cfg);
        if target_hwnd == 0 {
            if must_verify {
                return Err(anyhow!(
                    "Authorization blocked {action_label}: target window HWND is unknown (0)"
                ));
            }
            return Ok(cfg);
        }
        let Some(info) = auth_info_for_hwnd(target_hwnd) else {
            if must_verify {
                return Err(anyhow!(
                    "Authorization blocked {action_label}: target HWND 0x{:X} does not exist",
                    target_hwnd
                ));
            }
            return Ok(cfg);
        };
        let title = if cfg.authorized_title_patterns.is_empty() {
            String::new()
        } else {
            get_window_title(windows::Win32::Foundation::HWND(
                info.root_hwnd as *mut std::ffi::c_void,
            ))
        };
        if !self.is_auth_info_authorized(&cfg, &info, &title) {
            let display_title = if title.is_empty() {
                get_window_title(windows::Win32::Foundation::HWND(
                    info.root_hwnd as *mut std::ffi::c_void,
                ))
            } else {
                title
            };
            return Err(anyhow!(
                "Unauthorized window blocked {action_label}: HWND=0x{:X} PID={} title=\"{}\" is not in the user-authorized allowlist",
                info.root_hwnd,
                info.pid,
                display_title
            ));
        }
        Ok(cfg)
    }

    fn enforce_guardrails(&self, pt: Option<Point>) -> Result<GuardrailsConfig> {
        if Self::check_kill_hotkey() {
            self.guardrails.write().kill_switch_tripped = true;
        }
        let cfg = self.guardrails.read().clone();
        if cfg.kill_switch_tripped {
            return Err(anyhow!(
                "Emergency kill-switch (Ctrl+Alt+Pause) is tripped; call set_guardrails(kill_switch_tripped=false) to resume"
            ));
        }
        self.check_user_takeover()?;

        if let Some(p) = pt {
            if let Some(allowed) = cfg.allowed_rect {
                if !allowed.contains_point(p) {
                    return Err(anyhow!(
                        "Guardrail blocked pointer input at ({},{}) outside allowed_rect {:?}",
                        p.x,
                        p.y,
                        allowed
                    ));
                }
            }
            // Fast 2-microsecond authorization check (avoids DWM/OpenProcess/title overhead unless title rules exist!).
            if let Some(info) = auth_info_at_point(p) {
                let title = if cfg.authorized_title_patterns.is_empty() {
                    String::new()
                } else {
                    get_window_title(windows::Win32::Foundation::HWND(
                        info.root_hwnd as *mut std::ffi::c_void,
                    ))
                };
                if !self.is_auth_info_authorized(&cfg, &info, &title) {
                    let display_title = if title.is_empty() {
                        get_window_title(windows::Win32::Foundation::HWND(
                            info.root_hwnd as *mut std::ffi::c_void,
                        ))
                    } else {
                        title
                    };
                    return Err(anyhow!(
                        "Unauthorized window blocked pointer input at ({},{}): top window is HWND=0x{:X} PID={} \"{}\"",
                        p.x,
                        p.y,
                        info.root_hwnd,
                        info.pid,
                        display_title
                    ));
                }
            } else if cfg.require_authorization || Self::has_explicit_auth_rules(&cfg) {
                return Err(anyhow!(
                    "Authorization blocked pointer input at ({},{}): no live window found under point",
                    p.x,
                    p.y
                ));
            }
        } else {
            // Fast 2-microsecond foreground authorization check for keyboard input (always fail-closed!).
            if let Some(info) = fast_foreground_hwnd_pid().and_then(|(fg_h, _)| auth_info_for_hwnd(fg_h)) {
                let title = if cfg.authorized_title_patterns.is_empty() {
                    String::new()
                } else {
                    get_window_title(windows::Win32::Foundation::HWND(
                        info.root_hwnd as *mut std::ffi::c_void,
                    ))
                };
                if !self.is_auth_info_authorized(&cfg, &info, &title) {
                    let display_title = if title.is_empty() {
                        get_window_title(windows::Win32::Foundation::HWND(
                            info.root_hwnd as *mut std::ffi::c_void,
                        ))
                    } else {
                        title
                    };
                    return Err(anyhow!(
                        "Unauthorized window blocked keyboard input: foreground is HWND=0x{:X} PID={} \"{}\"",
                        info.root_hwnd,
                        info.pid,
                        display_title
                    ));
                }
            } else if cfg.require_authorization || Self::has_explicit_auth_rules(&cfg) {
                return Err(anyhow!(
                    "Authorization blocked keyboard input: no active valid foreground window"
                ));
            }
        }
        Ok(cfg)
    }

    fn send_inputs(inputs: &[INPUT]) -> Result<()> {
        if inputs.is_empty() {
            return Ok(());
        }
        let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
        if sent == 0 {
            return Err(anyhow!(
                "SendInput returned 0 (blocked by UIPI / elevated foreground window or desktop lock)"
            ));
        }
        Ok(())
    }

    fn mouse_move_input(pt: Point) -> INPUT {
        let (nx, ny) = to_virtual_desktop_normalized(pt);
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: nx,
                    dy: ny,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn mouse_button_flags(button: MouseButton) -> (MOUSE_EVENT_FLAGS, MOUSE_EVENT_FLAGS, u32) {
        match button {
            MouseButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 0),
            MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, 0),
            MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 0),
            MouseButton::X1 => (MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, XBUTTON1),
            MouseButton::X2 => (MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, XBUTTON2),
        }
    }

    fn mouse_btn_input_at(pt: Point, flags: MOUSE_EVENT_FLAGS, data: u32) -> INPUT {
        let (nx, ny) = to_virtual_desktop_normalized(pt);
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: nx,
                    dy: ny,
                    mouseData: data,
                    dwFlags: flags | MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn mouse_btn_input(flags: MOUSE_EVENT_FLAGS, data: u32) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn key_input(spec: KeySpec, key_up: bool) -> INPUT {
        let mut flags = KEYBD_EVENT_FLAGS(0);
        if spec.extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if key_up {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: spec.vk,
                    wScan: spec.scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    pub fn move_mouse(&self, target: Point, duration_ms: u32) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(Some(target))?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: move to ({},{})", target.x, target.y)));
        }

        if duration_ms == 0 {
            // Synchronous exact physical pixel placement (~10us) followed by a SendInput move
            // notification so both Win32 hit-testing and raw-input/DirectInput listeners agree.
            unsafe {
                let _ = SetCursorPos(target.x, target.y);
            }
            Self::send_inputs(&[Self::mouse_move_input(target)])?;
        } else {
            let start_pt = get_cursor_state().pos;
            let steps = (duration_ms / 4).clamp(4, 60);
            let start = Instant::now();
            let total = Duration::from_millis(duration_ms as u64);
            for i in 1..=steps {
                let t = (i as f64) / (steps as f64);
                // Smooth cubic ease-out for natural drag/hover triggers.
                let ease = 1.0 - (1.0 - t).powi(3);
                let x = (start_pt.x as f64 + (target.x - start_pt.x) as f64 * ease).round() as i32;
                let y = (start_pt.y as f64 + (target.y - start_pt.y) as f64 * ease).round() as i32;
                let step_pt = Point::new(x, y);
                unsafe {
                    let _ = SetCursorPos(step_pt.x, step_pt.y);
                }
                Self::send_inputs(&[Self::mouse_move_input(step_pt)])?;
                self.record_agent_cursor(step_pt);
                let target_elapsed = total.mul_f64(t);
                if let Some(rem) = target_elapsed.checked_sub(start.elapsed()) {
                    if rem >= Duration::from_micros(300) {
                        precise_sleep(rem);
                    }
                }
            }
        }

        // Verify cursor precision so confinement/UIPI issues are surfaced immediately!
        let landed = get_cursor_state().pos;
        self.record_agent_cursor(landed);
        if (landed.x - target.x).abs() > 3 || (landed.y - target.y).abs() > 3 {
            return Ok(Some(format!(
                "Cursor landed at ({},{}) instead of ({},{}) (possible cursor clip or UIPI)",
                landed.x, landed.y, target.x, target.y
            )));
        }
        Ok(None)
    }

    pub fn click(
        &self,
        target: Point,
        button: MouseButton,
        clicks: u32,
        duration_ms: u32,
    ) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(Some(target))?;
        if cfg.dry_run {
            return Ok(Some(format!(
                "dry_run: click {:?} x{} at ({},{})",
                button, clicks, target.x, target.y
            )));
        }

        let saved_cursor = if cfg.restore_cursor {
            Some(get_cursor_state().pos)
        } else {
            None
        };

        let (down_flag, up_flag, data) = Self::mouse_button_flags(button);
        let count = clicks.clamp(1, 5);
        let mut note = None;

        if duration_ms == 0 && count == 1 {
            // Place cursor synchronously, verify landing, then inject DOWN+UP with exact absolute
            // virtual-desktop coordinates in ONE atomic SendInput syscall!
            unsafe {
                let _ = SetCursorPos(target.x, target.y);
            }
            let landed = get_cursor_state().pos;
            if (landed.x - target.x).abs() > 3 || (landed.y - target.y).abs() > 3 {
                Self::send_inputs(&[Self::mouse_move_input(target)])?;
                precise_sleep(Duration::from_millis(1));
                let landed2 = get_cursor_state().pos;
                if (landed2.x - target.x).abs() > 3 || (landed2.y - target.y).abs() > 3 {
                    return Err(anyhow!(
                        "Safety abort before click: cursor landed at ({},{}) instead of authorized target ({},{})",
                        landed2.x, landed2.y, target.x, target.y
                    ));
                }
            }

            Self::send_inputs(&[
                Self::mouse_btn_input_at(target, down_flag, data),
                Self::mouse_btn_input_at(target, up_flag, data),
            ])?;
            self.record_agent_cursor(target);
        } else {
            note = self.move_mouse(target, duration_ms)?;
            self.enforce_guardrails(Some(target))?;
            for i in 0..count {
                Self::send_inputs(&[Self::mouse_btn_input_at(target, down_flag, data)])?;
                precise_sleep(Duration::from_micros(1500));
                Self::send_inputs(&[Self::mouse_btn_input_at(target, up_flag, data)])?;
                if i + 1 < count {
                    precise_sleep(Duration::from_millis(15));
                }
            }
            self.record_agent_cursor(target);
        }

        if let Some(orig) = saved_cursor {
            // Allow one UI message-pump slice (~16ms) before snapping cursor away so target
            // Win32/Electron buttons finish WM_LBUTTONUP hit-testing without cancelling the click.
            precise_sleep(Duration::from_millis(16));
            let _ = Self::send_inputs(&[Self::mouse_move_input(orig)]);
            self.record_agent_cursor(orig);
        }

        Ok(note)
    }

    pub fn mouse_down(&self, target: Option<Point>, button: MouseButton) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(target)?;
        if cfg.dry_run {
            return Ok(Some("dry_run: mouse_down".into()));
        }
        let (down_flag, _, data) = Self::mouse_button_flags(button);
        if let Some(pt) = target {
            unsafe {
                let _ = SetCursorPos(pt.x, pt.y);
            }
            Self::send_inputs(&[Self::mouse_btn_input_at(pt, down_flag, data)])?;
            self.record_agent_cursor(pt);
        } else {
            Self::send_inputs(&[Self::mouse_btn_input(down_flag, data)])?;
        }
        {
            let mut hb = self.held_mouse_buttons.lock();
            if !hb.contains(&button) {
                hb.push(button);
            }
        }
        Ok(None)
    }

    pub fn mouse_up(&self, target: Option<Point>, button: MouseButton) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(target)?;
        if cfg.dry_run {
            return Ok(Some("dry_run: mouse_up".into()));
        }
        let (_, up_flag, data) = Self::mouse_button_flags(button);
        if let Some(pt) = target {
            unsafe {
                let _ = SetCursorPos(pt.x, pt.y);
            }
            Self::send_inputs(&[Self::mouse_btn_input_at(pt, up_flag, data)])?;
            self.record_agent_cursor(pt);
        } else {
            Self::send_inputs(&[Self::mouse_btn_input(up_flag, data)])?;
        }
        self.held_mouse_buttons.lock().retain(|&b| b != button);
        Ok(None)
    }

    pub fn drag(
        &self,
        from: Point,
        to: Point,
        button: MouseButton,
        duration_ms: u32,
        steps: u32,
    ) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(Some(from))?;
        self.enforce_guardrails(Some(to))?;
        if cfg.dry_run {
            return Ok(Some(format!(
                "dry_run: drag ({},{}) -> ({},{})",
                from.x, from.y, to.x, to.y
            )));
        }

        let (down_flag, up_flag, data) = Self::mouse_button_flags(button);
        unsafe {
            let _ = SetCursorPos(from.x, from.y);
        }
        Self::send_inputs(&[
            Self::mouse_move_input(from),
            Self::mouse_btn_input_at(from, down_flag, data),
        ])?;
        self.record_agent_cursor(from);
        // Allow target window message pump to register WM_LBUTTONDOWN / SetCapture before dragging.
        precise_sleep(Duration::from_millis(3));

        let steps = steps.clamp(2, 120);
        let dur = Duration::from_millis(duration_ms.max(10) as u64);
        let start = Instant::now();
        for i in 1..=steps {
            let t = i as f64 / steps as f64;
            let x = (from.x as f64 + (to.x - from.x) as f64 * t).round() as i32;
            let y = (from.y as f64 + (to.y - from.y) as f64 * t).round() as i32;
            let step_pt = Point::new(x, y);
            unsafe {
                let _ = SetCursorPos(step_pt.x, step_pt.y);
            }
            Self::send_inputs(&[Self::mouse_move_input(step_pt)])?;
            self.record_agent_cursor(step_pt);
            let target_t = dur.mul_f64(t);
            if let Some(rem) = target_t.checked_sub(start.elapsed()) {
                if rem >= Duration::from_micros(300) {
                    precise_sleep(rem);
                }
            }
        }

        unsafe {
            let _ = SetCursorPos(to.x, to.y);
        }
        precise_sleep(Duration::from_millis(2));
        Self::send_inputs(&[Self::mouse_btn_input_at(to, up_flag, data)])?;
        self.record_agent_cursor(to);
        // Hold cursor at drop target for one UI message-pump slice (~6ms) so apps that inspect
        // `GetCursorPos` during `WM_LBUTTONUP` observe the exact drop coordinates before any next action.
        precise_sleep(Duration::from_millis(6));
        Ok(None)
    }

    pub fn scroll(&self, target: Option<Point>, delta_x: i32, delta_y: i32) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(target)?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: scroll dx={delta_x} dy={delta_y}")));
        }
        let mut batch = Vec::with_capacity(3);
        if let Some(pt) = target {
            unsafe {
                let _ = SetCursorPos(pt.x, pt.y);
            }
            batch.push(Self::mouse_move_input(pt));
            self.record_agent_cursor(pt);
        }
        if delta_y != 0 {
            batch.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: (delta_y * WHEEL_DELTA) as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        if delta_x != 0 {
            batch.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: (delta_x * WHEEL_DELTA) as u32,
                        dwFlags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        Self::send_inputs(&batch)?;
        Ok(None)
    }

    /// Injects arbitrary Unicode text. When `delay_ms == 0`, batches the entire UTF-16 string
    /// into ONE `SendInput` syscall (<0.2ms for 100 chars).
    pub fn type_text(&self, text: &str, delay_ms: u32) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(None)?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: type {} chars", text.len())));
        }
        if text.is_empty() {
            return Ok(None);
        }

        if delay_ms == 0 {
            let mut inputs = Vec::with_capacity(text.len() * 2);
            for unit in text.encode_utf16() {
                if unit == b'\n' as u16 {
                    let ret = parse_single_key("Enter")?;
                    inputs.push(Self::key_input(ret, false));
                    inputs.push(Self::key_input(ret, true));
                    continue;
                }
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: Default::default(),
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: Default::default(),
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
            Self::send_inputs(&inputs)?;
        } else {
            let pause = Duration::from_millis(delay_ms as u64);
            for unit in text.encode_utf16() {
                let pair = if unit == b'\n' as u16 {
                    let ret = parse_single_key("Enter")?;
                    [Self::key_input(ret, false), Self::key_input(ret, true)]
                } else {
                    [
                        INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: Default::default(),
                                    wScan: unit,
                                    dwFlags: KEYEVENTF_UNICODE,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        },
                        INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: Default::default(),
                                    wScan: unit,
                                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        },
                    ]
                };
                Self::send_inputs(&pair)?;
                std::thread::sleep(pause);
            }
        }
        Ok(None)
    }

    pub fn press_key_chord(&self, chord: &str, repeat: u32) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(None)?;
        let specs = parse_key_chord(chord)?;
        self.validate_key_specs_allowed(&cfg, &specs, chord)?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: press_key {chord} x{repeat}")));
        }
        let count = repeat.clamp(1, 50);
        for i in 0..count {
            let mut batch = Vec::with_capacity(specs.len() * 2);
            for &s in &specs {
                batch.push(Self::key_input(s, false));
            }
            for &s in specs.iter().rev() {
                batch.push(Self::key_input(s, true));
            }
            Self::send_inputs(&batch)?;
            if i + 1 < count {
                std::thread::sleep(Duration::from_millis(8));
            }
        }
        Ok(None)
    }

    /// Compiles an entire multi-step key+text sequence (e.g. `["Ctrl+A", "Backspace", "type:9012", "Enter"]`)
    /// into ONE atomic `SendInput` syscall (<0.3ms) when `inter_step_ms == 0`, with strict foreground authorization!
    pub fn send_batched_key_script(&self, steps: &[String]) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(None)?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: batched key_script ({} steps)", steps.len())));
        }
        let mut batch: Vec<INPUT> = Vec::with_capacity(steps.len() * 8);
        for raw in steps {
            if let Some(text) = raw.strip_prefix("type:") {
                for unit in text.encode_utf16() {
                    if unit == b'\n' as u16 {
                        let ret = parse_single_key("Enter")?;
                        batch.push(Self::key_input(ret, false));
                        batch.push(Self::key_input(ret, true));
                    } else {
                        batch.push(INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: Default::default(),
                                    wScan: unit,
                                    dwFlags: KEYEVENTF_UNICODE,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        });
                        batch.push(INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: Default::default(),
                                    wScan: unit,
                                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        });
                    }
                }
            } else {
                let specs = parse_key_chord(raw)?;
                self.validate_key_specs_allowed(&cfg, &specs, raw)?;
                for &s in &specs {
                    batch.push(Self::key_input(s, false));
                }
                for &s in specs.iter().rev() {
                    batch.push(Self::key_input(s, true));
                }
            }
        }
        Self::send_inputs(&batch)?;
        Ok(Some(format!(
            "Batched {} key_script steps ({} events) in 1 SendInput syscall",
            steps.len(),
            batch.len()
        )))
    }

    pub fn key_down(&self, key: &str) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(None)?;
        let spec = parse_single_key(key)?;
        self.validate_key_specs_allowed(&cfg, &[spec], key)?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: key_down {key}")));
        }
        Self::send_inputs(&[Self::key_input(spec, false)])?;
        {
            let mut hk = self.held_keys.lock();
            if !hk.iter().any(|s| s.vk == spec.vk && s.scan == spec.scan) {
                hk.push(spec);
            }
        }
        Ok(None)
    }

    pub fn key_up(&self, key: &str) -> Result<Option<String>> {
        let cfg = self.enforce_guardrails(None)?;
        if cfg.dry_run {
            return Ok(Some(format!("dry_run: key_up {key}")));
        }
        let spec = parse_single_key(key)?;
        Self::send_inputs(&[Self::key_input(spec, true)])?;
        self.held_keys
            .lock()
            .retain(|s| !(s.vk == spec.vk && s.scan == spec.scan));
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardrails_lock_is_irreversible_and_blocks_os_shortcuts() {
        let ctrl = InputController::new();
        let locked_cfg = GuardrailsConfig {
            require_authorization: true,
            authorized_pids: vec![999_999],
            block_os_shortcuts: true,
            restrict_observe_to_authorized: true,
            locked: true,
            dry_run: true,
            ..Default::default()
        };
        let applied = ctrl.set_guardrails(locked_cfg).expect("initial lock succeeds");
        assert!(applied.locked);
        assert!(ctrl.is_guardrails_locked());

        // Attempting to clear or widen guardrails after lock MUST fail deterministically.
        assert!(ctrl.set_guardrails(GuardrailsConfig::default()).is_err());
        assert!(ctrl
            .set_guardrails(GuardrailsConfig {
                authorized_pids: vec![999_999, 1],
                ..Default::default()
            })
            .is_err());
        assert_eq!(ctrl.get_guardrails().authorized_pids, vec![999_999]);

        // OS shell-escape shortcuts must be rejected when block_os_shortcuts=true.
        let cfg = ctrl.get_guardrails();
        for blocked in [
            "Win+R",
            "Win+E",
            "Win",
            "Ctrl+Esc",
            "Ctrl+Shift+Esc",
            "Alt+Tab",
            "Alt+Esc",
            "Alt+F4",
            "Alt+Space",
        ] {
            let specs = parse_key_chord(blocked).unwrap();
            assert!(
                ctrl.validate_key_specs_allowed(&cfg, &specs, blocked).is_err(),
                "expected {blocked} to be blocked"
            );
        }
        // Normal application shortcuts must still be allowed.
        for allowed in ["Ctrl+C", "Ctrl+V", "Ctrl+A", "Enter", "Tab", "Escape", "F5"] {
            let specs = parse_key_chord(allowed).unwrap();
            assert!(
                ctrl.validate_key_specs_allowed(&cfg, &specs, allowed).is_ok(),
                "expected {allowed} to remain allowed"
            );
        }
    }
}

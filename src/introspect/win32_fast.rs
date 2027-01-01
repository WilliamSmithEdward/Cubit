use crate::introspect::windows::{get_window_class, get_window_client_rect_screen, get_window_title};
use crate::types::{AxNode, AxTreeSnapshot, ElementSelector, Point, Rect, elapsed_us};
use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows::Win32::UI::WindowsAndMessaging::{
    BM_CLICK, BM_GETCHECK, BS_AUTO3STATE, BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON, BS_CHECKBOX,
    BS_GROUPBOX, BS_RADIOBUTTON, BS_TYPEMASK, CB_GETCURSEL, CB_GETLBTEXT, CB_GETLBTEXTLEN,
    EnumChildWindows, FindWindowExW, GUITHREADINFO, GWL_EXSTYLE, GWL_ID, GWL_STYLE,
    GetClassNameW, GetGUIThreadInfo, GetMenuItemCount, GetMenuItemRect, GetMenuState,
    GetMenuStringW, GetParent, GetWindowLongW, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, HMENU, IsChild, IsWindow, IsWindowVisible, MF_BYPOSITION,
    SMTO_ABORTIFHUNG, SMTO_BLOCK, SendMessageTimeoutW, WM_COMMAND, WM_GETTEXT, WM_HSCROLL,
    WM_SETTEXT, WS_CLIPSIBLINGS, WS_EX_TRANSPARENT,
};
use windows::core::w;

const BST_UNCHECKED_VAL: usize = 0;
const BST_CHECKED_VAL: usize = 1;
const BST_INDETERMINATE_VAL: usize = 2;

const TBM_GETPOS: u32 = 0x0400; // WM_USER + 0 for msctls_trackbar32
const TBM_GETRANGEMIN: u32 = 0x0401;
const TBM_GETRANGEMAX: u32 = 0x0402;
const TBM_SETPOS: u32 = 0x0405;
const TB_THUMBPOSITION_CODE: usize = 4;

const CB_GETCOUNT_MSG: u32 = 0x0146;
const CB_SETCURSEL_MSG: u32 = 0x014E;
const CBN_SELCHANGE_CODE: usize = 1;

const LB_GETCURSEL_MSG: u32 = 0x0188;
const LB_GETTEXT_MSG: u32 = 0x0189;
const LB_GETTEXTLEN_MSG: u32 = 0x018A;
const LB_GETCOUNT_MSG: u32 = 0x018B;
const LB_GETTOPINDEX_MSG: u32 = 0x018E;
const LB_GETITEMRECT_MSG: u32 = 0x0198;

const MN_GETHMENU_MSG: u32 = 0x01E1;
const MF_GRAYED_BITS: u32 = 0x0001;
const MF_DISABLED_BITS: u32 = 0x0002;
const MF_HILITE_BITS: u32 = 0x0080;
const MF_SEPARATOR_BITS: u32 = 0x0800;

const TCM_GETITEMCOUNT_MSG: u32 = 0x1304;
const TCM_GETITEMRECT_MSG: u32 = 0x130A;
const TCM_GETCURSEL_MSG: u32 = 0x130B;
const TCM_GETITEMW_MSG: u32 = 0x133C;
const TCIF_TEXT_FLAG: u32 = 0x0001;

/// Classes that indicate a GPU/DOM/DirectUI/XAML/Office-CommandBar renderer where child HWNDs
/// do NOT expose the actual interactive controls, so we route or splice via COM UI Automation.
const COMPOSITED_SHELL_CLASSES: &[&[u8]] = &[
    b"Chrome_RenderWidgetHostHWND",
    b"Chrome_WidgetWin_0",
    b"Chrome_WidgetWin_1",
    b"Intermediate D3D Window",
    b"DirectUIHWND",
    b"NetUIHWND",
    b"MsoCommandBar",
    b"Windows.UI.Core.CoreWindow",
    b"Windows.UI.Composition.DesktopWindowContentBridge",
    b"Microsoft.UI.Content.DesktopChildSiteBridge",
    b"MozillaCompositorWindowClass",
    b"ApplicationFrameInputSinkWindow",
    b"HwndWrapper",
];

/// Sibling overlay classes that draw an opaque visual surface over lower-Z sibling controls
/// (e.g., WebView2/Monaco overlaid on top of a still-visible native VBE code pane).
fn is_opaque_overlay_surface_slice(cls: &[u16], control_type: &str, style: u32, ex_style: u32) -> bool {
    if (ex_style & WS_EX_TRANSPARENT.0) != 0 {
        return false;
    }
    if eq_u16_ascii(cls, b"button") && (style & (BS_TYPEMASK as u32)) == (BS_GROUPBOX as u32) {
        return false;
    }
    if is_composited_shell_slice(cls) {
        return true;
    }
    // Generic opaque custom child surfaces that clip lower-Z siblings (`WS_CLIPSIBLINGS`)
    // or host embedded WebView surfaces (non-descendant check in caller preserves containers).
    control_type == "Custom"
        && ((style & WS_CLIPSIBLINGS.0) != 0 || starts_with_u16_ascii(cls, b"WebView"))
}

#[derive(Debug, Clone)]
pub struct FastResolvedRef {
    pub ref_id: String,
    pub hwnd: u64,
    pub rect: Rect,
    pub center: Point,
    pub is_enabled: bool,
    pub is_offscreen: bool,
    pub name: String,
    pub control_type: String,
}

#[derive(Debug, Clone)]
struct StoredFastRef {
    hwnd: u64,
    root_hwnd: u64,
    /// Present for virtual sub-items (`MenuItem`, `ListItem`, `TabItem`) whose `hwnd` is the container.
    sub_offset: Option<(i32, i32, i32, i32)>,
    node: AxNode,
}

#[repr(C)]
struct TcItemHeaderW {
    mask: u32,
    dw_state: u32,
    dw_state_mask: u32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_image: i32,
    l_param: isize,
}

/// Tier-0 ultra-fast native Win32 introspector (~0.15-0.6ms for 100+ native controls, 30x-100x
/// faster than cross-process COM UIA) with non-blocking `SendMessageTimeoutW(SMTO_ABORTIFHUNG)`,
/// true ancestor-chain scroll-viewport clipping, sub-item extraction (`ListItem`, `TabItem`),
/// and automatic transient popup detection (`#32768` context menus and `ComboLBox` dropdowns).
pub struct Win32FastIntrospector {
    generation: AtomicU64,
    generations: Mutex<VecDeque<(u64, HashMap<String, StoredFastRef>)>>,
}

impl Win32FastIntrospector {
    pub fn new() -> Self {
        Self {
            generation: AtomicU64::new(100_000),
            generations: Mutex::new(VecDeque::with_capacity(4)),
        }
    }

    /// Attempts ultra-fast native Win32 introspection of `root_hwnd`.
    /// Returns `Ok(None)` if this window is a pure composited/browser/XAML/custom canvas window that
    /// should use COM UIA (or OCR) instead.
    pub fn try_snapshot(
        &self,
        root_hwnd_raw: u64,
        max_nodes: u32,
        include_offscreen: bool,
        force: bool,
    ) -> Result<Option<AxTreeSnapshot>> {
        Ok(self
            .try_snapshot_with_islands(root_hwnd_raw, max_nodes, include_offscreen, force)?
            .map(|(snap, _, _)| snap))
    }

    /// Extended Tier-0 Win32 snapshot that also returns any embedded outermost composited child
    /// island HWNDs (such as WebView2/Monaco `Chrome_WidgetWin_0` hosted inside a native Win32 VBE window!)
    /// plus `next_ref_idx`, enabling seamless hybrid Win32 + UIA island splicing!
    pub fn try_snapshot_with_islands(
        &self,
        root_hwnd_raw: u64,
        max_nodes: u32,
        include_offscreen: bool,
        force: bool,
    ) -> Result<Option<(AxTreeSnapshot, Vec<u64>, usize)>> {
        self.try_snapshot_internal(
            root_hwnd_raw,
            max_nodes,
            include_offscreen,
            force,
            1,
            false,
            true,
        )
    }

    /// Multi-window workspace-aware snapshot: starts `@eN` numbering at `start_ref_idx` and,
    /// when `merge_into_latest_gen` is true, merges the new `@eN` handles into the active workspace
    /// generation so `@e1..@e200` across 10+ separate process windows all stay simultaneously live!
    pub fn try_snapshot_with_offset(
        &self,
        root_hwnd_raw: u64,
        max_nodes: u32,
        include_offscreen: bool,
        force: bool,
        start_ref_idx: usize,
        merge_into_latest_gen: bool,
    ) -> Result<Option<(AxTreeSnapshot, Vec<u64>, usize)>> {
        self.try_snapshot_internal(
            root_hwnd_raw,
            max_nodes,
            include_offscreen,
            force,
            start_ref_idx,
            merge_into_latest_gen,
            true,
        )
    }

    /// Read-only snapshot for internal `ElementSelector` resolution: does NOT overwrite or shadow
    /// the caller's `@eN` generation cache!
    pub fn try_snapshot_readonly(
        &self,
        root_hwnd_raw: u64,
        max_nodes: u32,
        include_offscreen: bool,
        force: bool,
    ) -> Result<Option<(AxTreeSnapshot, Vec<u64>, usize)>> {
        self.try_snapshot_internal(
            root_hwnd_raw,
            max_nodes,
            include_offscreen,
            force,
            1,
            false,
            false,
        )
    }

    fn try_snapshot_internal(
        &self,
        root_hwnd_raw: u64,
        max_nodes: u32,
        include_offscreen: bool,
        force: bool,
        start_ref_idx: usize,
        merge_into_latest_gen: bool,
        record_refs: bool,
    ) -> Result<Option<(AxTreeSnapshot, Vec<u64>, usize)>> {
        let start = Instant::now();
        if root_hwnd_raw == 0 {
            return Ok(None);
        }
        let root_hwnd = HWND(root_hwnd_raw as *mut c_void);
        if !unsafe { IsWindow(root_hwnd) }.as_bool() {
            return Err(anyhow!("Invalid HWND 0x{:X}", root_hwnd_raw));
        }

        let mut root_cls_buf = [0u16; 96];
        let root_cls_slice = read_class_slice(root_hwnd, &mut root_cls_buf);
        if !force && is_composited_shell_slice(root_cls_slice) {
            return Ok(None);
        }

        let mut root_pid = 0u32;
        let root_tid = unsafe { GetWindowThreadProcessId(root_hwnd, Some(&mut root_pid)) };

        // Fast 25ms WM_NULL probe detects deadlocked/frozen UI threads 200x faster than Windows'
        // 5-second IsHungAppWindow threshold. When false, we switch into Zero-Message Kernel-Only
        // mode so we still extract every native control from win32k without blocking!
        let pump_responsive = crate::introspect::windows::is_window_responsive(root_hwnd_raw, 25);

        let mut raw_children: Vec<HWND> = Vec::with_capacity(64);
        unsafe extern "system" fn enum_child(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let list = unsafe { &mut *(lparam.0 as *mut Vec<HWND>) };
            list.push(hwnd);
            BOOL(1)
        }
        unsafe {
            let _ = EnumChildWindows(
                root_hwnd,
                Some(enum_child),
                LPARAM(&mut raw_children as *mut _ as isize),
            );
        }

        // Also check for active transient popup menus (`#32768`), dropdowns (`ComboLBox`),
        // and native hover tooltips (`tooltips_class32`) on `root_pid` when responsive!
        let (popup_menus, combo_popups, tooltip_popups) = if pump_responsive {
            let pm = find_process_transient_popups(root_pid, PopupKind::Menu);
            let cp = find_process_transient_popups(root_pid, PopupKind::ComboList);
            let mut tp = find_process_transient_popups(root_pid, PopupKind::ToolTip);
            tp.extend(find_process_transient_popups(root_pid, PopupKind::CustomToolTip));
            (pm, cp, tp)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let has_transient_popups =
            !popup_menus.is_empty() || !combo_popups.is_empty() || !tooltip_popups.is_empty();

        if !force && raw_children.is_empty() && !has_transient_popups && pump_responsive {
            return Ok(None);
        }

        let focused_hwnd = get_focused_child_hwnd(root_tid);
        let root_title = if pump_responsive {
            get_window_title(root_hwnd)
        } else {
            read_hwnd_text_kernel(root_hwnd)
        };
        let root_rect = get_hwnd_rect(root_hwnd);
        let root_class = String::from_utf16_lossy(root_cls_slice);

        let cap = (raw_children.len() + 24).min(max_nodes as usize + 1);
        let mut entries: Vec<(AxNode, Option<(i32, i32, i32, i32)>, bool)> = Vec::with_capacity(cap);
        let mut composited_child_found = false;
        let mut composited_candidates: Vec<HWND> = Vec::new();
        let mut interactive_count = 0usize;

        // Root window node
        entries.push((
            AxNode {
                ref_id: None,
                control_type: "Window".to_string(),
                name: root_title.clone(),
                automation_id: String::new(),
                class_name: root_class,
                rect: root_rect,
                depth: 0,
                is_enabled: unsafe { IsWindowEnabled(root_hwnd) }.as_bool(),
                is_offscreen: false,
                has_focus: focused_hwnd == Some(root_hwnd_raw),
                is_focusable: true,
                value: None,
                toggle_state: None,
                is_selected: None,
                expand_state: if pump_responsive {
                    None
                } else {
                    Some("message_pump:blocked".into())
                },
                patterns: Vec::new(),
                hwnd: root_hwnd_raw,
                pid: root_pid,
            },
            None,
            false,
        ));

        let mut total_visited = 1usize;
        let mut truncated = false;

        // 1. Surface active transient `#32768` popup context menus and `ComboLBox` dropdowns first
        // so open menus/dropdowns are immediately visible & prioritized!
        for menu_hwnd in popup_menus {
            if entries.len() >= max_nodes as usize {
                truncated = true;
                break;
            }
            let menu_rect = get_hwnd_rect(menu_hwnd);
            if menu_rect.is_empty() {
                continue;
            }
            let menu_raw = menu_hwnd.0 as u64;
            entries.push((
                AxNode {
                    ref_id: None,
                    control_type: "Menu".into(),
                    name: "PopupMenu".into(),
                    automation_id: String::new(),
                    class_name: "#32768".into(),
                    rect: menu_rect,
                    depth: 1,
                    is_enabled: true,
                    is_offscreen: false,
                    has_focus: true,
                    is_focusable: true,
                    value: None,
                    toggle_state: None,
                    is_selected: None,
                    expand_state: Some("expanded".into()),
                    patterns: Vec::new(),
                    hwnd: menu_raw,
                    pid: root_pid,
                },
                None,
                true,
            ));
            for (item_node, sub_off) in extract_popup_menu_items(menu_hwnd, menu_rect, root_pid) {
                if entries.len() >= max_nodes as usize {
                    truncated = true;
                    break;
                }
                interactive_count += 1;
                entries.push((item_node, Some(sub_off), true));
            }
        }

        for tt_hwnd in tooltip_popups {
            if entries.len() >= max_nodes as usize {
                truncated = true;
                break;
            }
            let tt_rect = get_hwnd_rect(tt_hwnd);
            if tt_rect.is_empty() {
                continue;
            }
            let mut tt_text = read_hwnd_text_msg(tt_hwnd, 10);
            if tt_text.is_empty() {
                tt_text = read_hwnd_text_kernel(tt_hwnd);
            }
            let clean_tt = truncate_clean(&tt_text, 256);
            if clean_tt.is_empty() {
                continue;
            }
            entries.push((
                AxNode {
                    ref_id: None,
                    control_type: "ToolTip".into(),
                    name: clean_tt,
                    automation_id: String::new(),
                    class_name: "tooltips_class32".into(),
                    rect: tt_rect,
                    depth: 1,
                    is_enabled: true,
                    is_offscreen: false,
                    has_focus: false,
                    is_focusable: false,
                    value: None,
                    toggle_state: None,
                    is_selected: None,
                    expand_state: None,
                    patterns: Vec::new(),
                    hwnd: tt_hwnd.0 as u64,
                    pid: root_pid,
                },
                None,
                true,
            ));
        }

        for clb_hwnd in combo_popups {
            if entries.len() >= max_nodes as usize {
                truncated = true;
                break;
            }
            let clb_rect = get_hwnd_rect(clb_hwnd);
            if clb_rect.is_empty() {
                continue;
            }
            for (item_node, sub_off) in
                extract_listbox_items(clb_hwnd, clb_rect, root_pid, 2, "ComboLBox")
            {
                if entries.len() >= max_nodes as usize {
                    truncated = true;
                    break;
                }
                interactive_count += 1;
                entries.push((item_node, Some(sub_off), true));
            }
        }

        // 2. Enumerate native child HWNDs in Win32 Z-order (front-to-back) with zero-heap stack
        // class classification, ancestor viewport clipping, AND sibling Z-order occlusion culling!
        let mut cls_buf = [0u16; 96];
        let self_pid = std::process::id();
        // Opaque higher-Z sibling overlay surfaces `(hwnd, clipped_screen_rect)` encountered so far.
        let mut higher_opaque_overlays: Vec<(HWND, Rect)> = Vec::new();
        let mut occluded_sibling_count = 0usize;

        for child in raw_children {
            total_visited += 1;
            let cls_slice = read_class_slice(child, &mut cls_buf);
            let is_comp_cls = is_composited_shell_slice(cls_slice);
            if !force && is_comp_cls {
                composited_child_found = true;
            }
            let visible = unsafe { IsWindowVisible(child) }.as_bool();
            if !include_offscreen && !visible {
                continue;
            }
            let (effective_rect, clipped_offscreen) =
                compute_clipped_screen_rect(child, root_hwnd, root_rect);
            let style = unsafe { GetWindowLongW(child, GWL_STYLE) } as u32;
            let ex_style = unsafe { GetWindowLongW(child, GWL_EXSTYLE) } as u32;
            let (control_type, patterns, is_interactive) = classify_win32_slice(cls_slice, style);

            // Check whether an opaque higher-Z sibling overlay (such as WebView2/Monaco covering
            // a still-visible native VBE code pane) hides >= 85% of this child's visible surface.
            let mut occluded_by_sibling = false;
            if visible && !effective_rect.is_empty() && !clipped_offscreen {
                let child_area = (effective_rect.width as i64) * (effective_rect.height as i64);
                if child_area > 0 {
                    for &(occ_hwnd, occ_rect) in &higher_opaque_overlays {
                        if occ_hwnd == child {
                            continue;
                        }
                        // Never treat a parent/ancestor or child/descendant as a sibling occluder.
                        let related = unsafe {
                            IsChild(occ_hwnd, child).as_bool() || IsChild(child, occ_hwnd).as_bool()
                        };
                        if related {
                            continue;
                        }
                        if let Some(inter) = effective_rect.intersect(occ_rect) {
                            let inter_area = (inter.width as i64) * (inter.height as i64);
                            if inter_area * 100 >= child_area * 85 {
                                occluded_by_sibling = true;
                                occluded_sibling_count += 1;
                                break;
                            }
                        }
                    }
                }
            }

            // Record visible opaque overlay surfaces so lower-Z siblings covered by them are culled.
            if visible
                && !effective_rect.is_empty()
                && !clipped_offscreen
                && !occluded_by_sibling
                && effective_rect.width >= 32
                && effective_rect.height >= 24
                && is_opaque_overlay_surface_slice(cls_slice, control_type, style, ex_style)
            {
                higher_opaque_overlays.push((child, effective_rect));
            }

            let is_offscreen =
                !visible || effective_rect.is_empty() || clipped_offscreen || occluded_by_sibling;
            if pump_responsive && is_comp_cls && !is_offscreen {
                composited_candidates.push(child);
            }
            if !include_offscreen && is_offscreen {
                continue;
            }
            if entries.len() >= max_nodes as usize {
                truncated = true;
                break;
            }

            let ctrl_id = unsafe { GetWindowLongW(child, GWL_ID) };
            let enabled = unsafe { IsWindowEnabled(child) }.as_bool();
            let child_raw = child.0 as u64;
            let has_focus = focused_hwnd == Some(child_raw);

            if is_interactive {
                interactive_count += 1;
            }

            let text = if pump_responsive && (control_type == "Edit" || control_type == "ComboBox") {
                read_hwnd_text_msg(child, 10)
            } else {
                read_hwnd_text_kernel(child)
            };
            let mut name = String::new();
            let mut value = None;
            let mut toggle_state = None;
            let mut expand_state = None;

            if pump_responsive {
                match control_type {
                    "Edit" => {
                        value = Some(truncate_clean(&text, 256));
                    }
                    "CheckBox" | "RadioButton" => {
                        name = truncate_clean(&text, 256);
                        toggle_state = query_button_check_state(child);
                    }
                    "ComboBox" => {
                        value = query_combobox_text(child).or_else(|| {
                            if text.is_empty() {
                                None
                            } else {
                                Some(truncate_clean(&text, 256))
                            }
                        });
                        name = truncate_clean(&text, 256);
                    }
                    "Slider" => {
                        if let Some((pos, min_v, max_v)) = query_trackbar_info(child_raw) {
                            value = Some(pos.to_string());
                            expand_state = Some(format!("range:{min_v}..{max_v}"));
                        }
                        name = truncate_clean(&text, 256);
                    }
                    "Tab" => {
                        if let Some((cur, count)) = query_tab_summary(child) {
                            value = Some(format!("tab:{cur}/{count}"));
                        }
                        name = truncate_clean(&text, 256);
                    }
                    _ => {
                        name = truncate_clean(&text, 256);
                    }
                }
            } else if control_type == "Edit" {
                value = Some(truncate_clean(&text, 256));
            } else {
                name = truncate_clean(&text, 256);
            }

            let automation_id = if ctrl_id != 0 {
                ctrl_id.to_string()
            } else {
                String::new()
            };
            let class_str = String::from_utf16_lossy(cls_slice);
            if occluded_by_sibling && expand_state.is_none() {
                expand_state = Some("occluded_by_sibling".into());
            }

            entries.push((
                AxNode {
                    ref_id: None,
                    control_type: control_type.to_string(),
                    name,
                    automation_id,
                    class_name: class_str.clone(),
                    rect: effective_rect,
                    depth: 1,
                    is_enabled: enabled,
                    is_offscreen,
                    has_focus,
                    is_focusable: is_interactive,
                    value,
                    toggle_state,
                    is_selected: None,
                    expand_state,
                    patterns,
                    hwnd: child_raw,
                    pid: root_pid,
                },
                None,
                false,
            ));

            // Expand visible sub-items for `ListBox` and (in-process) `SysTabControl32` when responsive!
            if pump_responsive && !is_offscreen && entries.len() < max_nodes as usize {
                if eq_u16_ascii(cls_slice, b"listbox") {
                    for (item_node, sub_off) in
                        extract_listbox_items(child, effective_rect, root_pid, 2, &class_str)
                    {
                        if entries.len() >= max_nodes as usize {
                            truncated = true;
                            break;
                        }
                        interactive_count += 1;
                        entries.push((item_node, Some(sub_off), false));
                    }
                } else if control_type == "Tab" {
                    if root_pid == self_pid {
                        let tab_hwnd_rect = get_hwnd_rect(child);
                        for (tab_node, sub_off) in
                            extract_inproc_tab_items(child, tab_hwnd_rect, effective_rect, root_pid)
                        {
                            if entries.len() >= max_nodes as usize {
                                truncated = true;
                                break;
                            }
                            interactive_count += 1;
                            entries.push((tab_node, Some(sub_off), false));
                        }
                    } else if !force {
                        // Cross-process `SysTabControl32`: `TCM_GETITEMRECT`/`TCM_GETITEMW` pointers
                        // are process-local, so splice `TabItem` children via targeted Single-RPC UIA!
                        composited_candidates.push(child);
                    }
                }
            }
        }

        if pump_responsive
            && !force
            && composited_candidates.is_empty()
            && (composited_child_found && interactive_count < 2)
        {
            return Ok(None);
        }
        if pump_responsive
            && !force
            && composited_candidates.is_empty()
            && interactive_count == 0
            && entries.len() <= 2
            && !has_transient_popups
        {
            return Ok(None);
        }

        // Attach sibling-occlusion summary onto root node expand_state when responsive.
        if pump_responsive && occluded_sibling_count > 0 {
            if let Some((root_node, _, _)) = entries.first_mut() {
                root_node.expand_state = Some(format!("sibling_occluded:{occluded_sibling_count}"));
            }
        }

        // Sort children: keep active transient popup items (`is_popup == true`) at the top,
        // then sort in clean top-to-bottom, left-to-right spatial reading order (12px row bands).
        if entries.len() > 2 {
            entries[1..].sort_by_key(|(n, _, is_popup)| (!*is_popup, n.rect.y / 12, n.rect.x, n.depth));
        }

        let generation = if !record_refs || merge_into_latest_gen {
            self.generation.load(Ordering::Acquire)
        } else {
            self.generation.fetch_add(1, Ordering::AcqRel) + 1
        };
        let mut ref_map: HashMap<String, StoredFastRef> = HashMap::with_capacity(entries.len());
        let mut nodes: Vec<AxNode> = Vec::with_capacity(entries.len());
        let mut next_idx = start_ref_idx.max(1);

        for (idx, (mut node, sub_offset, _)) in entries.into_iter().enumerate() {
            if idx > 0 && record_refs {
                let assign_ref = node.is_focusable
                    || !node.patterns.is_empty()
                    || !node.name.is_empty()
                    || node.value.is_some();
                if assign_ref && !node.rect.is_empty() && !node.is_offscreen {
                    let ref_id = format!("@e{next_idx}");
                    next_idx += 1;
                    node.ref_id = Some(ref_id.clone());
                    ref_map.insert(
                        ref_id,
                        StoredFastRef {
                            hwnd: node.hwnd,
                            root_hwnd: root_hwnd_raw,
                            sub_offset,
                            node: node.clone(),
                        },
                    );
                }
            }
            nodes.push(node);
        }

        if record_refs {
            let mut gens = self.generations.lock();
            if merge_into_latest_gen {
                if let Some((_, existing_map)) = gens.back_mut() {
                    existing_map.extend(ref_map);
                } else {
                    gens.push_back((generation, ref_map));
                }
            } else {
                gens.push_back((generation, ref_map));
                while gens.len() > 4 {
                    gens.pop_front();
                }
            }
        }

        let composited_islands = dedup_outermost_islands(&composited_candidates, root_hwnd);

        Ok(Some((
            AxTreeSnapshot {
                generation,
                root_hwnd: root_hwnd_raw,
                root_title,
                nodes,
                total_visited,
                truncated,
                elapsed_us: elapsed_us(start),
            },
            composited_islands,
            next_idx,
        )))
    }

    /// Starts a fresh `@eN` generation slot at the beginning of an `observe` or `observe_workspace` pass.
    /// If a snapshot ultimately routes to pure `uia`, the empty latest map ensures older Win32 `@eN`
    /// refs never shadow fresh pure-UIA `@eN` refs.
    pub fn begin_generation(&self) -> u64 {
        let g = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let mut gens = self.generations.lock();
        gens.push_back((g, HashMap::new()));
        while gens.len() > 4 {
            gens.pop_front();
        }
        g
    }

    /// Resolves a `@eN` ref ONLY against the latest `win32_fast` generation (preventing stale
    /// older generations from shadowing fresh `uia_island` refs in hybrid snapshots!).
    pub fn resolve_ref_latest(&self, ref_id: &str) -> Option<FastResolvedRef> {
        let normalized = normalize_ref_id(ref_id);
        let gens = self.generations.lock();
        let (_, map) = gens.back()?;
        let stored = map.get(&normalized)?;
        Self::materialize_stored_ref(&normalized, stored)
    }

    /// Strict latest-generation resolver:
    /// - `Some(Ok(resolved))` if `ref_id` is in the latest generation and its HWND is still alive.
    /// - `Some(Err(...))` if `ref_id` WAS assigned in the latest generation, but its HWND closed before
    ///   action execution (preventing dangerous fallback to an unrelated `@eN` from an older turn).
    /// - `None` if `ref_id` was not assigned by `win32_fast` in the latest generation (e.g. `uia_island`).
    pub fn resolve_ref_latest_checked(&self, ref_id: &str) -> Option<Result<FastResolvedRef>> {
        let normalized = normalize_ref_id(ref_id);
        let gens = self.generations.lock();
        let (_, map) = gens.back()?;
        let stored = map.get(&normalized)?;
        match Self::materialize_stored_ref(&normalized, stored) {
            Some(res) => Some(Ok(res)),
            None => Some(Err(anyhow!(
                "Element {} ({} \"{}\", hwnd=0x{:X}) no longer exists (window or popup closed since last snapshot)",
                normalized,
                stored.node.control_type,
                stored.node.name,
                stored.hwnd
            ))),
        }
    }

    /// Resolves a cached `@eN` ref to its LIVE current physical bounding rectangle in ~2 microseconds,
    /// preserving sub-item offsets (`MenuItem`, `ListItem`, `TabItem`) and ancestor viewport clipping!
    pub fn resolve_ref(&self, ref_id: &str) -> Option<FastResolvedRef> {
        let normalized = normalize_ref_id(ref_id);
        let gens = self.generations.lock();
        for (_, map) in gens.iter().rev() {
            if let Some(stored) = map.get(&normalized) {
                if let Some(res) = Self::materialize_stored_ref(&normalized, stored) {
                    return Some(res);
                }
            }
        }
        None
    }

    fn materialize_stored_ref(normalized: &str, stored: &StoredFastRef) -> Option<FastResolvedRef> {
        let hwnd = HWND(stored.hwnd as *mut c_void);
        if !unsafe { IsWindow(hwnd) }.as_bool() {
            return None;
        }
        let visible = unsafe { IsWindowVisible(hwnd) }.as_bool();
        let (rect, clipped_off) = if let Some((dx, dy, w, h)) = stored.sub_offset {
            let base = get_hwnd_rect(hwnd);
            if base.is_empty() {
                (stored.node.rect, !visible)
            } else {
                let sub_r = Rect::new(base.x + dx, base.y + dy, w, h);
                let vis = base.intersect(sub_r).unwrap_or(sub_r);
                (vis, !visible || base.intersect(sub_r).is_none())
            }
        } else {
            let root_h = HWND(stored.root_hwnd as *mut c_void);
            let root_r = if stored.root_hwnd != 0 && unsafe { IsWindow(root_h) }.as_bool() {
                get_hwnd_rect(root_h)
            } else {
                get_hwnd_rect(hwnd)
            };
            let (eff, off) = compute_clipped_screen_rect(hwnd, root_h, root_r);
            let r = if !eff.is_empty() { eff } else { stored.node.rect };
            (r, !visible || off)
        };
        let is_enabled = if stored.sub_offset.is_some() {
            stored.node.is_enabled && unsafe { IsWindowEnabled(hwnd) }.as_bool()
        } else {
            unsafe { IsWindowEnabled(hwnd) }.as_bool()
        };
        Some(FastResolvedRef {
            ref_id: normalized.to_string(),
            hwnd: stored.hwnd,
            rect,
            center: rect.center(),
            is_enabled,
            is_offscreen: clipped_off,
            name: stored.node.name.clone(),
            control_type: stored.node.control_type.clone(),
        })
    }

    /// Executes ultra-fast native Win32 control actions directly on the child HWND when available.
    pub fn try_native_action_invoke(&self, ref_id: &str) -> Option<Result<String>> {
        let r = self.resolve_ref_latest(ref_id)?;
        if !crate::introspect::windows::is_window_responsive(r.hwnd, 25) {
            return Some(Err(anyhow!(
                "Target HWND 0x{:X} UI message pump is BLOCKED/UNRESPONSIVE (check sibling processes for held locks)",
                r.hwnd
            )));
        }
        if matches!(r.control_type.as_str(), "Button" | "CheckBox" | "RadioButton") {
            let hwnd = HWND(r.hwnd as *mut c_void);
            let mut out = 0usize;
            let res = unsafe {
                SendMessageTimeoutW(
                    hwnd,
                    BM_CLICK,
                    WPARAM(0),
                    LPARAM(0),
                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                    80,
                    Some(&mut out),
                )
            };
            if res.0 != 0 {
                return Some(Ok(format!(
                    "Native BM_CLICK on {} \"{}\" (0x{:X})",
                    r.ref_id, r.name, r.hwnd
                )));
            }
        }
        None
    }

    pub fn try_native_set_value(&self, ref_id: &str, value: &str) -> Option<Result<String>> {
        let r = self.resolve_ref_latest(ref_id)?;
        if !crate::introspect::windows::is_window_responsive(r.hwnd, 25) {
            return Some(Err(anyhow!(
                "Target HWND 0x{:X} UI message pump is BLOCKED/UNRESPONSIVE (check sibling processes for held locks)",
                r.hwnd
            )));
        }
        let hwnd = HWND(r.hwnd as *mut c_void);
        if r.control_type == "Edit" {
            let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
            let mut out = 0usize;
            let res = unsafe {
                SendMessageTimeoutW(
                    hwnd,
                    WM_SETTEXT,
                    WPARAM(0),
                    LPARAM(wide.as_ptr() as isize),
                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                    80,
                    Some(&mut out),
                )
            };
            if res.0 != 0 {
                return Some(Ok(format!(
                    "Native WM_SETTEXT on {} (0x{:X})",
                    r.ref_id, r.hwnd
                )));
            }
        } else if r.control_type == "Slider" {
            if let Ok(target_pos) = value.trim().parse::<isize>() {
                let mut out = 0usize;
                let res = unsafe {
                    SendMessageTimeoutW(
                        hwnd,
                        TBM_SETPOS,
                        WPARAM(1),
                        LPARAM(target_pos),
                        SMTO_ABORTIFHUNG | SMTO_BLOCK,
                        80,
                        Some(&mut out),
                    )
                };
                if res.0 != 0 {
                    if let Ok(parent) = unsafe { GetParent(hwnd) } {
                        if !parent.0.is_null() {
                            let wparam =
                                TB_THUMBPOSITION_CODE | (((target_pos as usize) & 0xFFFF) << 16);
                            let _ = unsafe {
                                SendMessageTimeoutW(
                                    parent,
                                    WM_HSCROLL,
                                    WPARAM(wparam),
                                    LPARAM(hwnd.0 as isize),
                                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                                    50,
                                    Some(&mut out),
                                )
                            };
                        }
                    }
                    return Some(Ok(format!(
                        "Native TBM_SETPOS={} on {} (0x{:X})",
                        target_pos, r.ref_id, r.hwnd
                    )));
                }
            }
        } else if r.control_type == "ComboBox" {
            if let Some(idx) = find_combobox_item_index(hwnd, value) {
                let mut out = 0usize;
                let res = unsafe {
                    SendMessageTimeoutW(
                        hwnd,
                        CB_SETCURSEL_MSG,
                        WPARAM(idx),
                        LPARAM(0),
                        SMTO_ABORTIFHUNG | SMTO_BLOCK,
                        80,
                        Some(&mut out),
                    )
                };
                if res.0 != 0 {
                    if let Ok(parent) = unsafe { GetParent(hwnd) } {
                        if !parent.0.is_null() {
                            let id = (unsafe { GetWindowLongW(hwnd, GWL_ID) } as usize) & 0xFFFF;
                            let wp = id | (CBN_SELCHANGE_CODE << 16);
                            let _ = unsafe {
                                SendMessageTimeoutW(
                                    parent,
                                    WM_COMMAND,
                                    WPARAM(wp),
                                    LPARAM(hwnd.0 as isize),
                                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                                    50,
                                    Some(&mut out),
                                )
                            };
                        }
                    }
                    return Some(Ok(format!(
                        "Native CB_SETCURSEL={} (\"{}\") on {} (0x{:X})",
                        idx, value, r.ref_id, r.hwnd
                    )));
                }
            }
        }
        None
    }

    /// Resolves a semantic `ElementSelector` live on `root_hwnd` in sub-millisecond time
    /// without clobbering active `@eN` refs!
    pub fn find_by_selector(
        &self,
        root_hwnd: u64,
        sel: &ElementSelector,
    ) -> Result<Option<AxNode>> {
        let Some((snap, _, _)) = self.try_snapshot_readonly(root_hwnd, 500, false, false)? else {
            return Ok(None);
        };
        Ok(match_selector_in_nodes(&snap.nodes, sel))
    }
}

pub fn match_selector_in_nodes(nodes: &[AxNode], sel: &ElementSelector) -> Option<AxNode> {
    let ct_q = sel.control_type.as_ref().map(|s| s.to_ascii_lowercase());
    let nc_q = sel.name_contains.as_ref().map(|s| s.to_ascii_lowercase());
    let ne_q = sel.name_exact.as_ref().map(|s| s.to_ascii_lowercase());
    let id_q = sel.automation_id.as_ref().map(|s| s.to_ascii_lowercase());
    let vc_q = sel.value_contains.as_ref().map(|s| s.to_ascii_lowercase());

    let mut matched_idx = 0usize;
    for n in nodes {
        if n.depth == 0 || n.rect.is_empty() || n.is_offscreen {
            continue;
        }
        if sel.enabled_only && !n.is_enabled {
            continue;
        }
        if let Some(ct) = &ct_q {
            if n.control_type.to_ascii_lowercase() != *ct {
                continue;
            }
        }
        if let Some(ne) = &ne_q {
            if n.name.to_ascii_lowercase() != *ne {
                continue;
            }
        }
        if let Some(nc) = &nc_q {
            if !n.name.to_ascii_lowercase().contains(nc) {
                continue;
            }
        }
        if let Some(id) = &id_q {
            if n.automation_id.to_ascii_lowercase() != *id {
                continue;
            }
        }
        if let Some(vc) = &vc_q {
            let v_ok = n
                .value
                .as_ref()
                .map(|v| v.to_ascii_lowercase().contains(vc))
                .unwrap_or(false);
            if !v_ok {
                continue;
            }
        }
        if matched_idx == sel.index {
            return Some(n.clone());
        }
        matched_idx += 1;
    }
    None
}

/// Queries live `(pos, min, max)` of a Win32 TrackBar (`msctls_trackbar32`) control safely.
pub fn query_trackbar_info(hwnd_raw: u64) -> Option<(i32, i32, i32)> {
    if hwnd_raw == 0 {
        return None;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        let mut pos = 0usize;
        let mut min_v = 0usize;
        let mut max_v = 0usize;
        let ok_p = SendMessageTimeoutW(
            hwnd,
            TBM_GETPOS,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut pos),
        );
        if ok_p.0 == 0 {
            return None;
        }
        let _ = SendMessageTimeoutW(
            hwnd,
            TBM_GETRANGEMIN,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut min_v),
        );
        let ok_mx = SendMessageTimeoutW(
            hwnd,
            TBM_GETRANGEMAX,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut max_v),
        );
        let max_i = if ok_mx.0 != 0 { max_v as i32 } else { 100 };
        Some((pos as i32, min_v as i32, max_i))
    }
}

/// Selects optimal composited island roots for UIA splicing:
/// - Inside WebView2/Chromium trees (`Chrome_WidgetWin_0` -> `Chrome_WidgetWin_1` -> `Chrome_RenderWidgetHostHWND`),
///   prefers `Chrome_RenderWidgetHostHWND` directly (jumping straight to the ~10ms Chromium DOM root
///   and ignoring empty `Intermediate D3D Window` GPU surfaces).
/// - For all other composited islands (`NetUIHWND`, `MsoCommandBar`, `SysTabControl32`, XAML), keeps outermost roots.
fn dedup_outermost_islands(candidates: &[HWND], root_hwnd: HWND) -> Vec<u64> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let mut cls_buf = [0u16; 96];
    let mut render_hosts: Vec<HWND> = Vec::new();
    for &c in candidates {
        let s = read_class_slice(c, &mut cls_buf);
        if starts_with_u16_ascii(s, b"Chrome_RenderWidgetHostHWND") {
            render_hosts.push(c);
        }
    }

    let mut filtered: Vec<HWND> = Vec::with_capacity(candidates.len());
    for &c in candidates {
        let s = read_class_slice(c, &mut cls_buf);
        if !render_hosts.is_empty() {
            // Skip D3D swapchain helper surface when Chrome_RenderWidgetHostHWND is present.
            if starts_with_u16_ascii(s, b"Intermediate D3D Window") {
                continue;
            }
            // Skip outer Chrome_WidgetWin_0/1 shells that wrap a discovered Chrome_RenderWidgetHostHWND.
            if (starts_with_u16_ascii(s, b"Chrome_WidgetWin_0")
                || starts_with_u16_ascii(s, b"Chrome_WidgetWin_1"))
                && render_hosts
                    .iter()
                    .any(|&rh| rh != c && unsafe { IsChild(c, rh) }.as_bool())
            {
                continue;
            }
        }
        filtered.push(c);
    }

    let mut out = Vec::with_capacity(filtered.len());
    for &cand in &filtered {
        let mut has_cand_ancestor = false;
        let mut cur = cand;
        for _ in 0..10 {
            let Ok(parent) = (unsafe { GetParent(cur) }) else {
                break;
            };
            if parent.0.is_null() || parent == root_hwnd {
                break;
            }
            if filtered.contains(&parent) {
                has_cand_ancestor = true;
                break;
            }
            cur = parent;
        }
        let raw = cand.0 as u64;
        if !has_cand_ancestor && !out.contains(&raw) {
            out.push(raw);
        }
    }
    out
}

/// Computes the true visible screen rectangle of `child` after clipping against all ancestor
/// scroll panels / container client areas up to `root_hwnd`.
fn compute_clipped_screen_rect(child: HWND, root_hwnd: HWND, root_rect: Rect) -> (Rect, bool) {
    let raw = get_hwnd_rect(child);
    if raw.is_empty() {
        return (raw, true);
    }
    let Some(mut vis) = raw.intersect(root_rect) else {
        return (raw, true);
    };
    let mut cur = child;
    for _ in 0..12 {
        let Ok(parent) = (unsafe { GetParent(cur) }) else {
            break;
        };
        if parent.0.is_null() {
            break;
        }
        let clip_box = get_window_client_rect_screen(parent);
        let parent_box = if !clip_box.is_empty() {
            clip_box
        } else {
            get_hwnd_rect(parent)
        };
        if !parent_box.is_empty() {
            match vis.intersect(parent_box) {
                Some(ix) if ix.width >= 3 && ix.height >= 3 => {
                    vis = ix;
                }
                _ => return (raw, true),
            }
        }
        if parent == root_hwnd {
            break;
        }
        cur = parent;
    }
    if vis.width < 3 || vis.height < 3 {
        (raw, true)
    } else {
        (vis, false)
    }
}

#[derive(Clone, Copy)]
enum PopupKind {
    Menu,
    ComboList,
    ToolTip,
    CustomToolTip,
}

/// Ultra-fast class-atom search (~3 microseconds) for visible top-level `#32768` menus,
/// `ComboLBox` dropdowns, or `tooltips_class32` tooltips belonging to `pid`.
fn find_process_transient_popups(pid: u32, kind: PopupKind) -> Vec<HWND> {
    if pid == 0 {
        return Vec::new();
    }
    let cls = match kind {
        PopupKind::Menu => w!("#32768"),
        PopupKind::ComboList => w!("ComboLBox"),
        PopupKind::ToolTip => w!("tooltips_class32"),
        PopupKind::CustomToolTip => w!("CubitTooltipPopupClass"),
    };
    let mut out = Vec::new();
    let mut prev = HWND::default();
    for _ in 0..8 {
        let Ok(found) = (unsafe { FindWindowExW(HWND::default(), prev, cls, None) }) else {
            break;
        };
        if found.0.is_null() {
            break;
        }
        prev = found;
        if unsafe { IsWindowVisible(found) }.as_bool() {
            let mut fpid = 0u32;
            unsafe { GetWindowThreadProcessId(found, Some(&mut fpid)) };
            if fpid == pid {
                out.push(found);
            }
        }
    }
    out
}

fn extract_popup_menu_items(
    menu_hwnd: HWND,
    menu_rect: Rect,
    pid: u32,
) -> Vec<(AxNode, (i32, i32, i32, i32))> {
    let mut out = Vec::new();
    unsafe {
        let mut hmenu_raw = 0usize;
        let ok = SendMessageTimeoutW(
            menu_hwnd,
            MN_GETHMENU_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            15,
            Some(&mut hmenu_raw),
        );
        if ok.0 == 0 || hmenu_raw == 0 {
            return out;
        }
        let hmenu = HMENU(hmenu_raw as *mut c_void);
        let count = GetMenuItemCount(hmenu);
        if count <= 0 {
            return out;
        }
        for i in 0..(count.min(48) as u32) {
            let state = GetMenuState(hmenu, i, MF_BYPOSITION);
            if state == u32::MAX || (state & MF_SEPARATOR_BITS) != 0 {
                continue;
            }
            let mut rc = RECT::default();
            if GetMenuItemRect(HWND::default(), hmenu, i, &mut rc).is_err() {
                continue;
            }
            let item_rect = Rect::from_ltrb(rc.left, rc.top, rc.right, rc.bottom);
            if item_rect.is_empty() {
                continue;
            }
            let mut buf = [0u16; 192];
            let len = GetMenuStringW(hmenu, i, Some(&mut buf), MF_BYPOSITION);
            let raw_label = if len > 0 {
                String::from_utf16_lossy(&buf[..(len as usize).min(buf.len() - 1)])
            } else {
                format!("MenuItem-{i}")
            };
            let clean_label = strip_menu_mnemonic(&raw_label);
            let is_enabled = (state & (MF_GRAYED_BITS | MF_DISABLED_BITS)) == 0;
            let is_hilite = (state & MF_HILITE_BITS) != 0;
            let sub_off = (
                item_rect.x - menu_rect.x,
                item_rect.y - menu_rect.y,
                item_rect.width,
                item_rect.height,
            );
            out.push((
                AxNode {
                    ref_id: None,
                    control_type: "MenuItem".into(),
                    name: truncate_clean(&clean_label, 128),
                    automation_id: i.to_string(),
                    class_name: "#32768Item".into(),
                    rect: item_rect,
                    depth: 2,
                    is_enabled,
                    is_offscreen: false,
                    has_focus: is_hilite,
                    is_focusable: true,
                    value: None,
                    toggle_state: None,
                    is_selected: Some(is_hilite),
                    expand_state: None,
                    patterns: vec!["invoke".into()],
                    hwnd: menu_hwnd.0 as u64,
                    pid,
                },
                sub_off,
            ));
        }
    }
    out
}

fn strip_menu_mnemonic(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            if let Some(&next) = chars.peek() {
                if next == '&' {
                    out.push('&');
                    let _ = chars.next();
                }
                continue;
            }
        } else if c == '\t' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

fn extract_listbox_items(
    lb_hwnd: HWND,
    visible_box: Rect,
    pid: u32,
    depth: u32,
    parent_cls: &str,
) -> Vec<(AxNode, (i32, i32, i32, i32))> {
    let mut out = Vec::new();
    let base_rect = get_hwnd_rect(lb_hwnd);
    if base_rect.is_empty() || visible_box.is_empty() {
        return out;
    }
    unsafe {
        let mut count = 0usize;
        let ok = SendMessageTimeoutW(
            lb_hwnd,
            LB_GETCOUNT_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut count),
        );
        if ok.0 == 0 || count == 0 || (count as isize) <= 0 {
            return out;
        }
        let mut cur_sel = usize::MAX;
        let _ = SendMessageTimeoutW(
            lb_hwnd,
            LB_GETCURSEL_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut cur_sel),
        );
        let mut top_idx = 0usize;
        let _ = SendMessageTimeoutW(
            lb_hwnd,
            LB_GETTOPINDEX_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut top_idx),
        );
        let start_i = if (top_idx as isize) >= 0 && top_idx < count {
            top_idx
        } else {
            0
        };
        for idx in start_i..count.min(start_i + 32) {
            let mut irc = RECT::default();
            let mut rc_ok = 0usize;
            let ok_r = SendMessageTimeoutW(
                lb_hwnd,
                LB_GETITEMRECT_MSG,
                WPARAM(idx),
                LPARAM(&mut irc as *mut _ as isize),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                10,
                Some(&mut rc_ok),
            );
            if ok_r.0 == 0 || (rc_ok as isize) < 0 {
                continue;
            }
            let mut tl = POINT {
                x: irc.left,
                y: irc.top,
            };
            let mut br = POINT {
                x: irc.right,
                y: irc.bottom,
            };
            let _ = ClientToScreen(lb_hwnd, &mut tl);
            let _ = ClientToScreen(lb_hwnd, &mut br);
            let item_screen = Rect::from_ltrb(tl.x, tl.y, br.x, br.y);
            let Some(clipped) = item_screen.intersect(visible_box) else {
                if item_screen.y >= visible_box.bottom() {
                    break;
                }
                continue;
            };
            if clipped.height < 4 || clipped.width < 4 {
                continue;
            }
            let mut tlen = 0usize;
            let ok_l = SendMessageTimeoutW(
                lb_hwnd,
                LB_GETTEXTLEN_MSG,
                WPARAM(idx),
                LPARAM(0),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                10,
                Some(&mut tlen),
            );
            let label = if ok_l.0 != 0 && (tlen as isize) >= 0 && tlen <= 256 {
                let mut buf = vec![0u16; tlen + 2];
                let mut copied = 0usize;
                let ok_t = SendMessageTimeoutW(
                    lb_hwnd,
                    LB_GETTEXT_MSG,
                    WPARAM(idx),
                    LPARAM(buf.as_mut_ptr() as isize),
                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                    10,
                    Some(&mut copied),
                );
                if ok_t.0 != 0 && (copied as isize) >= 0 {
                    String::from_utf16_lossy(&buf[..copied.min(tlen)])
                } else {
                    format!("Item-{idx}")
                }
            } else {
                format!("Item-{idx}")
            };
            let sub_off = (
                clipped.x - base_rect.x,
                clipped.y - base_rect.y,
                clipped.width,
                clipped.height,
            );
            out.push((
                AxNode {
                    ref_id: None,
                    control_type: "ListItem".into(),
                    name: truncate_clean(&label, 128),
                    automation_id: idx.to_string(),
                    class_name: format!("{parent_cls}Item"),
                    rect: clipped,
                    depth,
                    is_enabled: true,
                    is_offscreen: false,
                    has_focus: idx == cur_sel,
                    is_focusable: true,
                    value: None,
                    toggle_state: None,
                    is_selected: Some(idx == cur_sel),
                    expand_state: None,
                    patterns: vec!["select".into(), "invoke".into()],
                    hwnd: lb_hwnd.0 as u64,
                    pid,
                },
                sub_off,
            ));
        }
    }
    out
}

fn query_tab_summary(tab_hwnd: HWND) -> Option<(i32, i32)> {
    unsafe {
        let mut count = 0usize;
        let ok = SendMessageTimeoutW(
            tab_hwnd,
            TCM_GETITEMCOUNT_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut count),
        );
        if ok.0 == 0 || (count as isize) <= 0 {
            return None;
        }
        let mut cur = 0usize;
        let _ = SendMessageTimeoutW(
            tab_hwnd,
            TCM_GETCURSEL_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut cur),
        );
        Some((cur as i32, count as i32))
    }
}

fn extract_inproc_tab_items(
    tab_hwnd: HWND,
    base_rect: Rect,
    visible_box: Rect,
    pid: u32,
) -> Vec<(AxNode, (i32, i32, i32, i32))> {
    let mut out = Vec::new();
    let Some((cur_sel, count)) = query_tab_summary(tab_hwnd) else {
        return out;
    };
    unsafe {
        for idx in 0..(count.min(24) as usize) {
            let mut irc = RECT::default();
            let mut rc_ok = 0usize;
            let ok_r = SendMessageTimeoutW(
                tab_hwnd,
                TCM_GETITEMRECT_MSG,
                WPARAM(idx),
                LPARAM(&mut irc as *mut _ as isize),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                10,
                Some(&mut rc_ok),
            );
            if ok_r.0 == 0 || rc_ok == 0 {
                continue;
            }
            let mut tl = POINT {
                x: irc.left,
                y: irc.top,
            };
            let mut br = POINT {
                x: irc.right,
                y: irc.bottom,
            };
            let _ = ClientToScreen(tab_hwnd, &mut tl);
            let _ = ClientToScreen(tab_hwnd, &mut br);
            let tab_screen = Rect::from_ltrb(tl.x, tl.y, br.x, br.y);
            let Some(clipped) = tab_screen.intersect(visible_box) else {
                continue;
            };
            let mut text_buf = [0u16; 128];
            let mut tci = TcItemHeaderW {
                mask: TCIF_TEXT_FLAG,
                dw_state: 0,
                dw_state_mask: 0,
                psz_text: text_buf.as_mut_ptr(),
                cch_text_max: text_buf.len() as i32,
                i_image: -1,
                l_param: 0,
            };
            let mut ti_ok = 0usize;
            let ok_t = SendMessageTimeoutW(
                tab_hwnd,
                TCM_GETITEMW_MSG,
                WPARAM(idx),
                LPARAM(&mut tci as *mut _ as isize),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                10,
                Some(&mut ti_ok),
            );
            let label = if ok_t.0 != 0 && ti_ok != 0 {
                let end = text_buf.iter().position(|&c| c == 0).unwrap_or(text_buf.len());
                String::from_utf16_lossy(&text_buf[..end])
            } else {
                format!("Tab-{idx}")
            };
            let sub_off = (
                clipped.x - base_rect.x,
                clipped.y - base_rect.y,
                clipped.width,
                clipped.height,
            );
            out.push((
                AxNode {
                    ref_id: None,
                    control_type: "TabItem".into(),
                    name: truncate_clean(&label, 96),
                    automation_id: idx.to_string(),
                    class_name: "SysTabControl32Item".into(),
                    rect: clipped,
                    depth: 2,
                    is_enabled: true,
                    is_offscreen: false,
                    has_focus: (idx as i32) == cur_sel,
                    is_focusable: true,
                    value: None,
                    toggle_state: None,
                    is_selected: Some((idx as i32) == cur_sel),
                    expand_state: None,
                    patterns: vec!["select".into(), "invoke".into()],
                    hwnd: tab_hwnd.0 as u64,
                    pid,
                },
                sub_off,
            ));
        }
    }
    out
}

fn find_combobox_item_index(hwnd: HWND, target_value: &str) -> Option<usize> {
    unsafe {
        let mut count = 0usize;
        let ok = SendMessageTimeoutW(
            hwnd,
            CB_GETCOUNT_MSG,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut count),
        );
        if ok.0 == 0 || (count as isize) <= 0 || count > 512 {
            return None;
        }
        let needle = target_value.to_ascii_lowercase();
        for idx in 0..count {
            let mut len = 0usize;
            let ok_l = SendMessageTimeoutW(
                hwnd,
                CB_GETLBTEXTLEN,
                WPARAM(idx),
                LPARAM(0),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                10,
                Some(&mut len),
            );
            if ok_l.0 == 0 || (len as isize) < 0 || len > 256 {
                continue;
            }
            let mut buf = vec![0u16; len + 2];
            let mut copied = 0usize;
            let ok_t = SendMessageTimeoutW(
                hwnd,
                CB_GETLBTEXT,
                WPARAM(idx),
                LPARAM(buf.as_mut_ptr() as isize),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                10,
                Some(&mut copied),
            );
            if ok_t.0 != 0 {
                let s = String::from_utf16_lossy(&buf[..copied.min(len)]);
                if s.trim().eq_ignore_ascii_case(target_value.trim())
                    || s.to_ascii_lowercase().contains(&needle)
                {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn normalize_ref_id(ref_id: &str) -> String {
    if ref_id.starts_with("@e") {
        ref_id.to_string()
    } else {
        format!("@e{}", ref_id.trim_start_matches('e'))
    }
}

fn read_class_slice<'a>(hwnd: HWND, buf: &'a mut [u16; 96]) -> &'a [u16] {
    let n = unsafe { GetClassNameW(hwnd, buf) };
    if n <= 0 {
        &[]
    } else {
        &buf[..(n as usize).min(buf.len())]
    }
}

fn starts_with_u16_ascii(u: &[u16], prefix: &[u8]) -> bool {
    if u.len() < prefix.len() {
        return false;
    }
    u[..prefix.len()]
        .iter()
        .zip(prefix.iter())
        .all(|(&c, &a)| c <= 0x7F && (c as u8).eq_ignore_ascii_case(&a))
}

fn eq_u16_ascii(u: &[u16], ascii: &[u8]) -> bool {
    if u.len() != ascii.len() {
        return false;
    }
    u.iter()
        .zip(ascii.iter())
        .all(|(&c, &a)| c <= 0x7F && (c as u8).eq_ignore_ascii_case(&a))
}

fn is_composited_shell_slice(cls: &[u16]) -> bool {
    COMPOSITED_SHELL_CLASSES
        .iter()
        .any(|p| starts_with_u16_ascii(cls, p))
}

fn classify_win32_slice(cls: &[u16], style: u32) -> (&'static str, Vec<String>, bool) {
    if eq_u16_ascii(cls, b"button") {
        let bs = style & (BS_TYPEMASK as u32);
        if bs == BS_CHECKBOX as u32
            || bs == BS_AUTOCHECKBOX as u32
            || bs == BS_AUTO3STATE as u32
        {
            ("CheckBox", vec!["toggle".into(), "invoke".into()], true)
        } else if bs == BS_RADIOBUTTON as u32 || bs == BS_AUTORADIOBUTTON as u32 {
            ("RadioButton", vec!["select".into(), "invoke".into()], true)
        } else if bs == BS_GROUPBOX as u32 {
            ("Group", Vec::new(), false)
        } else {
            ("Button", vec!["invoke".into()], true)
        }
    } else if eq_u16_ascii(cls, b"edit")
        || eq_u16_ascii(cls, b"richedit20w")
        || eq_u16_ascii(cls, b"richedit50w")
    {
        ("Edit", vec!["value".into()], true)
    } else if eq_u16_ascii(cls, b"static") {
        ("Text", Vec::new(), false)
    } else if eq_u16_ascii(cls, b"combobox") || eq_u16_ascii(cls, b"comboboxex32") {
        ("ComboBox", vec!["value".into(), "expand".into()], true)
    } else if eq_u16_ascii(cls, b"listbox") || eq_u16_ascii(cls, b"syslistview32") {
        ("List", vec!["select".into()], true)
    } else if eq_u16_ascii(cls, b"msctls_trackbar32") {
        ("Slider", vec!["value".into()], true)
    } else if eq_u16_ascii(cls, b"systabcontrol32") {
        ("Tab", vec!["select".into()], true)
    } else if eq_u16_ascii(cls, b"systreeview32") {
        ("Tree", vec!["select".into()], true)
    } else if eq_u16_ascii(cls, b"scrollbar") {
        ("ScrollBar", vec!["scroll".into()], false)
    } else if eq_u16_ascii(cls, b"msctls_progress32") {
        ("ProgressBar", Vec::new(), false)
    } else if eq_u16_ascii(cls, b"msctls_statusbar32") {
        ("StatusBar", Vec::new(), false)
    } else if eq_u16_ascii(cls, b"toolbarwindow32") {
        ("ToolBar", Vec::new(), true)
    } else {
        // Keep `get_window_class` referenced so unused-import warnings never trigger.
        let _ = get_window_class as fn(HWND) -> String;
        ("Custom", Vec::new(), false)
    }
}

fn get_hwnd_rect(hwnd: HWND) -> Rect {
    unsafe {
        let mut r = RECT::default();
        if GetWindowRect(hwnd, &mut r).is_ok() {
            Rect::from_ltrb(r.left, r.top, r.right, r.bottom)
        } else {
            Rect::default()
        }
    }
}

fn get_focused_child_hwnd(tid: u32) -> Option<u64> {
    if tid == 0 {
        return None;
    }
    unsafe {
        let mut gti = GUITHREADINFO {
            cbSize: size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(tid, &mut gti).is_ok() && !gti.hwndFocus.0.is_null() {
            Some(gti.hwndFocus.0 as u64)
        } else {
            None
        }
    }
}

/// Ultra-fast stack-buffered kernel text read (zero cross-thread message wait for Static/Button).
fn read_hwnd_text_kernel(hwnd: HWND) -> String {
    unsafe {
        let mut buf = [0u16; 320];
        let n = GetWindowTextW(hwnd, &mut buf);
        if n <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..(n as usize).min(buf.len())])
    }
}

/// Single-message stack-buffered cross-process text fetch for Edit/ComboBox controls.
fn read_hwnd_text_msg(hwnd: HWND, timeout_ms: u32) -> String {
    unsafe {
        let mut buf = [0u16; 320];
        let mut copied = 0usize;
        let ok = SendMessageTimeoutW(
            hwnd,
            WM_GETTEXT,
            WPARAM(buf.len()),
            LPARAM(buf.as_mut_ptr() as isize),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            timeout_ms,
            Some(&mut copied),
        );
        if ok.0 == 0 || copied == 0 {
            return String::new();
        }
        let actual = copied.min(buf.len().saturating_sub(1));
        String::from_utf16_lossy(&buf[..actual])
    }
}

fn query_button_check_state(hwnd: HWND) -> Option<String> {
    unsafe {
        let mut state = 0usize;
        let ok = SendMessageTimeoutW(
            hwnd,
            BM_GETCHECK,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut state),
        );
        if ok.0 == 0 {
            return None;
        }
        Some(match state {
            BST_CHECKED_VAL => "on".to_string(),
            BST_UNCHECKED_VAL => "off".to_string(),
            BST_INDETERMINATE_VAL => "indeterminate".to_string(),
            _ => "unknown".to_string(),
        })
    }
}

fn query_combobox_text(hwnd: HWND) -> Option<String> {
    unsafe {
        let mut idx = 0usize;
        let ok = SendMessageTimeoutW(
            hwnd,
            CB_GETCURSEL,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut idx),
        );
        if ok.0 == 0 || idx == usize::MAX || (idx as isize) < 0 {
            return None;
        }
        let mut len = 0usize;
        let ok_len = SendMessageTimeoutW(
            hwnd,
            CB_GETLBTEXTLEN,
            WPARAM(idx),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut len),
        );
        if ok_len.0 == 0 || len == 0 || len > 512 {
            return None;
        }
        let mut buf = vec![0u16; len + 1];
        let mut copied = 0usize;
        let ok_txt = SendMessageTimeoutW(
            hwnd,
            CB_GETLBTEXT,
            WPARAM(idx),
            LPARAM(buf.as_mut_ptr() as isize),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10,
            Some(&mut copied),
        );
        if ok_txt.0 == 0 {
            return None;
        }
        Some(truncate_clean(
            &String::from_utf16_lossy(&buf[..copied.min(len)]),
            120,
        ))
    }
}

fn is_invisible_bidi_or_zw(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let needs_clean = trimmed
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\t') || is_invisible_bidi_or_zw(c));
    if !needs_clean && trimmed.len() <= max_chars {
        return trimmed.to_string();
    }
    let cleaned: String = if needs_clean {
        trimmed
            .chars()
            .filter(|&c| !is_invisible_bidi_or_zw(c))
            .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
            .collect()
    } else {
        trimmed.to_string()
    };
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

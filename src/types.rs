use serde::{Deserialize, Serialize};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Screen-space rectangle in physical pixels (virtual desktop coordinates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self { x, y, width, height }
    }

    pub const fn from_ltrb(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        let width = if right > left { right - left } else { 0 };
        let height = if bottom > top { bottom - top } else { 0 };
        Self {
            x: left,
            y: top,
            width,
            height,
        }
    }

    pub const fn right(&self) -> i32 {
        self.x.saturating_add(self.width)
    }

    pub const fn bottom(&self) -> i32 {
        self.y.saturating_add(self.height)
    }

    pub const fn center(&self) -> Point {
        Point {
            x: self.x + self.width / 2,
            y: self.y + self.height / 2,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.width <= 0 || self.height <= 0
    }

    pub const fn area(&self) -> i64 {
        if self.is_empty() {
            0
        } else {
            (self.width as i64) * (self.height as i64)
        }
    }

    pub const fn contains_point(&self, p: Point) -> bool {
        !self.is_empty()
            && p.x >= self.x
            && p.x < self.right()
            && p.y >= self.y
            && p.y < self.bottom()
    }

    pub fn intersect(&self, other: Rect) -> Option<Rect> {
        let left = self.x.max(other.x);
        let top = self.y.max(other.y);
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        if right > left && bottom > top {
            Some(Rect::from_ltrb(left, top, right, bottom))
        } else {
            None
        }
    }

    pub fn union(&self, other: Rect) -> Rect {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return *self;
        }
        let left = self.x.min(other.x);
        let top = self.y.min(other.y);
        let right = self.right().max(other.right());
        let bottom = self.bottom().max(other.bottom());
        Rect::from_ltrb(left, top, right, bottom)
    }

    pub fn pad(&self, padding: i32) -> Rect {
        Rect::new(
            self.x.saturating_sub(padding),
            self.y.saturating_sub(padding),
            self.width.saturating_add(padding.saturating_mul(2)),
            self.height.saturating_add(padding.saturating_mul(2)),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub index: usize,
    pub name: String,
    pub rect: Rect,
    pub work_area: Rect,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub scale_factor: f32,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub title: String,
    pub class_name: String,
    pub pid: u32,
    pub thread_id: u32,
    pub process_name: String,
    pub rect: Rect,
    pub client_rect: Rect,
    pub is_visible: bool,
    pub is_minimized: bool,
    pub is_maximized: bool,
    pub is_foreground: bool,
    pub is_hung: bool,
    pub is_elevated: Option<bool>,
    pub z_order: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorState {
    pub pos: Point,
    pub visible: bool,
    pub caret_rect: Option<Rect>,
    pub focused_hwnd: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub capture_hwnd: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub clip_rect: Option<Rect>,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub in_menu_mode: bool,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub in_movesize: bool,
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

/// Interactive or semantic UI Automation element node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxNode {
    /// Short deterministic handle valid for this snapshot generation (e.g., "@e12").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    pub control_type: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub automation_id: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub class_name: String,
    pub rect: Rect,
    pub depth: u32,
    pub is_enabled: bool,
    pub is_offscreen: bool,
    pub has_focus: bool,
    pub is_focusable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expand_state: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub patterns: Vec<String>,
    pub hwnd: u64,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxTreeSnapshot {
    pub generation: u64,
    pub root_hwnd: u64,
    pub root_title: String,
    pub nodes: Vec<AxNode>,
    pub total_visited: usize,
    pub truncated: bool,
    pub elapsed_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrWord {
    pub text: String,
    pub rect: Rect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrLine {
    pub text: String,
    pub rect: Rect,
    pub words: Vec<OcrWord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrResult {
    pub region: Rect,
    pub text: String,
    pub lines: Vec<OcrLine>,
    pub elapsed_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    pub hwnd: u64,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Jpeg,
    Png,
}

impl Default for ImageFormat {
    fn default() -> Self {
        Self::Jpeg
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayMode {
    None,
    Som,
    Grid,
    Both,
}

impl Default for OverlayMode {
    fn default() -> Self {
        Self::Som
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxFormat {
    Compact,
    Diff,
    Json,
    /// Ultra-dense spatial & delta evaluation digest designed to minimize LLM thinking latency.
    Digest,
}

impl Default for AxFormat {
    fn default() -> Self {
        Self::Compact
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntrospectMode {
    /// Automatically uses Tier-0 native Win32 fast-path (<0.5ms) when applicable, else Single-RPC / budgeted UIA.
    Auto,
    /// Force Tier-0 native Win32 fast-path only.
    Win32Fast,
    /// Force full COM UI Automation.
    Uia,
}

impl Default for IntrospectMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ObserveTarget {
    Foreground,
    Desktop,
    Monitor { index: usize },
    WindowHwnd { hwnd: u64 },
    WindowTitle { query: String },
    ProcessName { name: String },
    ElementRef { ref_id: String, #[serde(default = "default_elem_pad")] padding: i32 },
    Rect { rect: Rect },
}

fn default_elem_pad() -> i32 {
    16
}

impl Default for ObserveTarget {
    fn default() -> Self {
        Self::Foreground
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObserveOptions {
    #[serde(default)]
    pub target: ObserveTarget,
    #[serde(default = "default_true")]
    pub include_image: bool,
    #[serde(default)]
    pub image_format: ImageFormat,
    #[serde(default = "default_jpeg_quality")]
    pub jpeg_quality: u8,
    /// Max image width after aspect-preserving downscale. 0 disables downscaling.
    #[serde(default = "default_max_width")]
    pub max_width: u32,
    #[serde(default)]
    pub overlay: OverlayMode,
    #[serde(default)]
    pub only_if_changed: bool,
    #[serde(default)]
    pub since_frame_seq: Option<u64>,
    #[serde(default)]
    pub crop_to_dirty: bool,
    #[serde(default = "default_true")]
    pub include_uia: bool,
    #[serde(default)]
    pub ax_format: AxFormat,
    #[serde(default)]
    pub introspect_mode: IntrospectMode,
    #[serde(default = "default_uia_max_depth")]
    pub uia_max_depth: u32,
    #[serde(default = "default_uia_max_nodes")]
    pub uia_max_nodes: u32,
    #[serde(default = "default_uia_budget_ms")]
    pub uia_budget_ms: u64,
    #[serde(default)]
    pub include_offscreen: bool,
    #[serde(default)]
    pub include_ocr: bool,
    /// Optional window-relative sub-rectangle (`x,y,width,height` relative to capture rect)
    /// to crop BEFORE running OCR (skips window chrome/margins and cuts OCR latency by ~50%).
    #[serde(default)]
    pub ocr_crop: Option<Rect>,
    /// Optional DPI/resize-invariant normalized crop `[x_frac, y_frac, w_frac, h_frac]` in `0.0..=1.0`
    /// relative to the live window rectangle (used when `ocr_crop` is not set).
    #[serde(default)]
    pub ocr_crop_norm: Option<[f32; 4]>,
    /// When true, computes `ocr_diff_text` containing ONLY new/changed OCR lines since the last
    /// observation of this target (ideal for terminals, MUD clients, logs, and chat streams).
    #[serde(default)]
    pub ocr_diff: bool,
    /// Automatically fall back to Windows OCR if UIA returns sparse/empty nodes or times out.
    #[serde(default = "default_true")]
    pub auto_ocr_fallback: bool,
    /// Optional UIA `@eN` refs or case-insensitive node name substrings whose full, untruncated
    /// `ValuePattern` text (preserving newlines) should be read and returned in `uia_values`.
    #[serde(default)]
    pub uia_read_values: Vec<String>,
    /// When true, each entry in `uia_read_values` returns only newly appended/changed lines
    /// since the last UIA value read for that `(hwnd, node_name)` (ideal for large 300-5000 line
    /// rolling buffers).
    #[serde(default)]
    pub uia_read_value_diff: bool,
    /// Opt-in pure-Rust detector for unlabeled visual controls (icons, toolbar buttons, toggles)
    /// that do not overlap existing OCR text or UIA leaf controls.
    #[serde(default)]
    pub detect_visual_controls: bool,
    /// When targeting a specific window, use PrintWindow(PW_RENDERFULLCONTENT) to capture it even if occluded.
    #[serde(default)]
    pub capture_occluded_window: bool,
    #[serde(default = "default_true")]
    pub include_events: bool,
    #[serde(default)]
    pub include_windows: bool,
}

fn default_true() -> bool {
    true
}
fn default_jpeg_quality() -> u8 {
    78
}
fn default_max_width() -> u32 {
    1280
}
fn default_uia_max_depth() -> u32 {
    8
}
fn default_uia_max_nodes() -> u32 {
    250
}
fn default_uia_budget_ms() -> u64 {
    60
}

impl Default for ObserveOptions {
    fn default() -> Self {
        Self {
            target: ObserveTarget::Foreground,
            include_image: true,
            image_format: ImageFormat::Jpeg,
            jpeg_quality: default_jpeg_quality(),
            max_width: default_max_width(),
            overlay: OverlayMode::Som,
            only_if_changed: false,
            since_frame_seq: None,
            crop_to_dirty: false,
            include_uia: true,
            ax_format: AxFormat::Compact,
            introspect_mode: IntrospectMode::Auto,
            uia_max_depth: default_uia_max_depth(),
            uia_max_nodes: default_uia_max_nodes(),
            uia_budget_ms: default_uia_budget_ms(),
            include_offscreen: false,
            include_ocr: false,
            ocr_crop: None,
            ocr_crop_norm: None,
            ocr_diff: false,
            auto_ocr_fallback: true,
            uia_read_values: Vec::new(),
            uia_read_value_diff: false,
            detect_visual_controls: false,
            capture_occluded_window: false,
            include_events: true,
            include_windows: false,
        }
    }
}

/// Resolves an effective window-local pixel crop from either explicit pixel `ocr_crop`
/// or DPI/resize-invariant normalized `ocr_crop_norm` `[x_frac, y_frac, w_frac, h_frac]`.
pub fn resolve_effective_ocr_crop(
    ocr_crop: Option<Rect>,
    ocr_crop_norm: Option<[f32; 4]>,
    window_rect: Rect,
) -> Option<Rect> {
    if let Some(r) = ocr_crop {
        if !r.is_empty() {
            return Some(r);
        }
    }
    let [xf, yf, wf, hf] = ocr_crop_norm?;
    if window_rect.is_empty() || wf <= 0.0 || hf <= 0.0 {
        return None;
    }
    let x = ((window_rect.width as f32) * xf.clamp(0.0, 0.99)).round() as i32;
    let y = ((window_rect.height as f32) * yf.clamp(0.0, 0.99)).round() as i32;
    let w = ((window_rect.width as f32) * wf.clamp(0.01, 1.0)).round() as i32;
    let h = ((window_rect.height as f32) * hf.clamp(0.01, 1.0)).round() as i32;
    let clamped_w = w.min(window_rect.width.saturating_sub(x)).max(1);
    let clamped_h = h.min(window_rect.height.saturating_sub(y)).max(1);
    Some(Rect::new(x, y, clamped_w, clamped_h))
}

impl ObserveOptions {
    pub fn effective_ocr_crop(&self, window_rect: Rect) -> Option<Rect> {
        resolve_effective_ocr_crop(self.ocr_crop, self.ocr_crop_norm, window_rect)
    }
}

/// Options for capturing multiple sequential frames (burst / video snip / animation inspection).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurstCaptureOptions {
    #[serde(default)]
    pub target: ObserveTarget,
    /// Number of frames to collect (1..=60).
    #[serde(default = "default_burst_count")]
    pub count: u32,
    /// Skip this many compositor frames between each captured frame (0 = keep every frame).
    #[serde(default)]
    pub frame_skip: u32,
    /// Minimum milliseconds between captured frames (0 = as fast as compositor produces frames).
    #[serde(default)]
    pub interval_ms: u64,
    /// Hard time budget for the entire burst so capture never hangs on static screens.
    #[serde(default = "default_burst_max_ms")]
    pub max_duration_ms: u64,
    /// Only keep frames where pixels/dirty-rects actually changed from the previous kept frame.
    #[serde(default = "default_true")]
    pub only_changed: bool,
    /// Pack all captured frames into a single labeled grid contact-sheet image to save LLM tokens.
    #[serde(default)]
    pub contact_sheet: bool,
    /// Columns in contact sheet when contact_sheet is true (0 = auto).
    #[serde(default)]
    pub contact_sheet_cols: u32,
    #[serde(default)]
    pub image_format: ImageFormat,
    #[serde(default = "default_jpeg_quality")]
    pub jpeg_quality: u8,
    #[serde(default = "default_max_width")]
    pub max_width: u32,
    #[serde(default)]
    pub capture_occluded_window: bool,
}

fn default_burst_count() -> u32 {
    5
}
fn default_burst_max_ms() -> u64 {
    1500
}

impl Default for BurstCaptureOptions {
    fn default() -> Self {
        Self {
            target: ObserveTarget::Foreground,
            count: default_burst_count(),
            frame_skip: 0,
            interval_ms: 50,
            max_duration_ms: default_burst_max_ms(),
            only_changed: true,
            contact_sheet: false,
            contact_sheet_cols: 0,
            image_format: ImageFormat::Jpeg,
            jpeg_quality: default_jpeg_quality(),
            max_width: default_max_width(),
            capture_occluded_window: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurstFrame {
    pub index: usize,
    pub frame_seq: u64,
    pub offset_ms: u64,
    pub changed: bool,
    pub dirty_rects: Vec<Rect>,
    pub hash: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<EncodedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurstCaptureResult {
    pub capture_rect: Rect,
    pub capture_backend: String,
    pub requested_count: u32,
    pub captured_count: usize,
    pub skipped_frames: u32,
    pub elapsed_us: u64,
    pub frames: Vec<BurstFrame>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_sheet: Option<EncodedImage>,
}

/// Anti-stall and accuracy diagnostics attached to observations and steps.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Diagnostics {
    pub no_op_streak: u32,
    pub uia_timed_out: bool,
    pub auto_ocr_triggered: bool,
    pub target_window_hung: bool,
    pub target_window_elevated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncodedImage {
    pub format: ImageFormat,
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    /// Original screen-space rectangle represented by this image.
    pub source_rect: Rect,
    /// Scale factor applied from physical pixels to encoded image pixels (encoded / physical).
    pub scale_x: f32,
    pub scale_y: f32,
    pub byte_len: usize,
    pub base64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimingBreakdown {
    pub actions_us: u64,
    pub first_change_us: Option<u64>,
    pub settle_us: u64,
    pub capture_us: u64,
    pub uia_us: u64,
    pub ocr_us: u64,
    pub overlay_us: u64,
    pub encode_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiaNodeValue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    pub name: String,
    pub control_type: String,
    pub value: String,
    pub elapsed_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualControl {
    pub ref_id: String,
    pub kind: String,
    pub rect: Rect,
    pub center: Point,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObserveResult {
    pub timestamp_ms: u64,
    pub frame_seq: u64,
    pub frame_changed: bool,
    pub capture_backend: String,
    pub capture_rect: Rect,
    pub dirty_rects: Vec<Rect>,
    pub cursor: CursorState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_window: Option<WindowInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monitors: Option<Vec<MonitorInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows: Option<Vec<WindowInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ax_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introspect_backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ax_compact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ax_tree: Option<AxTreeSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocr: Option<OcrResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocr_diff_text: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub uia_values: Vec<UiaNodeValue>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub visual_controls: Vec<VisualControl>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub events: Vec<DesktopEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<EncodedImage>,
    pub diagnostics: Diagnostics,
    pub timing: TimingBreakdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

impl Default for MouseButton {
    fn default() -> Self {
        Self::Left
    }
}

/// Semantic element selector resolved live at action-execution time without needing an LLM round-trip.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ElementSelector {
    #[serde(default)]
    pub control_type: Option<String>,
    #[serde(default)]
    pub name_contains: Option<String>,
    #[serde(default)]
    pub name_exact: Option<String>,
    #[serde(default)]
    pub automation_id: Option<String>,
    #[serde(default)]
    pub value_contains: Option<String>,
    #[serde(default = "default_true")]
    pub enabled_only: bool,
    /// Optional 0-based index when multiple controls match.
    #[serde(default)]
    pub index: usize,
    /// Optional target window HWND (0 / None = current foreground window or process/title filter).
    #[serde(default)]
    pub hwnd: Option<u64>,
    /// Optional target process ID (allows background cross-process introspection without stealing focus!).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Optional target process executable substring (e.g. "EXCEL.EXE").
    #[serde(default)]
    pub process_name: Option<String>,
    /// Optional target window title substring (survives top-level HWND destruction and recreation!).
    #[serde(default)]
    pub window_title_contains: Option<String>,
    /// Optional pre-flight readiness wait (ms): polls locally at high frequency until a matching
    /// visible, enabled control appears (handles async enable transitions & recreated HWNDs!).
    #[serde(default)]
    pub wait_ready_ms: u64,
}

/// Target location for mouse or UIA actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ActionTarget {
    /// Element ref from a recent snapshot (e.g. "@e14").
    Ref(String),
    /// Window-client-relative coordinates re-resolved live via `ClientToScreen` (~1us) so moving
    /// or resized windows stay pixel-accurate mid-flight!
    WindowRelative { hwnd: u64, rx: i32, ry: i32 },
    /// Absolute physical screen coordinates.
    Point { x: i32, y: i32 },
    /// Live semantic selector resolved just-in-time before the action executes.
    Selector { selector: ElementSelector },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    Move {
        target: ActionTarget,
        #[serde(default)]
        duration_ms: u32,
    },
    /// Smoothly move onto `target` and dwell for `dwell_ms` so tooltips (`tooltips_class32`),
    /// hover cards, or hover-reveal controls materialize before observation.
    Hover {
        target: ActionTarget,
        #[serde(default = "default_hover_probe_ms")]
        dwell_ms: u64,
    },
    Click {
        target: ActionTarget,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_clicks")]
        clicks: u32,
        #[serde(default)]
        duration_ms: u32,
    },
    MouseDown {
        target: Option<ActionTarget>,
        #[serde(default)]
        button: MouseButton,
    },
    MouseUp {
        target: Option<ActionTarget>,
        #[serde(default)]
        button: MouseButton,
    },
    Drag {
        from: ActionTarget,
        to: ActionTarget,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_drag_ms")]
        duration_ms: u32,
        #[serde(default = "default_drag_steps")]
        steps: u32,
    },
    /// Multi-phase drag for dynamic mid-drag UI (such as 5-zone docking compasses that only spawn
    /// while holding a pane header over an editor group): presses `button` at `from`, drags to
    /// `hover_waypoint`, holds `hover_dwell_ms`, resolves `to` live while still holding `button`,
    /// glides onto `to`, and releases `button` (auto-releasing safely if any step fails).
    StagedDrag {
        from: ActionTarget,
        hover_waypoint: ActionTarget,
        to: ActionTarget,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_hover_dwell_ms")]
        hover_dwell_ms: u64,
        #[serde(default = "default_drag_ms")]
        duration_ms: u32,
        #[serde(default = "default_drag_steps")]
        steps: u32,
    },
    Scroll {
        target: Option<ActionTarget>,
        #[serde(default)]
        delta_x: i32,
        #[serde(default)]
        delta_y: i32,
    },
    /// Scroll a viewport in closed-loop ticks until `selector` is visible and unclipped on screen
    /// (automatically reversing direction if needed), optionally clicking the revealed element.
    ScrollUntilVisible {
        selector: ElementSelector,
        #[serde(default)]
        scroll_target: Option<ActionTarget>,
        #[serde(default = "default_scroll_delta_y")]
        delta_y: i32,
        #[serde(default = "default_max_scrolls")]
        max_scrolls: u32,
        #[serde(default = "default_scroll_settle_ms")]
        settle_ms: u64,
        #[serde(default)]
        click_when_visible: bool,
    },
    /// Closed-loop precision slider / trackbar setter using hardware mouse drag + arrow-key micro-steps.
    SetSlider {
        target: ActionTarget,
        target_value: i32,
        #[serde(default)]
        min_value: Option<i32>,
        #[serde(default)]
        max_value: Option<i32>,
        #[serde(default)]
        tolerance: i32,
    },
    TypeText {
        text: String,
        #[serde(default)]
        target: Option<ActionTarget>,
        #[serde(default)]
        clear_first: bool,
        /// Optional inter-character delay in ms (0 = single batched SendInput syscall).
        #[serde(default)]
        delay_ms: u32,
    },
    PressKey {
        /// Key or chord, e.g. "Enter", "Ctrl+Shift+P", "Alt+F4", "Win+R".
        keys: String,
        #[serde(default = "default_clicks")]
        repeat: u32,
    },
    KeyDown {
        key: String,
    },
    KeyUp {
        key: String,
    },
    /// Native UIA InvokePattern (zero cursor hijack).
    UiaInvoke {
        ref_id: String,
    },
    /// Native UIA ValuePattern::SetValue.
    UiaSetValue {
        ref_id: String,
        value: String,
    },
    /// Native UIA TogglePattern::Toggle.
    UiaToggle {
        ref_id: String,
    },
    /// Native UIA SelectionItemPattern::Select.
    UiaSelect {
        ref_id: String,
    },
    /// Native UIA ExpandCollapsePattern (expand = true/false).
    UiaExpand {
        ref_id: String,
        expand: bool,
    },
    /// Native UIA SetFocus.
    UiaFocus {
        ref_id: String,
    },
    /// Bring a window to foreground by HWND or title substring.
    FocusWindow {
        #[serde(default)]
        hwnd: Option<u64>,
        #[serde(default)]
        title: Option<String>,
    },
    /// Verify foreground window matches expected HWND, title substring, or PID before proceeding;
    /// optionally auto-refocuses instead of failing if `auto_refocus` is true.
    EnsureFocus {
        #[serde(default)]
        hwnd: Option<u64>,
        #[serde(default)]
        title_contains: Option<String>,
        #[serde(default)]
        pid: Option<u32>,
        #[serde(default = "default_true")]
        auto_refocus: bool,
    },
    /// Execute a tight interwoven keyboard stream (e.g. ["Tab", "Ctrl+A", "type:hello", "Enter"])
    /// with optional foreground-window validation before each step.
    KeyScript {
        steps: Vec<String>,
        #[serde(default)]
        verify_hwnd: Option<u64>,
        #[serde(default)]
        inter_step_ms: u64,
    },
    /// Find visible text via native Windows OCR and click its center (ideal for canvas/games/non-UIA apps).
    ClickOcrText {
        text: String,
        #[serde(default)]
        region: Option<Rect>,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_clicks")]
        clicks: u32,
    },
    /// Explicit wait predicate inside an action pipeline.
    WaitFor {
        condition: WaitCondition,
    },
    /// Explicit micro-pause (prefer WaitFor or smart settlement instead).
    Sleep {
        ms: u64,
    },
}

fn default_clicks() -> u32 {
    1
}
fn default_drag_ms() -> u32 {
    60
}
fn default_drag_steps() -> u32 {
    12
}
fn default_hover_dwell_ms() -> u64 {
    35
}
fn default_hover_probe_ms() -> u64 {
    160
}
fn default_scroll_delta_y() -> i32 {
    -3
}
fn default_max_scrolls() -> u32 {
    24
}
fn default_scroll_settle_ms() -> u64 {
    12
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettleOptions {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Max time to wait for the first visual or UIA reaction after an action.
    #[serde(default = "default_first_change_ms")]
    pub first_change_timeout_ms: u64,
    /// How long the visual frame must stay quiet after a change to count as settled.
    #[serde(default = "default_quiet_ms")]
    pub quiet_ms: u64,
    /// Hard upper bound on total settlement waiting time.
    #[serde(default = "default_max_wait_ms")]
    pub max_wait_ms: u64,
    /// Optional case-insensitive prompt/ready sentinels checked against newly appeared OCR lines;
    /// when any sentinel matches, settlement finishes immediately with 0ms trailing quiet wait.
    #[serde(default)]
    pub stop_on_ocr_contains: Vec<String>,
    /// Minimum milliseconds to wait before evaluating `stop_on_ocr_contains` (useful when a
    /// terminal echoes typed commands locally in <10ms before the remote response arrives).
    #[serde(default)]
    pub min_settle_ms: u64,
}

fn default_first_change_ms() -> u64 {
    180
}
fn default_quiet_ms() -> u64 {
    40
}
fn default_max_wait_ms() -> u64 {
    600
}

impl Default for SettleOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            first_change_timeout_ms: default_first_change_ms(),
            quiet_ms: default_quiet_ms(),
            max_wait_ms: default_max_wait_ms(),
            stop_on_ocr_contains: Vec::new(),
            min_settle_ms: 0,
        }
    }
}

/// Local sub-15ms reactive reflex executed automatically inside `watch` without an LLM round-trip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchReflexRule {
    pub name: String,
    /// Case-insensitive substrings; if any appears in newly rendered OCR lines (and no
    /// `exclude_contains` substring matches that same line), `actions` fire immediately.
    #[serde(default)]
    pub match_contains: Vec<String>,
    /// Optional case-insensitive exclusion substrings: a line matching any entry here will NOT
    /// trigger this rule (e.g. match `"error"` while excluding `"0 errors"`).
    #[serde(default)]
    pub exclude_contains: Vec<String>,
    #[serde(default)]
    pub actions: Vec<Action>,
    /// Wake caller right after executing the reflex (default true). Set to false for continuous
    /// maintenance reflexes (dismissing toasts, re-triggering periodic actions) that keep watching.
    #[serde(default = "default_true")]
    pub stop_after: bool,
    /// Minimum milliseconds between consecutive fires of this rule when `stop_after == false`.
    #[serde(default)]
    pub cooldown_ms: u64,
    /// Maximum number of times this rule may fire during one watch call (0 = unlimited when `stop_after == false`).
    #[serde(default)]
    pub max_triggers: u32,
    /// Optional stateful suppression triggers: if any case-insensitive substring appears in a
    /// newly observed line, this rule is suppressed for `suppress_ms` (or until `unsuppress_on_contains`
    /// matches when `suppress_ms == 0`).
    #[serde(default)]
    pub suppress_on_contains: Vec<String>,
    /// Duration in ms to suppress this rule after a `suppress_on_contains` match (`0` = indefinite
    /// until `unsuppress_on_contains` matches or the watch ends).
    #[serde(default)]
    pub suppress_ms: u64,
    /// Optional case-insensitive substrings that immediately clear any active suppression on this rule.
    #[serde(default)]
    pub unsuppress_on_contains: Vec<String>,
}

impl Default for WatchReflexRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            match_contains: Vec::new(),
            exclude_contains: Vec::new(),
            actions: Vec::new(),
            stop_after: true,
            cooldown_ms: 0,
            max_triggers: 0,
            suppress_on_contains: Vec::new(),
            suppress_ms: 0,
            unsuppress_on_contains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflexTriggerEvent {
    pub rule_name: String,
    pub matched_line: String,
    pub at_ms: u64,
    pub stopped: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub actions: Vec<ActionOutcome>,
}

/// Condition-gated local watcher request: optionally executes `initial_actions`, monitors
/// ROI pixel updates at <0.1ms DXGI idle cost, runs differential strip OCR only on dirty frames,
/// executes local reflex rules immediately, and wakes the agent once a target pattern appears.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchRequest {
    #[serde(default)]
    pub target: ObserveTarget,
    #[serde(default)]
    pub capture_occluded_window: bool,
    #[serde(default)]
    pub ocr_crop: Option<Rect>,
    #[serde(default)]
    pub ocr_crop_norm: Option<[f32; 4]>,
    /// Optional UIA `@eN` ref or case-insensitive node name substring to poll as the line stream
    /// via `ValuePattern` instead of pixel capture + OCR (zero-OCR, background-safe, sub-2ms).
    #[serde(default)]
    pub uia_value_source: Option<String>,
    #[serde(default)]
    pub initial_actions: Vec<Action>,
    /// Case-insensitive substrings against newly appeared OCR lines that wake the caller.
    #[serde(default)]
    pub wake_on_contains: Vec<String>,
    /// Case-insensitive substrings that ONLY wake on newly appeared lines arriving *after*
    /// `initial_actions` complete (never on pre-action inter-turn backlog when `initial_actions`
    /// is non-empty). Inter-turn backlog is still returned in `accumulated_diff_lines` and
    /// `wake_on_contains` still wakes on it.
    #[serde(default)]
    pub post_wake_on_contains: Vec<String>,
    /// Case-insensitive substrings that wake immediately on match #1 (ignoring `post_wake_count`),
    /// evaluated only on post-action lines when `initial_actions` is non-empty (or on inter-turn
    /// backlog when `initial_actions` is empty). Ideal for post-action error or interrupt lines.
    #[serde(default)]
    pub post_wake_urgent_on_contains: Vec<String>,
    /// Number of post-action line matches required for `post_wake_on_contains` to wake
    /// (default 1; 0 is treated as 1). Urgent `wake_on_contains` and
    /// `post_wake_urgent_on_contains` always wake on match #1.
    #[serde(default = "default_watch_post_wake_count")]
    pub post_wake_count: u32,
    /// When true, if inter-turn backlog already matches a `wake_on_contains` pattern before
    /// `initial_actions` run, return immediately without executing `initial_actions` (prevents
    /// firing stale queued commands after an urgent event arrived between turns).
    #[serde(default)]
    pub skip_actions_on_backlog_wake: bool,
    /// When true, lines containing the submitted text of `initial_actions` (e.g., terminal echo
    /// lines like `Prompt> cmd`) are excluded when counting `post_wake_on_contains` matches so
    /// `post_wake_count` matches actual responses 1-to-1.
    #[serde(default)]
    pub post_wake_ignore_echo: bool,
    /// Highest-priority local reflex rules (e.g., emergency flee/cancel) evaluated before `wake_on_contains`.
    #[serde(default)]
    pub reflex_rules: Vec<WatchReflexRule>,
    /// Hard wall-clock timeout in milliseconds (default 12000, max 300000).
    #[serde(default = "default_watch_max_wait_ms")]
    pub max_wait_ms: u64,
    /// DXGI / occluded poll cadence in milliseconds (default 25).
    #[serde(default = "default_watch_poll_ms")]
    pub poll_interval_ms: u64,
    /// Minimum milliseconds after `initial_actions` before evaluating wake triggers (skips local echo).
    #[serde(default)]
    pub min_wait_ms: u64,
    /// Small trailing coalesce window after a wake match to capture immediate companion lines (default 45ms).
    #[serde(default = "default_watch_post_match_ms")]
    pub post_match_ms: u64,
    /// Optional inactivity guard in ms: once `min_wait_ms` has elapsed, if this many ms pass with
    /// zero new OCR lines appearing, return early with `idle_timed_out = true` instead of waiting
    /// until `max_wait_ms`.
    #[serde(default)]
    pub idle_wake_ms: Option<u64>,
    /// When true, snapshots the current ROI as a fresh baseline right before `initial_actions`
    /// instead of evaluating lines that arrived since the previous turn, and enforces `min_wait_ms`
    /// strictly even when `initial_actions` is empty.
    #[serde(default)]
    pub reset_baseline: bool,
}

fn default_watch_max_wait_ms() -> u64 {
    12_000
}
fn default_watch_poll_ms() -> u64 {
    25
}
fn default_watch_post_match_ms() -> u64 {
    45
}

fn default_watch_post_wake_count() -> u32 {
    1
}

impl Default for WatchRequest {
    fn default() -> Self {
        Self {
            target: ObserveTarget::Foreground,
            capture_occluded_window: false,
            ocr_crop: None,
            ocr_crop_norm: None,
            uia_value_source: None,
            initial_actions: Vec::new(),
            wake_on_contains: Vec::new(),
            post_wake_on_contains: Vec::new(),
            post_wake_urgent_on_contains: Vec::new(),
            post_wake_count: default_watch_post_wake_count(),
            skip_actions_on_backlog_wake: false,
            post_wake_ignore_echo: false,
            reflex_rules: Vec::new(),
            max_wait_ms: default_watch_max_wait_ms(),
            poll_interval_ms: default_watch_poll_ms(),
            min_wait_ms: 0,
            post_match_ms: default_watch_post_match_ms(),
            idle_wake_ms: None,
            reset_baseline: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchResult {
    pub matched: bool,
    #[serde(default)]
    pub idle_timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reflex_triggered: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub initial_actions: Vec<ActionOutcome>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reflex_actions: Vec<ActionOutcome>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reflex_history: Vec<ReflexTriggerEvent>,
    pub elapsed_us: u64,
    pub actions_us: u64,
    pub total_cap_us: u64,
    pub total_ocr_us: u64,
    pub ocr_runs: u32,
    pub frames_polled: u32,
    pub accumulated_diff_lines: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ocr_fast_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WaitCondition {
    VisualChange {
        #[serde(default)]
        region: Option<Rect>,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    VisualSettle {
        #[serde(default)]
        region: Option<Rect>,
        #[serde(default = "default_quiet_ms")]
        quiet_ms: u64,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    UiaElement {
        #[serde(default)]
        name_contains: Option<String>,
        #[serde(default)]
        automation_id: Option<String>,
        #[serde(default)]
        control_type: Option<String>,
        #[serde(default)]
        disappear: bool,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    Window {
        #[serde(default)]
        title_contains: Option<String>,
        #[serde(default)]
        process_name: Option<String>,
        #[serde(default)]
        foreground: bool,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    OcrText {
        text_contains: String,
        #[serde(default)]
        region: Option<Rect>,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    /// Wait until a window's UI thread responds to `WM_NULL` (detects exact moment a frozen/janky app unfreezes!).
    WindowResponsive {
        hwnd: u64,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    PixelColor {
        x: i32,
        y: i32,
        r: u8,
        g: u8,
        b: u8,
        #[serde(default = "default_tolerance")]
        tolerance: u8,
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
}

fn default_wait_timeout() -> u64 {
    2000
}
fn default_tolerance() -> u8 {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitResult {
    pub satisfied: bool,
    pub elapsed_us: u64,
    pub details: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rect: Option<Rect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub index: usize,
    pub action: String,
    pub ok: bool,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_point: Option<Point>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRequest {
    pub actions: Vec<Action>,
    #[serde(default)]
    pub settle: SettleOptions,
    #[serde(default)]
    pub observe: ObserveOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepResult {
    pub actions: Vec<ActionOutcome>,
    pub settled: bool,
    pub observed_change: bool,
    pub state_changed: bool,
    pub observation: ObserveResult,
}

/// Multi-window / multi-process workspace observation options for cross-application causal debugging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceObserveOptions {
    #[serde(default)]
    pub pids: Vec<u32>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub title_patterns: Vec<String>,
    /// When true (default), restricts to windows authorized by active `GuardrailsConfig` if explicit rules exist.
    #[serde(default = "default_true")]
    pub authorized_only: bool,
    #[serde(default)]
    pub ax_format: AxFormat,
    #[serde(default)]
    pub introspect_mode: IntrospectMode,
    #[serde(default = "default_uia_max_nodes")]
    pub max_nodes_per_window: u32,
    #[serde(default)]
    pub include_offscreen: bool,
    /// Capture each workspace window and pack into a single multi-process visual contact sheet.
    #[serde(default)]
    pub include_contact_sheet: bool,
    /// Run lightweight visual-vs-geometry anomaly checks (blank/dead renderers + orphaned overlays).
    #[serde(default)]
    pub include_visual_audit: bool,
    /// Include ~3us OS process forensics (GDI/USER handle leaks, CPU% spin-hang vs deadlock, crash exit codes).
    #[serde(default = "default_true")]
    pub include_forensics: bool,
    /// Omit verbose `(no AX tree changes)` bodies for unchanged windows in `diff`/`digest` mode to cut LLM tokens.
    #[serde(default = "default_true")]
    pub compact_unchanged: bool,
    #[serde(default = "default_max_width")]
    pub max_width: u32,
    #[serde(default = "default_true")]
    pub include_events: bool,
}

impl Default for WorkspaceObserveOptions {
    fn default() -> Self {
        Self {
            pids: Vec::new(),
            process_names: Vec::new(),
            title_patterns: Vec::new(),
            authorized_only: true,
            ax_format: AxFormat::Compact,
            introspect_mode: IntrospectMode::Auto,
            max_nodes_per_window: 180,
            include_offscreen: false,
            include_contact_sheet: false,
            include_visual_audit: false,
            include_forensics: true,
            compact_unchanged: true,
            max_width: 1440,
            include_events: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTelemetry {
    pub pid: u32,
    pub process_name: String,
    pub alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    pub status: String,
    pub cpu_percent: f32,
    pub working_set_kb: u64,
    pub gdi_handles: u32,
    pub user_handles: u32,
    pub gdi_delta: i32,
    pub user_delta: i32,
    pub gdi_baseline_delta: i32,
    pub user_baseline_delta: i32,
    pub child_pid_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hang_classification: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualAnomaly {
    pub kind: String,
    pub severity: String,
    pub hwnd: u64,
    pub pid: u32,
    pub rect: Rect,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightRecorderOptions {
    #[serde(default = "default_flight_frames")]
    pub max_frames: usize,
    #[serde(default = "default_flight_interval_ms")]
    pub interval_ms: u64,
    #[serde(default = "default_flight_width")]
    pub max_width: u32,
    #[serde(default = "default_flight_quality")]
    pub jpeg_quality: u8,
    #[serde(default)]
    pub region: Option<Rect>,
}

fn default_flight_frames() -> usize {
    24
}
fn default_flight_interval_ms() -> u64 {
    120
}
fn default_flight_width() -> u32 {
    800
}
fn default_flight_quality() -> u8 {
    72
}

impl Default for FlightRecorderOptions {
    fn default() -> Self {
        Self {
            max_frames: default_flight_frames(),
            interval_ms: default_flight_interval_ms(),
            max_width: default_flight_width(),
            jpeg_quality: default_flight_quality(),
            region: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightRecorderStatus {
    pub running: bool,
    pub buffered_frames: usize,
    pub max_frames: usize,
    pub total_captured: u64,
    pub dropped_frames: u64,
    pub span_ms: u64,
    pub interval_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightFrameMeta {
    pub index: u64,
    pub timestamp_ms: u64,
    pub frame_seq: u64,
    pub trigger: String,
    pub foreground_window: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub recent_events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightRecorderDump {
    pub status: FlightRecorderStatus,
    pub frames: Vec<FlightFrameMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_sheet: Option<EncodedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceWindowEntry {
    pub window: WindowInfo,
    pub changed: bool,
    pub is_new: bool,
    pub introspect_backend: String,
    pub ax_text: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub delta_highlights: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceObserveResult {
    pub timestamp_ms: u64,
    pub process_count: usize,
    pub window_count: usize,
    pub any_changed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub new_windows: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub closed_windows: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub causal_summary: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub process_telemetry: Vec<ProcessTelemetry>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub visual_anomalies: Vec<VisualAnomaly>,
    pub windows: Vec<WorkspaceWindowEntry>,
    pub cursor: CursorState,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub events: Vec<DesktopEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_sheet: Option<EncodedImage>,
    pub diagnostics: Diagnostics,
    pub elapsed_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceStepRequest {
    pub actions: Vec<Action>,
    #[serde(default)]
    pub settle: SettleOptions,
    #[serde(default)]
    pub workspace: WorkspaceObserveOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceStepResult {
    pub actions: Vec<ActionOutcome>,
    pub settled: bool,
    pub workspace_changed: bool,
    pub observation: WorkspaceObserveResult,
}

fn default_ws_watch_poll_ms() -> u64 {
    40
}

/// Multi-process causal watcher request: monitors all matching / authorized processes & windows
/// simultaneously for modal dialogs, new/closed windows, title changes, UI message-pump deadlocks,
/// or process crashes, optionally stamping the Flight Recorder and returning a full workspace diff.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceWatchRequest {
    #[serde(default)]
    pub pids: Vec<u32>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub title_patterns: Vec<String>,
    #[serde(default = "default_true")]
    pub authorized_only: bool,
    #[serde(default)]
    pub initial_actions: Vec<Action>,
    #[serde(default = "default_true")]
    pub wake_on_new_window: bool,
    #[serde(default = "default_true")]
    pub wake_on_window_close: bool,
    #[serde(default = "default_true")]
    pub wake_on_hang: bool,
    #[serde(default = "default_true")]
    pub wake_on_process_exit: bool,
    #[serde(default)]
    pub wake_on_title_contains: Vec<String>,
    #[serde(default = "default_true")]
    pub bookmark_flight_recorder: bool,
    #[serde(default = "default_true")]
    pub observe_on_wake: bool,
    #[serde(default = "default_watch_max_wait_ms")]
    pub max_wait_ms: u64,
    #[serde(default = "default_ws_watch_poll_ms")]
    pub poll_interval_ms: u64,
    #[serde(default)]
    pub idle_wake_ms: Option<u64>,
}

impl Default for WorkspaceWatchRequest {
    fn default() -> Self {
        Self {
            pids: Vec::new(),
            process_names: Vec::new(),
            title_patterns: Vec::new(),
            authorized_only: true,
            initial_actions: Vec::new(),
            wake_on_new_window: true,
            wake_on_window_close: true,
            wake_on_hang: true,
            wake_on_process_exit: true,
            wake_on_title_contains: Vec::new(),
            bookmark_flight_recorder: true,
            observe_on_wake: true,
            max_wait_ms: default_watch_max_wait_ms(),
            poll_interval_ms: default_ws_watch_poll_ms(),
            idle_wake_ms: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceWatchEvent {
    WindowOpened {
        hwnd: u64,
        pid: u32,
        process_name: String,
        title: String,
        rect: Rect,
    },
    WindowClosed {
        hwnd: u64,
        pid: u32,
        process_name: String,
        title: String,
    },
    TitleChanged {
        hwnd: u64,
        pid: u32,
        old_title: String,
        new_title: String,
    },
    WindowHung {
        hwnd: u64,
        pid: u32,
        process_name: String,
        title: String,
    },
    ProcessExited {
        pid: u32,
        process_name: String,
        status: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceWatchResult {
    pub matched: bool,
    #[serde(default)]
    pub idle_timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_reason: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub initial_actions: Vec<ActionOutcome>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub events: Vec<WorkspaceWatchEvent>,
    pub elapsed_us: u64,
    pub actions_us: u64,
    pub polls: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation: Option<WorkspaceObserveResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailsConfig {
    /// Strict authorization mode: when true, NO mouse, keyboard, or UIA mutation is permitted
    /// unless the live target/foreground window matches `authorized_hwnds`, `authorized_pids`,
    /// `authorized_title_patterns`, `allowed_hwnd`, or `allowed_pid`.
    #[serde(default)]
    pub require_authorization: bool,
    /// Allowlist of authorized window HWNDs (root window or dialog).
    #[serde(default)]
    pub authorized_hwnds: Vec<u64>,
    /// Allowlist of authorized process IDs (automatically covers child modals of that process).
    #[serde(default)]
    pub authorized_pids: Vec<u32>,
    /// When true (default), descendant child processes spawned by an authorized PID (such as
    /// `msedgewebview2.exe` renderers and `xlide-engine.exe` analyzers under `EXCEL.EXE`) inherit
    /// authorization automatically.
    #[serde(default = "default_true")]
    pub include_child_processes: bool,
    /// Allowlist of authorized window title substrings (case-insensitive).
    #[serde(default)]
    pub authorized_title_patterns: Vec<String>,
    /// Restrict pointer/click actions to this screen rectangle.
    #[serde(default)]
    pub allowed_rect: Option<Rect>,
    /// Shorthand single authorized window HWND.
    #[serde(default)]
    pub allowed_hwnd: Option<u64>,
    /// Shorthand single authorized process ID.
    #[serde(default)]
    pub allowed_pid: Option<u32>,
    /// If true, validate and report actions without calling SendInput/UIA mutation.
    #[serde(default)]
    pub dry_run: bool,
    /// If true, snap mouse cursor back to its pre-action position after clicks.
    #[serde(default)]
    pub restore_cursor: bool,
    /// Human coexistence safety: if true, aborts ongoing actions/scripts immediately if the human
    /// physically moves the mouse more than `user_move_threshold_px` away from where Cubit placed it.
    #[serde(default)]
    pub abort_on_user_mouse_move: bool,
    /// Pixel displacement threshold to classify as human mouse takeover (default 50px).
    #[serde(default = "default_takeover_px")]
    pub user_move_threshold_px: i32,
    /// If true, automatically re-raises an authorized target window if another window occludes
    /// the target point (never activates/clicks unauthorized windows).
    #[serde(default)]
    pub auto_unocclude: bool,
    /// If true, blocks OS shell-escape keyboard chords (`Win+*`, `Ctrl+Esc`, `Ctrl+Shift+Esc`,
    /// `Alt+Tab`, `Alt+Esc`, `Alt+F4`, `Alt+Space`) even when an authorized window has focus.
    #[serde(default)]
    pub block_os_shortcuts: bool,
    /// If true, restricts read-only observation (`observe`, `watch`, `ocr`, `capture_burst`,
    /// `pixel_probe`, `inspect_*`, `list_windows`, `events`) strictly to authorized windows/PIDs.
    #[serde(default)]
    pub restrict_observe_to_authorized: bool,
    /// One-way latch: when true, guardrails are permanently immutable for the daemon's lifetime
    /// (any `set_guardrails` RPC/CLI attempt is rejected until the daemon is restarted).
    #[serde(default)]
    pub locked: bool,
    /// Whether the emergency kill switch is currently tripped.
    #[serde(default)]
    pub kill_switch_tripped: bool,
}

impl Default for GuardrailsConfig {
    fn default() -> Self {
        Self {
            require_authorization: false,
            authorized_hwnds: Vec::new(),
            authorized_pids: Vec::new(),
            include_child_processes: true,
            authorized_title_patterns: Vec::new(),
            allowed_rect: None,
            allowed_hwnd: None,
            allowed_pid: None,
            dry_run: false,
            restore_cursor: false,
            abort_on_user_mouse_move: false,
            user_move_threshold_px: default_takeover_px(),
            auto_unocclude: false,
            block_os_shortcuts: false,
            restrict_observe_to_authorized: false,
            locked: false,
            kill_switch_tripped: false,
        }
    }
}

fn default_takeover_px() -> i32 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PixelProbeResult {
    pub x: i32,
    pub y: i32,
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub hex: String,
    pub frame_seq: u64,
    pub elapsed_us: u64,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn elapsed_us(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

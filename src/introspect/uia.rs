use crate::types::{AxNode, AxTreeSnapshot, Point, Rect, UiaNodeValue, elapsed_us};
use anyhow::{Result, anyhow};
use crossbeam_channel::{Receiver, Sender, bounded};
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use windows::Win32::Foundation::{HWND, POINT};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, CUIAutomation8, ExpandCollapseState_Collapsed, ExpandCollapseState_Expanded,
    ExpandCollapseState_LeafNode, ExpandCollapseState_PartiallyExpanded, IUIAutomation,
    IUIAutomation2, IUIAutomationCacheRequest, IUIAutomationElement,
    IUIAutomationExpandCollapsePattern, IUIAutomationInvokePattern,
    IUIAutomationPropertyChangedEventHandler, IUIAutomationPropertyChangedEventHandler_Impl,
    IUIAutomationScrollItemPattern, IUIAutomationSelectionItemPattern,
    IUIAutomationTogglePattern, IUIAutomationValuePattern, ToggleState_Indeterminate,
    ToggleState_Off, ToggleState_On, TreeScope, TreeScope_Children, TreeScope_Element,
    TreeScope_Subtree, UIA_AutomationIdPropertyId, UIA_BoundingRectanglePropertyId,
    UIA_ButtonControlTypeId, UIA_CalendarControlTypeId, UIA_CheckBoxControlTypeId,
    UIA_ClassNamePropertyId, UIA_ComboBoxControlTypeId, UIA_ControlTypePropertyId,
    UIA_CustomControlTypeId, UIA_DataGridControlTypeId, UIA_DataItemControlTypeId,
    UIA_DocumentControlTypeId, UIA_EditControlTypeId,
    UIA_ExpandCollapseExpandCollapseStatePropertyId, UIA_ExpandCollapsePatternId,
    UIA_GroupControlTypeId, UIA_HasKeyboardFocusPropertyId, UIA_HeaderControlTypeId,
    UIA_HeaderItemControlTypeId, UIA_HyperlinkControlTypeId, UIA_ImageControlTypeId,
    UIA_InvokePatternId, UIA_IsEnabledPropertyId,
    UIA_IsExpandCollapsePatternAvailablePropertyId, UIA_IsInvokePatternAvailablePropertyId,
    UIA_IsKeyboardFocusablePropertyId, UIA_IsOffscreenPropertyId,
    UIA_IsScrollPatternAvailablePropertyId, UIA_IsSelectionItemPatternAvailablePropertyId,
    UIA_IsTogglePatternAvailablePropertyId, UIA_IsValuePatternAvailablePropertyId,
    UIA_ListControlTypeId, UIA_ListItemControlTypeId, UIA_MenuBarControlTypeId,
    UIA_MenuControlTypeId, UIA_MenuItemControlTypeId, UIA_NamePropertyId,
    UIA_NativeWindowHandlePropertyId, UIA_PROPERTY_ID, UIA_PaneControlTypeId,
    UIA_ProcessIdPropertyId, UIA_ProgressBarControlTypeId, UIA_RadioButtonControlTypeId,
    UIA_ScrollBarControlTypeId, UIA_ScrollItemPatternId, UIA_SelectionItemIsSelectedPropertyId,
    UIA_SelectionItemPatternId, UIA_SeparatorControlTypeId, UIA_SliderControlTypeId,
    UIA_SpinnerControlTypeId, UIA_SplitButtonControlTypeId, UIA_StatusBarControlTypeId,
    UIA_TabControlTypeId, UIA_TabItemControlTypeId, UIA_TableControlTypeId,
    UIA_TextControlTypeId, UIA_ThumbControlTypeId, UIA_TitleBarControlTypeId,
    UIA_TogglePatternId, UIA_ToggleToggleStatePropertyId, UIA_ToolBarControlTypeId,
    UIA_ToolTipControlTypeId, UIA_TreeControlTypeId, UIA_TreeItemControlTypeId,
    UIA_ValuePatternId, UIA_ValueValuePropertyId, UIA_WindowControlTypeId,
};
use windows::core::{BSTR, Interface, VARIANT, implement};

#[derive(Debug, Clone)]
pub struct UiaQueryOptions {
    pub root_hwnd: u64,
    pub max_depth: u32,
    pub max_nodes: u32,
    pub budget_ms: u64,
    pub include_offscreen: bool,
    pub start_ref_index: usize,
    pub merge_generation: bool,
}

#[derive(Debug, Clone)]
pub enum UiaPatternAction {
    Invoke { ref_id: String },
    SetValue { ref_id: String, value: String },
    SetValueByName {
        root_hwnd: u64,
        name_contains: String,
        value: String,
    },
    Toggle { ref_id: String },
    Select { ref_id: String },
    Expand { ref_id: String, expand: bool },
    Focus { ref_id: String },
    ScrollIntoView { ref_id: String },
}

#[derive(Debug, Clone)]
pub struct ResolvedElement {
    pub ref_id: String,
    pub rect: Rect,
    pub center: Point,
    pub is_enabled: bool,
    pub is_offscreen: bool,
    pub hwnd: u64,
    pub name: String,
    pub control_type: String,
}

#[derive(Debug, Clone)]
pub struct ElementInspection {
    pub node: AxNode,
    pub parent_chain: Vec<String>,
    pub children: Vec<AxNode>,
    pub elapsed_us: u64,
}

enum UiaCommand {
    Snapshot {
        opts: UiaQueryOptions,
        reply: Sender<Result<AxTreeSnapshot>>,
    },
    ResolveRef {
        ref_id: String,
        reply: Sender<Result<ResolvedElement>>,
    },
    PatternAction {
        action: UiaPatternAction,
        reply: Sender<Result<String>>,
    },
    InspectPoint {
        pt: Point,
        reply: Sender<Result<ElementInspection>>,
    },
    InspectRef {
        ref_id: String,
        reply: Sender<Result<ElementInspection>>,
    },
    FindElement {
        root_hwnd: u64,
        name_contains: Option<String>,
        automation_id: Option<String>,
        control_type: Option<String>,
        reply: Sender<Result<Option<AxNode>>>,
    },
    ReadValue {
        ref_id: Option<String>,
        root_hwnd: u64,
        name_contains: Option<String>,
        reply: Sender<Result<UiaNodeValue>>,
    },
    SubscribeValueChanged {
        ref_id: Option<String>,
        root_hwnd: u64,
        name_contains: Option<String>,
        notify_tx: Sender<()>,
        reply: Sender<Result<u64>>,
    },
    UnsubscribeValueChanged {
        sub_id: u64,
    },
}

#[implement(IUIAutomationPropertyChangedEventHandler)]
struct ValueChangedHandler {
    notify_tx: Sender<()>,
}

impl IUIAutomationPropertyChangedEventHandler_Impl for ValueChangedHandler_Impl {
    fn HandlePropertyChangedEvent(
        &self,
        _sender: Option<&IUIAutomationElement>,
        propertyid: UIA_PROPERTY_ID,
        _newvalue: &VARIANT,
    ) -> windows::core::Result<()> {
        if propertyid == UIA_ValueValuePropertyId {
            let _ = self.notify_tx.try_send(());
        }
        Ok(())
    }
}

/// RAII subscription to `UIA_ValueValuePropertyId` change events on a single UIA element.
/// Automatically unregisters the COM event handler when dropped.
pub struct UiaValueSubscription {
    tx: Sender<UiaCommand>,
    sub_id: u64,
    rx: Receiver<()>,
}

impl UiaValueSubscription {
    /// Blocks until a `UIA_ValueValuePropertyId` event arrives or `timeout` elapses.
    /// Returns `true` if woken by an event, `false` on timeout.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        if timeout.is_zero() {
            let mut got = false;
            while self.rx.try_recv().is_ok() {
                got = true;
            }
            return got;
        }
        match self.rx.recv_timeout(timeout) {
            Ok(()) => {
                while self.rx.try_recv().is_ok() {}
                true
            }
            Err(_) => false,
        }
    }
}

impl Drop for UiaValueSubscription {
    fn drop(&mut self) {
        let _ = self
            .tx
            .try_send(UiaCommand::UnsubscribeValueChanged { sub_id: self.sub_id });
    }
}

struct CachedRef {
    element: IUIAutomationElement,
    node: AxNode,
    value_pattern: Option<IUIAutomationValuePattern>,
    invoke_pattern: Option<IUIAutomationInvokePattern>,
}

/// Persistent dedicated MTA COM worker for ultra-fast, stall-proof UI Automation.
pub struct UiaClient {
    tx: Sender<UiaCommand>,
    /// Lock-free-friendly mirror of cached `@eN -> hwnd` so guardrail authorization checks
    /// never incur cross-process COM RPCs before `UiaSetValue` / `UiaInvoke`.
    ref_hwnd_cache: Arc<RwLock<HashMap<String, u64>>>,
}

impl UiaClient {
    pub fn new() -> Self {
        let (tx, rx) = bounded::<UiaCommand>(64);
        let ref_hwnd_cache = Arc::new(RwLock::new(HashMap::new()));
        let worker_cache = Arc::clone(&ref_hwnd_cache);
        thread::Builder::new()
            .name("cubit-uia-mta".into())
            .spawn(move || uia_worker_main(rx, worker_cache))
            .expect("failed to spawn cubit-uia-mta thread");
        Self { tx, ref_hwnd_cache }
    }

    /// Sub-microsecond in-RAM lookup of a cached UIA ref's owning HWND (zero COM roundtrips).
    pub fn lookup_ref_hwnd_cached(&self, ref_id: &str) -> Option<u64> {
        let normalized = if ref_id.starts_with("@e") {
            ref_id.to_string()
        } else {
            format!("@e{}", ref_id.trim_start_matches('e'))
        };
        self.ref_hwnd_cache.read().get(&normalized).copied()
    }

    /// Captures a cached UIA tree snapshot with hard wall-clock watchdog timeout so a hung
    /// target application can NEVER freeze the caller.
    pub fn snapshot(&self, opts: UiaQueryOptions, hard_timeout_ms: u64) -> Result<AxTreeSnapshot> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::Snapshot { opts, reply: rtx })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(hard_timeout_ms.max(100)))
            .map_err(|_| anyhow!("UIA snapshot exceeded hard timeout ({hard_timeout_ms}ms)"))?
    }

    pub fn resolve_ref(&self, ref_id: &str, timeout_ms: u64) -> Result<ResolvedElement> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::ResolveRef {
                ref_id: ref_id.to_string(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(timeout_ms.max(100)))
            .map_err(|_| anyhow!("UIA resolve_ref timed out"))?
    }

    pub fn execute_pattern(&self, action: UiaPatternAction, timeout_ms: u64) -> Result<String> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::PatternAction { action, reply: rtx })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(timeout_ms.max(150)))
            .map_err(|_| anyhow!("UIA pattern action timed out"))?
    }

    pub fn inspect_point(&self, pt: Point, timeout_ms: u64) -> Result<ElementInspection> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::InspectPoint { pt, reply: rtx })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(timeout_ms.max(150)))
            .map_err(|_| anyhow!("UIA inspect_point timed out"))?
    }

    pub fn inspect_ref(&self, ref_id: &str, timeout_ms: u64) -> Result<ElementInspection> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::InspectRef {
                ref_id: ref_id.to_string(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(timeout_ms.max(150)))
            .map_err(|_| anyhow!("UIA inspect_ref timed out"))?
    }

    pub fn find_element(
        &self,
        root_hwnd: u64,
        name_contains: Option<String>,
        automation_id: Option<String>,
        control_type: Option<String>,
        timeout_ms: u64,
    ) -> Result<Option<AxNode>> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::FindElement {
                root_hwnd,
                name_contains,
                automation_id,
                control_type,
                reply: rtx,
            })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(timeout_ms.max(150)))
            .map_err(|_| anyhow!("UIA find_element timed out"))?
    }

    /// Reads the full, untruncated `ValuePattern` string (preserving newlines) from either a
    /// cached `@eN` ref or a node matching `name_contains` under `root_hwnd`.
    pub fn read_value(
        &self,
        ref_id: Option<String>,
        root_hwnd: u64,
        name_contains: Option<String>,
        timeout_ms: u64,
    ) -> Result<UiaNodeValue> {
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::ReadValue {
                ref_id,
                root_hwnd,
                name_contains,
                reply: rtx,
            })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        rrx.recv_timeout(Duration::from_millis(timeout_ms.max(150)))
            .map_err(|_| anyhow!("UIA read_value timed out"))?
    }

    /// Subscribes to event-driven `UIA_ValueValuePropertyId` notifications on a single UIA
    /// `ValuePattern` element (resolved by `@eN` ref or `name_contains` under `root_hwnd`).
    pub fn subscribe_value_changed(
        &self,
        ref_id: Option<String>,
        root_hwnd: u64,
        name_contains: Option<String>,
        timeout_ms: u64,
    ) -> Result<UiaValueSubscription> {
        let (notify_tx, notify_rx) = bounded::<()>(1);
        let (rtx, rrx) = bounded(1);
        self.tx
            .send(UiaCommand::SubscribeValueChanged {
                ref_id,
                root_hwnd,
                name_contains,
                notify_tx,
                reply: rtx,
            })
            .map_err(|_| anyhow!("UIA worker disconnected"))?;
        let sub_id = rrx
            .recv_timeout(Duration::from_millis(timeout_ms.max(150)))
            .map_err(|_| anyhow!("UIA subscribe_value_changed timed out"))??;
        Ok(UiaValueSubscription {
            tx: self.tx.clone(),
            sub_id,
            rx: notify_rx,
        })
    }
}

fn uia_worker_main(rx: Receiver<UiaCommand>, ref_hwnd_cache: Arc<RwLock<HashMap<String, u64>>>) {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }

    let state = match UiaWorkerState::new(ref_hwnd_cache) {
        Ok(s) => Some(s),
        Err(e) => {
            warn!("Failed to initialize IUIAutomation on MTA worker: {e}");
            None
        }
    };

    let mut state = state;
    while let Ok(cmd) = rx.recv() {
        match state.as_mut() {
            None => match cmd {
                UiaCommand::Snapshot { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::ResolveRef { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::PatternAction { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::InspectPoint { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::InspectRef { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::FindElement { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::ReadValue { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::SubscribeValueChanged { reply, .. } => {
                    let _ = reply.send(Err(anyhow!("IUIAutomation unavailable")));
                }
                UiaCommand::UnsubscribeValueChanged { .. } => {}
            },
            Some(st) => match cmd {
                UiaCommand::Snapshot { opts, reply } => {
                    let _ = reply.send(st.snapshot(&opts));
                }
                UiaCommand::ResolveRef { ref_id, reply } => {
                    let _ = reply.send(st.resolve_ref(&ref_id));
                }
                UiaCommand::PatternAction { action, reply } => {
                    let _ = reply.send(st.execute_pattern(&action));
                }
                UiaCommand::InspectPoint { pt, reply } => {
                    let _ = reply.send(st.inspect_point(pt));
                }
                UiaCommand::InspectRef { ref_id, reply } => {
                    let _ = reply.send(st.inspect_ref(&ref_id));
                }
                UiaCommand::FindElement {
                    root_hwnd,
                    name_contains,
                    automation_id,
                    control_type,
                    reply,
                } => {
                    let _ = reply.send(st.find_element(
                        root_hwnd,
                        name_contains.as_deref(),
                        automation_id.as_deref(),
                        control_type.as_deref(),
                    ));
                }
                UiaCommand::ReadValue {
                    ref_id,
                    root_hwnd,
                    name_contains,
                    reply,
                } => {
                    let _ = reply.send(st.read_value(
                        ref_id.as_deref(),
                        root_hwnd,
                        name_contains.as_deref(),
                    ));
                }
                UiaCommand::SubscribeValueChanged {
                    ref_id,
                    root_hwnd,
                    name_contains,
                    notify_tx,
                    reply,
                } => {
                    let _ = reply.send(st.subscribe_value_changed(
                        ref_id.as_deref(),
                        root_hwnd,
                        name_contains.as_deref(),
                        notify_tx,
                    ));
                }
                UiaCommand::UnsubscribeValueChanged { sub_id } => {
                    st.unsubscribe_value_changed(sub_id);
                }
            },
        }
    }

    if let Some(mut st) = state {
        st.unsubscribe_all_value_changed();
    }
    unsafe {
        CoUninitialize();
    }
}

struct HwndPerfHint {
    last_visited: usize,
    last_us: u64,
}

struct UiaWorkerState {
    uia: IUIAutomation,
    cache_req_subtree: IUIAutomationCacheRequest,
    cache_req_tree: IUIAutomationCacheRequest,
    cache_req_elem: IUIAutomationCacheRequest,
    generation: AtomicU64,
    /// Keeps the last 3 snapshot generations of `@eN -> IUIAutomationElement` so rapid loops
    /// never suffer premature ref invalidation.
    generations: VecDeque<(u64, HashMap<String, CachedRef>)>,
    /// Per-HWND adaptive cost tracker to choose between Single-RPC `TreeScope_Subtree`
    /// and budgeted BFS `TreeScope_Children`.
    perf_hints: HashMap<u64, HwndPerfHint>,
    ref_hwnd_cache: Arc<RwLock<HashMap<String, u64>>>,
    next_sub_id: u64,
    value_subs: HashMap<u64, (IUIAutomationElement, IUIAutomationPropertyChangedEventHandler)>,
}

impl UiaWorkerState {
    fn new(ref_hwnd_cache: Arc<RwLock<HashMap<String, u64>>>) -> Result<Self> {
        // Prefer CUIAutomation8 (supports IUIAutomation2 transaction timeouts to prevent stalls!).
        let uia: IUIAutomation = unsafe {
            CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER)
                .or_else(|_| CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER))
                .map_err(|e| anyhow!("CoCreateInstance(CUIAutomation8/CUIAutomation) failed: {e}"))?
        };

        // Configure anti-stall COM transaction timeouts via IUIAutomation2 if available!
        if let Ok(uia2) = uia.cast::<IUIAutomation2>() {
            unsafe {
                let _ = uia2.SetConnectionTimeout(200);
                let _ = uia2.SetTransactionTimeout(350);
                let _ = uia2.SetAutoSetFocus(false);
            }
            debug!("Configured IUIAutomation2 anti-stall timeouts (connect=200ms, tx=350ms)");
        }

        let cache_req_subtree = Self::build_cache_request(&uia, TreeScope_Subtree)?;
        let cache_req_tree = Self::build_cache_request(
            &uia,
            TreeScope(TreeScope_Element.0 | TreeScope_Children.0),
        )?;
        let cache_req_elem = Self::build_cache_request(&uia, TreeScope_Element)?;

        Ok(Self {
            uia,
            cache_req_subtree,
            cache_req_tree,
            cache_req_elem,
            generation: AtomicU64::new(0),
            generations: VecDeque::with_capacity(4),
            perf_hints: HashMap::new(),
            ref_hwnd_cache,
            next_sub_id: 1,
            value_subs: HashMap::new(),
        })
    }

    fn build_cache_request(
        uia: &IUIAutomation,
        scope: TreeScope,
    ) -> Result<IUIAutomationCacheRequest> {
        unsafe {
            let req = uia.CreateCacheRequest()?;
            let props = [
                UIA_NamePropertyId,
                UIA_ControlTypePropertyId,
                UIA_AutomationIdPropertyId,
                UIA_ClassNamePropertyId,
                UIA_BoundingRectanglePropertyId,
                UIA_IsEnabledPropertyId,
                UIA_IsOffscreenPropertyId,
                UIA_HasKeyboardFocusPropertyId,
                UIA_IsKeyboardFocusablePropertyId,
                UIA_NativeWindowHandlePropertyId,
                UIA_ProcessIdPropertyId,
                UIA_ValueValuePropertyId,
                UIA_ToggleToggleStatePropertyId,
                UIA_SelectionItemIsSelectedPropertyId,
                UIA_ExpandCollapseExpandCollapseStatePropertyId,
                UIA_IsInvokePatternAvailablePropertyId,
                UIA_IsValuePatternAvailablePropertyId,
                UIA_IsTogglePatternAvailablePropertyId,
                UIA_IsSelectionItemPatternAvailablePropertyId,
                UIA_IsExpandCollapsePatternAvailablePropertyId,
                UIA_IsScrollPatternAvailablePropertyId,
            ];
            for p in props {
                let _ = req.AddProperty(p);
            }
            // ControlViewFilter skips raw layout noise automatically inside UIA!
            if let Ok(cond) = uia.ControlViewCondition() {
                let _ = req.SetTreeFilter(&cond);
            }
            req.SetTreeScope(scope)?;
            Ok(req)
        }
    }

    fn snapshot(&mut self, opts: &UiaQueryOptions) -> Result<AxTreeSnapshot> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(opts.budget_ms.clamp(10, 5000));
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;

        // Adaptive Single-RPC Subtree fast path:
        // Pulls the entire control tree in ONE cross-process COM call when targeting a non-giant HWND!
        let use_single_rpc_subtree = opts.root_hwnd != 0
            && self
                .perf_hints
                .get(&opts.root_hwnd)
                .map(|h| h.last_visited <= 450 && h.last_us <= 45_000)
                .unwrap_or(true);

        let root_elem = unsafe {
            if opts.root_hwnd != 0 {
                let req = if use_single_rpc_subtree {
                    &self.cache_req_subtree
                } else {
                    &self.cache_req_tree
                };
                self.uia
                    .ElementFromHandleBuildCache(HWND(opts.root_hwnd as *mut c_void), req)?
            } else {
                self.uia.GetRootElementBuildCache(&self.cache_req_tree)?
            }
        };

        let root_node = extract_cached_node(&root_elem, 0);
        let root_title = root_node.name.clone();

        let mut nodes: Vec<AxNode> = Vec::with_capacity(opts.max_nodes.min(512) as usize);
        let mut ref_map: HashMap<String, CachedRef> = HashMap::new();
        let mut next_ref_idx = opts.start_ref_index.max(1);
        let mut total_visited = 0usize;
        let mut truncated = false;

        // BFS traversal so shallow / high-level controls are always captured first within budget!
        let mut queue: VecDeque<(IUIAutomationElement, u32, bool)> = VecDeque::with_capacity(128);
        queue.push_back((root_elem, 0, true));

        while let Some((elem, depth, already_has_children_cached)) = queue.pop_front() {
            if Instant::now() >= deadline || nodes.len() >= opts.max_nodes as usize {
                truncated = true;
                break;
            }
            total_visited += 1;

            let mut node = extract_cached_node(&elem, depth);
            if node.hwnd == 0 && opts.root_hwnd != 0 {
                // Chromium/WebView2/NetUIHWND DOM children report NativeWindowHandle == 0;
                // inherit the snapshot's root HWND so safety guardrails and unocclusion map
                // them cleanly to their real owning window & PID even when running in background!
                node.hwnd = opts.root_hwnd;
            }
            if !opts.include_offscreen && depth > 0 && node.is_offscreen {
                continue;
            }

            let meaningful = is_meaningful_node(&node) || depth == 0;
            if meaningful {
                let has_geometry = !node.rect.is_empty();
                let is_headless_uia_target = !has_geometry
                    && !node.patterns.is_empty()
                    && (!node.name.is_empty() || node.value.is_some());
                if is_actionable_or_referenceable(&node)
                    && !node.is_offscreen
                    && (has_geometry || is_headless_uia_target)
                {
                    let ref_id = format!("@e{next_ref_idx}");
                    next_ref_idx += 1;
                    node.ref_id = Some(ref_id.clone());
                    ref_map.insert(
                        ref_id,
                        CachedRef {
                            element: elem.clone(),
                            node: node.clone(),
                            value_pattern: None,
                            invoke_pattern: None,
                        },
                    );
                }
                nodes.push(node);
            }

            if depth >= opts.max_depth {
                continue;
            }

            // In Single-RPC Subtree mode, ALL descendants already have their children cached in RAM
            // (ZERO additional COM round-trips!).
            let children_opt = if use_single_rpc_subtree || already_has_children_cached {
                unsafe { elem.GetCachedChildren().ok() }
            } else {
                unsafe {
                    elem.BuildUpdatedCache(&self.cache_req_tree)
                        .ok()
                        .and_then(|updated| updated.GetCachedChildren().ok())
                }
            };

            if let Some(arr) = children_opt {
                let len = unsafe { arr.Length().unwrap_or(0) };
                for i in 0..len {
                    if Instant::now() >= deadline {
                        truncated = true;
                        break;
                    }
                    if let Ok(child) = unsafe { arr.GetElement(i) } {
                        queue.push_back((child, depth + 1, use_single_rpc_subtree));
                    }
                }
            }
        }

        let us = elapsed_us(start);
        if opts.root_hwnd != 0 {
            self.perf_hints.insert(
                opts.root_hwnd,
                HwndPerfHint {
                    last_visited: total_visited,
                    last_us: us,
                },
            );
            if self.perf_hints.len() > 64 {
                self.perf_hints.clear();
            }
        }

        if opts.merge_generation {
            if let Some((_, existing)) = self.generations.back_mut() {
                existing.extend(ref_map);
            } else {
                self.generations.push_back((generation, ref_map));
            }
        } else if !ref_map.is_empty() {
            self.generations.push_back((generation, ref_map));
            while self.generations.len() > 4 {
                self.generations.pop_front();
            }
        }

        // Refresh the fast in-RAM ref->hwnd cache so pattern actions skip live COM queries.
        {
            let mut cache = self.ref_hwnd_cache.write();
            cache.clear();
            for (_, map) in &self.generations {
                for (k, v) in map {
                    cache.insert(k.clone(), v.node.hwnd);
                }
            }
        }

        Ok(AxTreeSnapshot {
            generation,
            root_hwnd: opts.root_hwnd,
            root_title,
            nodes,
            total_visited,
            truncated,
            elapsed_us: us,
        })
    }

    fn lookup_cached_ref(&self, ref_id: &str) -> Option<&CachedRef> {
        let normalized = if ref_id.starts_with("@e") {
            ref_id.to_string()
        } else {
            format!("@e{}", ref_id.trim_start_matches('e'))
        };
        for (_, map) in self.generations.iter().rev() {
            if let Some(found) = map.get(&normalized) {
                return Some(found);
            }
        }
        None
    }

    fn lookup_cached_ref_mut(&mut self, ref_id: &str) -> Option<&mut CachedRef> {
        let normalized = if ref_id.starts_with("@e") {
            ref_id.to_string()
        } else {
            format!("@e{}", ref_id.trim_start_matches('e'))
        };
        for (_, map) in self.generations.iter_mut().rev() {
            if let Some(found) = map.get_mut(&normalized) {
                return Some(found);
            }
        }
        None
    }

    fn lookup_cached_ref_with_gen(&self, ref_id: &str) -> Option<(u64, String)> {
        let normalized = if ref_id.starts_with("@e") {
            ref_id.to_string()
        } else {
            format!("@e{}", ref_id.trim_start_matches('e'))
        };
        for (gen_id, map) in self.generations.iter().rev() {
            if map.contains_key(&normalized) {
                return Some((*gen_id, normalized));
            }
        }
        None
    }

    fn lookup_cached_ref_in_gen_mut(
        &mut self,
        gen_id: u64,
        ref_id: &str,
    ) -> Option<&mut CachedRef> {
        let normalized = if ref_id.starts_with("@e") {
            ref_id.to_string()
        } else {
            format!("@e{}", ref_id.trim_start_matches('e'))
        };
        for (gid, map) in self.generations.iter_mut().rev() {
            if *gid == gen_id {
                return map.get_mut(&normalized);
            }
        }
        None
    }

    fn resolve_ref(&self, ref_id: &str) -> Result<ResolvedElement> {
        let cached = self
            .lookup_cached_ref(ref_id)
            .ok_or_else(|| anyhow!("Unknown or expired element ref '{ref_id}' (run observe to refresh)"))?;

        // Re-read live bounding rectangle and enabled state in <0.3ms so moves/scrolls stay exact!
        let live_rect = unsafe {
            cached
                .element
                .CurrentBoundingRectangle()
                .ok()
                .map(|r| Rect::from_ltrb(r.left, r.top, r.right, r.bottom))
                .filter(|r| !r.is_empty())
                .unwrap_or(cached.node.rect)
        };
        let is_enabled = unsafe {
            cached
                .element
                .CurrentIsEnabled()
                .map(|b| b.as_bool())
                .unwrap_or(cached.node.is_enabled)
        };
        let is_offscreen = unsafe {
            cached
                .element
                .CurrentIsOffscreen()
                .map(|b| b.as_bool())
                .unwrap_or(cached.node.is_offscreen)
        };

        Ok(ResolvedElement {
            ref_id: cached.node.ref_id.clone().unwrap_or_else(|| ref_id.to_string()),
            rect: live_rect,
            center: live_rect.center(),
            is_enabled,
            is_offscreen,
            hwnd: cached.node.hwnd,
            name: cached.node.name.clone(),
            control_type: cached.node.control_type.clone(),
        })
    }

    fn execute_pattern(&mut self, action: &UiaPatternAction) -> Result<String> {
        unsafe {
            match action {
                UiaPatternAction::Invoke { ref_id } => {
                    let c = self
                        .lookup_cached_ref_mut(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    if let Some(ref pat) = c.invoke_pattern {
                        if pat.Invoke().is_ok() {
                            return Ok(format!("Invoked {} \"{}\"", ref_id, c.node.name));
                        }
                        c.invoke_pattern = None;
                    }
                    let pat: IUIAutomationInvokePattern = c
                        .element
                        .GetCurrentPatternAs(UIA_InvokePatternId)
                        .map_err(|e| anyhow!("Element '{ref_id}' does not support InvokePattern: {e}"))?;
                    pat.Invoke()?;
                    c.invoke_pattern = Some(pat);
                    Ok(format!("Invoked {} \"{}\"", ref_id, c.node.name))
                }
                UiaPatternAction::SetValue { ref_id, value } => {
                    let c = self
                        .lookup_cached_ref_mut(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    let bstr = BSTR::from(value.as_str());
                    if let Some(ref pat) = c.value_pattern {
                        if pat.SetValue(&bstr).is_ok() {
                            return Ok(format!("SetValue on {} \"{}\"", ref_id, c.node.name));
                        }
                        c.value_pattern = None;
                    }
                    let pat: IUIAutomationValuePattern = c
                        .element
                        .GetCurrentPatternAs(UIA_ValuePatternId)
                        .map_err(|e| anyhow!("Element '{ref_id}' does not support ValuePattern: {e}"))?;
                    pat.SetValue(&bstr)?;
                    c.value_pattern = Some(pat);
                    Ok(format!("SetValue on {} \"{}\"", ref_id, c.node.name))
                }
                UiaPatternAction::SetValueByName {
                    root_hwnd,
                    name_contains,
                    value,
                } => {
                    let try_set = |st: &mut Self, gen_id: u64, key: &str| -> Result<String> {
                        let c = st
                            .lookup_cached_ref_in_gen_mut(gen_id, key)
                            .ok_or_else(|| {
                                anyhow!("Matched ref '{key}' (gen {gen_id}) missing from cache")
                            })?;
                        let bstr = BSTR::from(value.as_str());
                        if let Some(ref pat) = c.value_pattern {
                            if pat.SetValue(&bstr).is_ok() {
                                return Ok(format!("SetValue on {} \"{}\"", key, c.node.name));
                            }
                            c.value_pattern = None;
                        }
                        let pat: IUIAutomationValuePattern = c
                            .element
                            .GetCurrentPatternAs(UIA_ValuePatternId)
                            .map_err(|e| {
                                anyhow!("Element '{key}' does not support ValuePattern: {e}")
                            })?;
                        pat.SetValue(&bstr)?;
                        c.value_pattern = Some(pat);
                        Ok(format!("SetValue on {} \"{}\"", key, c.node.name))
                    };
                    let (gen_id, key) =
                        self.resolve_value_cached_key(None, *root_hwnd, Some(name_contains))?;
                    match try_set(self, gen_id, &key) {
                        Ok(msg) => Ok(msg),
                        Err(_) => {
                            // UIA tree may have re-indexed or the cached COM handle may be stale;
                            // refresh `root_hwnd` once with a generous budget and retry by name.
                            let _ = self.snapshot(&UiaQueryOptions {
                                root_hwnd: *root_hwnd,
                                max_depth: 10,
                                max_nodes: 500,
                                budget_ms: 400,
                                include_offscreen: false,
                                start_ref_index: 1,
                                merge_generation: false,
                            })?;
                            let (fresh_gen, fresh_key) = self.resolve_value_cached_key(
                                None,
                                *root_hwnd,
                                Some(name_contains),
                            )?;
                            try_set(self, fresh_gen, &fresh_key)
                        }
                    }
                }
                UiaPatternAction::Toggle { ref_id } => {
                    let c = self
                        .lookup_cached_ref(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    let pat: IUIAutomationTogglePattern = c
                        .element
                        .GetCurrentPatternAs(UIA_TogglePatternId)
                        .map_err(|e| anyhow!("Element '{ref_id}' does not support TogglePattern: {e}"))?;
                    pat.Toggle()?;
                    Ok(format!("Toggled {} \"{}\"", ref_id, c.node.name))
                }
                UiaPatternAction::Select { ref_id } => {
                    let c = self
                        .lookup_cached_ref(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    let pat: IUIAutomationSelectionItemPattern = c
                        .element
                        .GetCurrentPatternAs(UIA_SelectionItemPatternId)
                        .map_err(|e| {
                            anyhow!("Element '{ref_id}' does not support SelectionItemPattern: {e}")
                        })?;
                    pat.Select()?;
                    Ok(format!("Selected {} \"{}\"", ref_id, c.node.name))
                }
                UiaPatternAction::Expand { ref_id, expand } => {
                    let c = self
                        .lookup_cached_ref(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    let pat: IUIAutomationExpandCollapsePattern = c
                        .element
                        .GetCurrentPatternAs(UIA_ExpandCollapsePatternId)
                        .map_err(|e| {
                            anyhow!("Element '{ref_id}' does not support ExpandCollapsePattern: {e}")
                        })?;
                    if *expand {
                        pat.Expand()?;
                        Ok(format!("Expanded {} \"{}\"", ref_id, c.node.name))
                    } else {
                        pat.Collapse()?;
                        Ok(format!("Collapsed {} \"{}\"", ref_id, c.node.name))
                    }
                }
                UiaPatternAction::Focus { ref_id } => {
                    let c = self
                        .lookup_cached_ref(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    c.element.SetFocus()?;
                    Ok(format!("Focused {} \"{}\"", ref_id, c.node.name))
                }
                UiaPatternAction::ScrollIntoView { ref_id } => {
                    let c = self
                        .lookup_cached_ref(ref_id)
                        .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
                    let pat: IUIAutomationScrollItemPattern = c
                        .element
                        .GetCurrentPatternAs(UIA_ScrollItemPatternId)
                        .map_err(|e| {
                            anyhow!("Element '{ref_id}' does not support ScrollItemPattern: {e}")
                        })?;
                    pat.ScrollIntoView()?;
                    Ok(format!("Scrolled {} into view", ref_id))
                }
            }
        }
    }

    fn inspect_point(&self, pt: Point) -> Result<ElementInspection> {
        let start = Instant::now();
        let elem = unsafe {
            self.uia
                .ElementFromPointBuildCache(POINT { x: pt.x, y: pt.y }, &self.cache_req_tree)?
        };
        self.inspect_element_inner(elem, start)
    }

    fn inspect_ref(&self, ref_id: &str) -> Result<ElementInspection> {
        let start = Instant::now();
        let c = self
            .lookup_cached_ref(ref_id)
            .ok_or_else(|| anyhow!("Ref '{ref_id}' not found"))?;
        let updated = unsafe { c.element.BuildUpdatedCache(&self.cache_req_tree)? };
        self.inspect_element_inner(updated, start)
    }

    fn inspect_element_inner(
        &self,
        elem: IUIAutomationElement,
        start: Instant,
    ) -> Result<ElementInspection> {
        let node = extract_cached_node(&elem, 0);
        let mut children = Vec::new();
        if let Ok(arr) = unsafe { elem.GetCachedChildren() } {
            let len = unsafe { arr.Length().unwrap_or(0) }.min(40);
            for i in 0..len {
                if let Ok(ch) = unsafe { arr.GetElement(i) } {
                    children.push(extract_cached_node(&ch, 1));
                }
            }
        }

        let mut parent_chain = Vec::new();
        if let Ok(walker) = unsafe { self.uia.ControlViewWalker() } {
            let mut cur = elem;
            for _ in 0..8 {
                match unsafe { walker.GetParentElementBuildCache(&cur, &self.cache_req_elem) } {
                    Ok(p) => {
                        let pnode = extract_cached_node(&p, 0);
                        parent_chain.push(format!("{} \"{}\"", pnode.control_type, pnode.name));
                        cur = p;
                    }
                    Err(_) => break,
                }
            }
        }

        Ok(ElementInspection {
            node,
            parent_chain,
            children,
            elapsed_us: elapsed_us(start),
        })
    }

    fn find_element(
        &mut self,
        root_hwnd: u64,
        name_contains: Option<&str>,
        automation_id: Option<&str>,
        control_type: Option<&str>,
    ) -> Result<Option<AxNode>> {
        let snap = self.snapshot(&UiaQueryOptions {
            root_hwnd,
            max_depth: 10,
            max_nodes: 350,
            budget_ms: 80,
            include_offscreen: false,
            start_ref_index: 1,
            merge_generation: false,
        })?;
        let name_q = name_contains.map(|s| s.to_ascii_lowercase());
        let id_q = automation_id.map(|s| s.to_ascii_lowercase());
        let ct_q = control_type.map(|s| s.to_ascii_lowercase());

        Ok(snap.nodes.into_iter().find(|n| {
            let name_ok = name_q
                .as_ref()
                .map(|q| n.name.to_ascii_lowercase().contains(q))
                .unwrap_or(true);
            let id_ok = id_q
                .as_ref()
                .map(|q| n.automation_id.to_ascii_lowercase() == *q)
                .unwrap_or(true);
            let ct_ok = ct_q
                .as_ref()
                .map(|q| n.control_type.to_ascii_lowercase() == *q)
                .unwrap_or(true);
            name_ok && id_ok && ct_ok
        }))
    }

    fn read_raw_value_from_cached(c: &mut CachedRef) -> Result<String> {
        unsafe {
            if let Some(ref pat) = c.value_pattern {
                if let Ok(bstr) = pat.CurrentValue() {
                    return Ok(normalize_raw_uia_value(bstr.to_string()));
                }
                c.value_pattern = None;
            }
            if let Ok(pat) = c
                .element
                .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
            {
                let bstr = pat.CurrentValue()?;
                c.value_pattern = Some(pat);
                return Ok(normalize_raw_uia_value(bstr.to_string()));
            }
            let var = c.element.GetCurrentPropertyValue(UIA_ValueValuePropertyId)?;
            Ok(normalize_raw_uia_value(var.to_string()))
        }
    }

    fn resolve_value_cached_key(
        &mut self,
        ref_id: Option<&str>,
        root_hwnd: u64,
        name_contains: Option<&str>,
    ) -> Result<(u64, String)> {
        if let Some(rid) = ref_id {
            if let Some(found) = self.lookup_cached_ref_with_gen(rid) {
                return Ok(found);
            }
            return Err(anyhow!("Ref '{rid}' not found (run observe first)"));
        }

        let needle = name_contains
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("read_value requires either ref_id or name_contains"))?;

        // Fast path: match against recent cached generations newest-first (~0.3ms, zero tree walk!).
        // Returns the exact `(gen_id, key)` pair so callers never alias a matched `@eN` from an
        // older generation onto a different element at `@eN` in a newer generation.
        let matched_key = match find_value_node_in_generations(&self.generations, root_hwnd, &needle)
        {
            Some(found) => Some(found),
            None => {
                // Populate cache for `root_hwnd` once, then re-match.
                let _ = self.snapshot(&UiaQueryOptions {
                    root_hwnd,
                    max_depth: 10,
                    max_nodes: 500,
                    budget_ms: 400,
                    include_offscreen: false,
                    start_ref_index: 1,
                    merge_generation: false,
                })?;
                find_value_node_in_generations(&self.generations, root_hwnd, &needle)
            }
        };

        matched_key.ok_or_else(|| {
            anyhow!(
                "No UIA Value node matching '{}' found in HWND 0x{:X}",
                name_contains.unwrap_or(""),
                root_hwnd
            )
        })
    }

    fn read_value(
        &mut self,
        ref_id: Option<&str>,
        root_hwnd: u64,
        name_contains: Option<&str>,
    ) -> Result<UiaNodeValue> {
        let start = Instant::now();
        let try_read = |st: &mut Self, gen_id: u64, key: &str| -> Result<UiaNodeValue> {
            let c = st
                .lookup_cached_ref_in_gen_mut(gen_id, key)
                .ok_or_else(|| anyhow!("Matched ref '{key}' (gen {gen_id}) missing from cache"))?;
            let value = Self::read_raw_value_from_cached(c)?;
            Ok(UiaNodeValue {
                ref_id: c.node.ref_id.clone().or_else(|| Some(key.to_string())),
                name: c.node.name.clone(),
                control_type: c.node.control_type.clone(),
                value,
                elapsed_us: elapsed_us(start),
            })
        };
        let (gen_id, key) = self.resolve_value_cached_key(ref_id, root_hwnd, name_contains)?;
        match try_read(self, gen_id, &key) {
            Ok(val) => Ok(val),
            Err(e) if ref_id.is_none() && root_hwnd != 0 => {
                // Re-snapshot `root_hwnd` once and retry by name if the cached COM handle went stale.
                let _ = self.snapshot(&UiaQueryOptions {
                    root_hwnd,
                    max_depth: 10,
                    max_nodes: 500,
                    budget_ms: 400,
                    include_offscreen: false,
                    start_ref_index: 1,
                    merge_generation: false,
                })?;
                let (fresh_gen, fresh_key) =
                    self.resolve_value_cached_key(None, root_hwnd, name_contains)?;
                try_read(self, fresh_gen, &fresh_key).map_err(|_| e)
            }
            Err(e) => Err(e),
        }
    }

    fn subscribe_value_changed(
        &mut self,
        ref_id: Option<&str>,
        root_hwnd: u64,
        name_contains: Option<&str>,
        notify_tx: Sender<()>,
    ) -> Result<u64> {
        let try_subscribe = |st: &mut Self,
                             gen_id: u64,
                             key: &str,
                             tx: Sender<()>|
         -> Result<u64> {
            let elem = st
                .lookup_cached_ref_in_gen_mut(gen_id, key)
                .ok_or_else(|| anyhow!("Matched ref '{key}' (gen {gen_id}) missing from cache"))?
                .element
                .clone();
            let handler: IUIAutomationPropertyChangedEventHandler =
                ValueChangedHandler { notify_tx: tx }.into();
            let props = [UIA_ValueValuePropertyId];
            unsafe {
                st.uia
                    .AddPropertyChangedEventHandlerNativeArray(
                        &elem,
                        TreeScope_Element,
                        None,
                        &handler,
                        &props,
                    )
                    .map_err(|e| anyhow!("AddPropertyChangedEventHandlerNativeArray failed: {e}"))?;
            }
            let sub_id = st.next_sub_id;
            st.next_sub_id = st.next_sub_id.wrapping_add(1).max(1);
            st.value_subs.insert(sub_id, (elem, handler));
            Ok(sub_id)
        };
        let (gen_id, key) = self.resolve_value_cached_key(ref_id, root_hwnd, name_contains)?;
        match try_subscribe(self, gen_id, &key, notify_tx.clone()) {
            Ok(sub_id) => Ok(sub_id),
            Err(e) if ref_id.is_none() && root_hwnd != 0 => {
                let _ = self.snapshot(&UiaQueryOptions {
                    root_hwnd,
                    max_depth: 10,
                    max_nodes: 500,
                    budget_ms: 400,
                    include_offscreen: false,
                    start_ref_index: 1,
                    merge_generation: false,
                })?;
                let (fresh_gen, fresh_key) =
                    self.resolve_value_cached_key(None, root_hwnd, name_contains)?;
                try_subscribe(self, fresh_gen, &fresh_key, notify_tx).map_err(|_| e)
            }
            Err(e) => Err(e),
        }
    }

    fn unsubscribe_value_changed(&mut self, sub_id: u64) {
        if let Some((elem, handler)) = self.value_subs.remove(&sub_id) {
            unsafe {
                let _ = self.uia.RemovePropertyChangedEventHandler(&elem, &handler);
            }
        }
    }

    fn unsubscribe_all_value_changed(&mut self) {
        let subs: Vec<_> = self.value_subs.drain().collect();
        for (_, (elem, handler)) in subs {
            unsafe {
                let _ = self.uia.RemovePropertyChangedEventHandler(&elem, &handler);
            }
        }
    }
}

fn normalize_raw_uia_value(s: String) -> String {
    if !s.contains('\r') {
        return s;
    }
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn extract_cached_node(elem: &IUIAutomationElement, depth: u32) -> AxNode {
    unsafe {
        let name = elem
            .CachedName()
            .map(|b| b.to_string())
            .unwrap_or_default()
            .trim()
            .to_string();
        let automation_id = elem
            .CachedAutomationId()
            .map(|b| b.to_string())
            .unwrap_or_default();
        let class_name = elem
            .CachedClassName()
            .map(|b| b.to_string())
            .unwrap_or_default();
        let ct_id = elem.CachedControlType().unwrap_or_default();
        let control_type = control_type_name(ct_id).to_string();
        let rect = elem
            .CachedBoundingRectangle()
            .map(|r| Rect::from_ltrb(r.left, r.top, r.right, r.bottom))
            .unwrap_or_default();
        let is_enabled = elem.CachedIsEnabled().map(|b| b.as_bool()).unwrap_or(true);
        let is_offscreen = elem
            .CachedIsOffscreen()
            .map(|b| b.as_bool())
            .unwrap_or(false);
        let has_focus = elem
            .CachedHasKeyboardFocus()
            .map(|b| b.as_bool())
            .unwrap_or(false);
        let is_focusable = elem
            .CachedIsKeyboardFocusable()
            .map(|b| b.as_bool())
            .unwrap_or(false);
        let hwnd = elem
            .CachedNativeWindowHandle()
            .map(|h| h.0 as u64)
            .unwrap_or(0);
        let pid = elem.CachedProcessId().unwrap_or(0) as u32;

        // Cached optional pattern properties (zero extra COM calls!).
        let mut patterns = Vec::new();
        if cached_bool_prop(elem, UIA_IsInvokePatternAvailablePropertyId) {
            patterns.push("invoke".to_string());
        }
        let has_value = cached_bool_prop(elem, UIA_IsValuePatternAvailablePropertyId);
        if has_value {
            patterns.push("value".to_string());
        }
        let has_toggle = cached_bool_prop(elem, UIA_IsTogglePatternAvailablePropertyId);
        if has_toggle {
            patterns.push("toggle".to_string());
        }
        let has_sel = cached_bool_prop(elem, UIA_IsSelectionItemPatternAvailablePropertyId);
        if has_sel {
            patterns.push("select".to_string());
        }
        let has_exp = cached_bool_prop(elem, UIA_IsExpandCollapsePatternAvailablePropertyId);
        if has_exp {
            patterns.push("expand".to_string());
        }
        if cached_bool_prop(elem, UIA_IsScrollPatternAvailablePropertyId) {
            patterns.push("scroll".to_string());
        }

        let value = if has_value {
            elem.GetCachedPropertyValue(UIA_ValueValuePropertyId)
                .ok()
                .and_then(|v| {
                    let s = v.to_string();
                    if s.is_empty() { None } else { Some(truncate_str(&s, 120)) }
                })
        } else {
            None
        };

        let toggle_state = if has_toggle {
            elem.GetCachedPropertyValue(UIA_ToggleToggleStatePropertyId)
                .ok()
                .and_then(|v| i32::try_from(&v).ok())
                .map(|code| match code {
                    x if x == ToggleState_On.0 => "on".to_string(),
                    x if x == ToggleState_Off.0 => "off".to_string(),
                    x if x == ToggleState_Indeterminate.0 => "indeterminate".to_string(),
                    _ => "unknown".to_string(),
                })
        } else {
            None
        };

        let is_selected = if has_sel {
            elem.GetCachedPropertyValue(UIA_SelectionItemIsSelectedPropertyId)
                .ok()
                .and_then(|v| bool::try_from(&v).ok())
        } else {
            None
        };

        let expand_state = if has_exp {
            elem.GetCachedPropertyValue(UIA_ExpandCollapseExpandCollapseStatePropertyId)
                .ok()
                .and_then(|v| i32::try_from(&v).ok())
                .map(|code| match code {
                    x if x == ExpandCollapseState_Collapsed.0 => "collapsed".to_string(),
                    x if x == ExpandCollapseState_Expanded.0 => "expanded".to_string(),
                    x if x == ExpandCollapseState_PartiallyExpanded.0 => "partial".to_string(),
                    x if x == ExpandCollapseState_LeafNode.0 => "leaf".to_string(),
                    _ => "unknown".to_string(),
                })
        } else {
            None
        };

        AxNode {
            ref_id: None,
            control_type,
            name: truncate_str(&name, 256),
            automation_id: truncate_str(&automation_id, 64),
            class_name: truncate_str(&class_name, 64),
            rect,
            depth,
            is_enabled,
            is_offscreen,
            has_focus,
            is_focusable,
            value,
            toggle_state,
            is_selected,
            expand_state,
            patterns,
            hwnd,
            pid,
        }
    }
}

unsafe fn cached_bool_prop(
    elem: &IUIAutomationElement,
    prop: windows::Win32::UI::Accessibility::UIA_PROPERTY_ID,
) -> bool {
    unsafe {
        elem.GetCachedPropertyValue(prop)
            .ok()
            .and_then(|v| bool::try_from(&v).ok())
            .unwrap_or(false)
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
        .collect();
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn is_meaningful_node(n: &AxNode) -> bool {
    if !n.name.is_empty()
        || n.value.is_some()
        || n.has_focus
        || !n.patterns.is_empty()
        || !n.automation_id.is_empty()
    {
        return true;
    }
    matches!(
        n.control_type.as_str(),
        "Button"
            | "Edit"
            | "CheckBox"
            | "RadioButton"
            | "ComboBox"
            | "Hyperlink"
            | "MenuItem"
            | "TabItem"
            | "ListItem"
            | "TreeItem"
            | "Slider"
            | "Spinner"
            | "SplitButton"
            | "Window"
    )
}

fn is_actionable_or_referenceable(n: &AxNode) -> bool {
    if !n.patterns.is_empty() || n.is_focusable || n.has_focus {
        return true;
    }
    matches!(
        n.control_type.as_str(),
        "Button"
            | "Edit"
            | "CheckBox"
            | "RadioButton"
            | "ComboBox"
            | "Hyperlink"
            | "MenuItem"
            | "TabItem"
            | "ListItem"
            | "TreeItem"
            | "Slider"
            | "Spinner"
            | "SplitButton"
            | "Document"
            | "DataItem"
    )
}

#[allow(non_upper_case_globals)]
fn control_type_name(id: windows::Win32::UI::Accessibility::UIA_CONTROLTYPE_ID) -> &'static str {
    match id {
        UIA_ButtonControlTypeId => "Button",
        UIA_CalendarControlTypeId => "Calendar",
        UIA_CheckBoxControlTypeId => "CheckBox",
        UIA_ComboBoxControlTypeId => "ComboBox",
        UIA_EditControlTypeId => "Edit",
        UIA_HyperlinkControlTypeId => "Hyperlink",
        UIA_ImageControlTypeId => "Image",
        UIA_ListItemControlTypeId => "ListItem",
        UIA_ListControlTypeId => "List",
        UIA_MenuControlTypeId => "Menu",
        UIA_MenuBarControlTypeId => "MenuBar",
        UIA_MenuItemControlTypeId => "MenuItem",
        UIA_ProgressBarControlTypeId => "ProgressBar",
        UIA_RadioButtonControlTypeId => "RadioButton",
        UIA_ScrollBarControlTypeId => "ScrollBar",
        UIA_SliderControlTypeId => "Slider",
        UIA_SpinnerControlTypeId => "Spinner",
        UIA_StatusBarControlTypeId => "StatusBar",
        UIA_TabControlTypeId => "Tab",
        UIA_TabItemControlTypeId => "TabItem",
        UIA_TextControlTypeId => "Text",
        UIA_ToolBarControlTypeId => "ToolBar",
        UIA_ToolTipControlTypeId => "ToolTip",
        UIA_TreeControlTypeId => "Tree",
        UIA_TreeItemControlTypeId => "TreeItem",
        UIA_CustomControlTypeId => "Custom",
        UIA_GroupControlTypeId => "Group",
        UIA_ThumbControlTypeId => "Thumb",
        UIA_DataGridControlTypeId => "DataGrid",
        UIA_DataItemControlTypeId => "DataItem",
        UIA_DocumentControlTypeId => "Document",
        UIA_SplitButtonControlTypeId => "SplitButton",
        UIA_WindowControlTypeId => "Window",
        UIA_PaneControlTypeId => "Pane",
        UIA_HeaderControlTypeId => "Header",
        UIA_HeaderItemControlTypeId => "HeaderItem",
        UIA_TableControlTypeId => "Table",
        UIA_TitleBarControlTypeId => "TitleBar",
        UIA_SeparatorControlTypeId => "Separator",
        _ => "Unknown",
    }
}

/// Serializes an `AxTreeSnapshot` into an ultra-compact, LLM-token-efficient textual format.
pub fn format_ax_compact(snap: &AxTreeSnapshot) -> String {
    let mut out = String::with_capacity(snap.nodes.len() * 64 + 128);
    out.push_str(&format!(
        "AX gen={} hwnd=0x{:X} title=\"{}\" nodes={} visited={} truncated={} ({:.2}ms)\n",
        snap.generation,
        snap.root_hwnd,
        snap.root_title,
        snap.nodes.len(),
        snap.total_visited,
        snap.truncated,
        snap.elapsed_us as f64 / 1000.0
    ));
    for n in &snap.nodes {
        format_single_node_line(&mut out, n, "");
    }
    out
}

/// Computes an ultra-compact structural diff against a previous AX snapshot so consecutive steps
/// spend almost zero tokens on unchanged UI chrome.
pub fn format_ax_diff(prev: &AxTreeSnapshot, curr: &AxTreeSnapshot) -> String {
    if prev.root_hwnd != curr.root_hwnd {
        return format!(
            "AX WINDOW CHANGED (0x{:X} -> 0x{:X})\n{}",
            prev.root_hwnd,
            curr.root_hwnd,
            format_ax_compact(curr)
        );
    }

    let node_key = |n: &AxNode| -> String {
        format!("{}|{}|{}", n.control_type, n.automation_id, n.name)
    };

    let mut prev_map: HashMap<String, &AxNode> = HashMap::with_capacity(prev.nodes.len());
    for n in &prev.nodes {
        prev_map.entry(node_key(n)).or_insert(n);
    }

    let mut curr_keys: HashMap<String, &AxNode> = HashMap::with_capacity(curr.nodes.len());
    let mut added = Vec::new();
    let mut changed = Vec::new();

    for n in &curr.nodes {
        let k = node_key(n);
        curr_keys.entry(k.clone()).or_insert(n);
        match prev_map.get(&k) {
            None => added.push(n),
            Some(old) => {
                if old.value != n.value
                    || old.has_focus != n.has_focus
                    || old.is_enabled != n.is_enabled
                    || old.toggle_state != n.toggle_state
                    || old.is_selected != n.is_selected
                    || old.expand_state != n.expand_state
                    || (old.rect.x - n.rect.x).abs() > 4
                    || (old.rect.y - n.rect.y).abs() > 4
                {
                    changed.push(n);
                }
            }
        }
    }

    let mut removed = Vec::new();
    for n in &prev.nodes {
        let k = node_key(n);
        if !curr_keys.contains_key(&k) {
            removed.push(n);
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "AX DIFF gen={}->{} hwnd=0x{:X} (+{} ~{} -{}, total={}, {:.2}ms)\n",
        prev.generation,
        curr.generation,
        curr.root_hwnd,
        added.len(),
        changed.len(),
        removed.len(),
        curr.nodes.len(),
        curr.elapsed_us as f64 / 1000.0
    ));
    if added.is_empty() && changed.is_empty() && removed.is_empty() {
        out.push_str("  (no AX tree changes)\n");
        return out;
    }
    for n in added.into_iter().take(60) {
        format_single_node_line(&mut out, n, "+ ");
    }
    for n in changed.into_iter().take(60) {
        format_single_node_line(&mut out, n, "~ ");
    }
    for n in removed.into_iter().take(40) {
        format_single_node_line(&mut out, n, "- ");
    }
    out
}

fn format_single_node_line(out: &mut String, n: &AxNode, prefix: &str) {
    let indent = "  ".repeat((n.depth as usize).min(6));
    out.push_str(prefix);
    out.push_str(&indent);
    if let Some(r) = &n.ref_id {
        out.push_str(r);
        out.push(' ');
    }
    out.push_str(&n.control_type);
    if !n.name.is_empty() {
        out.push_str(&format!(" \"{}\"", n.name));
    }
    if !n.automation_id.is_empty() {
        out.push_str(&format!(" id={}", n.automation_id));
    }
    if let Some(v) = &n.value {
        out.push_str(&format!(" val=\"{}\"", v));
    }
    if let Some(t) = &n.toggle_state {
        out.push_str(&format!(" toggle={}", t));
    }
    if let Some(sel) = n.is_selected {
        if sel {
            out.push_str(" selected");
        }
    }
    if let Some(exp) = &n.expand_state {
        out.push_str(&format!(" exp={}", exp));
    }
    if !n.is_enabled {
        out.push_str(" DISABLED");
    }
    if n.has_focus {
        out.push_str(" *FOCUS*");
    }
    if !n.rect.is_empty() {
        let c = n.rect.center();
        out.push_str(&format!(
            " ({},{} {}x{} c={},{})",
            n.rect.x, n.rect.y, n.rect.width, n.rect.height, c.x, c.y
        ));
    }
    if !n.patterns.is_empty() {
        out.push_str(&format!(" [{}]", n.patterns.join(",")));
    }
    out.push('\n');
}

/// Produces an ultra-dense, LLM-evaluation-optimized spatial & delta digest (`AxFormat::Digest`):
/// highlights exact changes first, then groups enabled actionable controls in reading order
/// while omitting noisy static/disabled clutter unless newly changed.
pub fn format_eval_digest(prev: Option<&AxTreeSnapshot>, curr: &AxTreeSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str(&format!(
        "DIGEST gen={} hwnd=0x{:X} \"{}\" ({} nodes, {:.2}ms)\n",
        curr.generation,
        curr.root_hwnd,
        curr.root_title,
        curr.nodes.len(),
        curr.elapsed_us as f64 / 1000.0
    ));

    // 1. Delta banner (highest signal for fast agent reasoning)
    if let Some(p) = prev {
        let diff = format_ax_diff(p, curr);
        if !diff.contains("(no AX tree changes)") {
            out.push_str(&diff);
        } else {
            out.push_str("DELTA: (unchanged)\n");
        }
    }

    // 2. Focused element callout
    if let Some(foc) = curr.nodes.iter().find(|n| n.has_focus) {
        out.push_str(&format!(
            "FOCUSED: {} {} \"{}\" val={:?}\n",
            foc.ref_id.as_deref().unwrap_or("-"),
            foc.control_type,
            foc.name,
            foc.value
        ));
    }

    // 3. Enabled actionable controls (concise 1-line summary)
    out.push_str("ACTIONABLE:\n");
    let mut shown = 0usize;
    for n in &curr.nodes {
        if n.depth == 0 || !n.is_enabled || n.is_offscreen || n.rect.is_empty() {
            continue;
        }
        let is_act = !n.patterns.is_empty() || n.is_focusable;
        let is_informative_text = n.control_type == "Text" && !n.name.is_empty();
        if !is_act && !is_informative_text {
            continue;
        }
        let c = n.rect.center();
        let ref_s = n.ref_id.as_deref().unwrap_or("-");
        out.push_str(&format!("  {} {}", ref_s, n.control_type));
        if !n.name.is_empty() {
            out.push_str(&format!(" \"{}\"", n.name));
        }
        if let Some(v) = &n.value {
            out.push_str(&format!(" val=\"{}\"", v));
        }
        if let Some(t) = &n.toggle_state {
            out.push_str(&format!(" [{}]", t));
        }
        if n.has_focus {
            out.push_str(" *FOCUS*");
        }
        out.push_str(&format!(" @({},{})\n", c.x, c.y));
        shown += 1;
        if shown >= 80 {
            out.push_str(&format!("  ... (+{} more controls)\n", curr.nodes.len().saturating_sub(shown)));
            break;
        }
    }
    out
}

/// Computes a fast structural fingerprint of an AX tree for stall/no-op detection.
pub fn ax_tree_signature(snap: &AxTreeSnapshot) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ snap.root_hwnd;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x100000001b3);
        }
    };
    for n in &snap.nodes {
        mix(&mut h, n.control_type.as_bytes());
        mix(&mut h, n.name.as_bytes());
        if let Some(v) = &n.value {
            mix(&mut h, v.as_bytes());
        }
        mix(&mut h, &[n.has_focus as u8, n.is_enabled as u8]);
        if let Some(t) = &n.toggle_state {
            mix(&mut h, t.as_bytes());
        }
    }
    h
}

/// Pure helper: find the newest generation + ref key matching `needle` (case-insensitive exact or
/// substring match on `automation_id` or `name`) among UIA ValuePattern nodes for `root_hwnd`.
/// Returning `(gen_id, key)` ensures callers never alias a matched `@eN` from an older generation
/// onto an unrelated control that later occupied `@eN` in a newer generation.
fn find_value_node_in_generations<T: std::borrow::Borrow<AxNode>>(
    gens: &VecDeque<(u64, HashMap<String, T>)>,
    root_hwnd: u64,
    needle_lower: &str,
) -> Option<(u64, String)> {
    let mut best: Option<(u64, String)> = None;
    for (gen_id, map) in gens.iter().rev() {
        for (k, v) in map {
            let node = v.borrow();
            if root_hwnd != 0 && node.hwnd != root_hwnd {
                continue;
            }
            if !node.patterns.iter().any(|p| p == "value") {
                continue;
            }
            let id_low = node.automation_id.to_ascii_lowercase();
            let name_low = node.name.to_ascii_lowercase();
            if (!id_low.is_empty() && id_low == needle_lower) || name_low == needle_lower {
                return Some((*gen_id, k.clone()));
            }
            if best.is_none()
                && ((!id_low.is_empty() && id_low.contains(needle_lower))
                    || name_low.contains(needle_lower))
            {
                best = Some((*gen_id, k.clone()));
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

impl std::borrow::Borrow<AxNode> for CachedRef {
    fn borrow(&self) -> &AxNode {
        &self.node
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_value_node(hwnd: u64, ref_id: &str, automation_id: &str, name: &str) -> AxNode {
        AxNode {
            ref_id: Some(ref_id.to_string()),
            depth: 2,
            control_type: "Edit".to_string(),
            name: name.to_string(),
            automation_id: automation_id.to_string(),
            class_name: String::new(),
            value: None,
            toggle_state: None,
            is_selected: None,
            expand_state: None,
            rect: Rect::default(),
            is_enabled: true,
            is_offscreen: false,
            has_focus: false,
            is_focusable: true,
            patterns: vec!["value".to_string()],
            hwnd,
            pid: 1,
        }
    }

    #[test]
    fn generation_scoped_lookup_prevents_ref_aliasing_across_generations() {
        let mut gens: VecDeque<(u64, HashMap<String, AxNode>)> = VecDeque::new();

        // Gen 1: target input was @e20.
        let mut g1 = HashMap::new();
        g1.insert(
            "@e20".to_string(),
            mk_value_node(0x100, "@e20", "App.CommandInput.Tab1", "Command input"),
        );
        gens.push_back((1, g1));

        // Gen 2 (e.g., truncated snapshot or different window): @e20 is now a DIFFERENT read-only
        // control, and the target input is absent from Gen 2.
        let mut g2 = HashMap::new();
        g2.insert(
            "@e20".to_string(),
            mk_value_node(0x100, "@e20", "App.TerminalOutput.Tab1", "Terminal output"),
        );
        gens.push_back((2, g2));

        // Lookup by AutomationId must return Gen 1's (1, "@e20"), NOT Gen 2's unrelated @e20.
        let found = find_value_node_in_generations(&gens, 0x100, "app.commandinput.tab1");
        assert_eq!(found, Some((1, "@e20".to_string())));

        // Once Gen 3 captures the shifted tree with target input at @e23, Gen 3 wins.
        let mut g3 = HashMap::new();
        g3.insert(
            "@e20".to_string(),
            mk_value_node(0x100, "@e20", "App.TerminalOutput.Tab1", "Terminal output"),
        );
        g3.insert(
            "@e23".to_string(),
            mk_value_node(0x100, "@e23", "App.CommandInput.Tab1", "Command input"),
        );
        gens.push_back((3, g3));

        let found_shifted = find_value_node_in_generations(&gens, 0x100, "app.commandinput.tab1");
        assert_eq!(found_shifted, Some((3, "@e23".to_string())));
    }

    #[test]
    fn generation_scoped_lookup_respects_root_hwnd() {
        let mut gens: VecDeque<(u64, HashMap<String, AxNode>)> = VecDeque::new();

        let mut g1 = HashMap::new();
        g1.insert(
            "@e20".to_string(),
            mk_value_node(0x100, "@e20", "App.Input", "Input"),
        );
        gens.push_back((1, g1));

        let mut g2 = HashMap::new();
        g2.insert(
            "@e20".to_string(),
            mk_value_node(0x200, "@e20", "App.Input", "Input"),
        );
        gens.push_back((2, g2));

        assert_eq!(
            find_value_node_in_generations(&gens, 0x100, "app.input"),
            Some((1, "@e20".to_string()))
        );
        assert_eq!(
            find_value_node_in_generations(&gens, 0x200, "app.input"),
            Some((2, "@e20".to_string()))
        );
    }
}

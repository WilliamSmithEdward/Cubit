pub mod pipe_client;
pub mod pipe_server;

use crate::bench::run_benchmark;
use crate::engine::CubitEngine;
use crate::mystery_lab::{launch_mystery_session, query_mystery_status, stop_mystery_session};
use crate::script::ScriptRequest;
use crate::types::{
    Action, BurstCaptureOptions, FlightRecorderOptions, GuardrailsConfig, ObserveOptions,
    ObserveTarget, Point, StepRequest, WaitCondition, WatchRequest, WorkspaceObserveOptions,
    WorkspaceStepRequest, WorkspaceWatchRequest,
};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\cubit";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub server_us: u64,
}

/// Dispatches an RPC method against a live `CubitEngine` instance.
pub fn dispatch_rpc(engine: &CubitEngine, method: &str, params: Value) -> Result<Value> {
    match method {
        "ping" => Ok(json!({
            "status": "ok",
            "backend": engine.capture.backend_name(),
            "frame_seq": engine.capture.current_frame_seq(),
        })),
        "observe" => {
            let opts: ObserveOptions = if params.is_null() {
                ObserveOptions::default()
            } else {
                serde_json::from_value(params)?
            };
            Ok(serde_json::to_value(engine.observe(&opts)?)?)
        }
        "burst" | "capture_burst" => {
            let opts: BurstCaptureOptions = if params.is_null() {
                BurstCaptureOptions::default()
            } else {
                serde_json::from_value(params)?
            };
            Ok(serde_json::to_value(engine.capture_burst(&opts)?)?)
        }
        "step" => {
            let req: StepRequest = serde_json::from_value(params)?;
            Ok(serde_json::to_value(engine.step(&req)?)?)
        }
        "observe_workspace" => {
            let opts: WorkspaceObserveOptions = if params.is_null() {
                WorkspaceObserveOptions::default()
            } else {
                serde_json::from_value(params)?
            };
            Ok(serde_json::to_value(engine.observe_workspace(&opts)?)?)
        }
        "step_workspace" => {
            let req: WorkspaceStepRequest = serde_json::from_value(params)?;
            Ok(serde_json::to_value(engine.step_workspace(&req)?)?)
        }
        "run_script" => {
            let req: ScriptRequest = serde_json::from_value(params)?;
            Ok(serde_json::to_value(engine.run_script(&req)?)?)
        }
        "act" => {
            let actions: Vec<Action> = if params.is_array() {
                serde_json::from_value(params)?
            } else if let Some(arr) = params.get("actions") {
                serde_json::from_value(arr.clone())?
            } else {
                vec![serde_json::from_value(params)?]
            };
            Ok(serde_json::to_value(engine.execute_actions(&actions))?)
        }
        "wait_for" => {
            let cond: WaitCondition = serde_json::from_value(params)?;
            Ok(serde_json::to_value(engine.wait_for(&cond)?)?)
        }
        "watch" => {
            let req: WatchRequest = serde_json::from_value(params)?;
            Ok(serde_json::to_value(engine.watch(&req)?)?)
        }
        "watch_workspace" => {
            let req: WorkspaceWatchRequest = if params.is_null() {
                WorkspaceWatchRequest::default()
            } else {
                serde_json::from_value(params)?
            };
            Ok(serde_json::to_value(engine.watch_workspace(&req)?)?)
        }
        "list_monitors" => Ok(serde_json::to_value(engine.list_monitors())?),
        "list_windows" => Ok(json!({
            "monitors": engine.list_monitors(),
            "windows": engine.list_windows(),
        })),
        "inspect_element" => {
            if let Some(ref_id) = params.get("ref_id").and_then(|v| v.as_str()) {
                let info = engine.inspect_ref(ref_id)?;
                Ok(json!({
                    "node": info.node,
                    "parent_chain": info.parent_chain,
                    "children": info.children,
                    "elapsed_us": info.elapsed_us,
                }))
            } else if let (Some(x), Some(y)) = (
                params.get("x").and_then(|v| v.as_i64()),
                params.get("y").and_then(|v| v.as_i64()),
            ) {
                let info = engine.inspect_point(Point::new(x as i32, y as i32))?;
                Ok(json!({
                    "node": info.node,
                    "parent_chain": info.parent_chain,
                    "children": info.children,
                    "elapsed_us": info.elapsed_us,
                }))
            } else {
                Err(anyhow!("inspect_element requires either 'ref_id' or ('x', 'y')"))
            }
        }
        "ocr" => {
            let target: ObserveTarget = params
                .get("target")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            let occluded = params
                .get("capture_occluded_window")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Ok(serde_json::to_value(engine.ocr_target(&target, occluded)?)?)
        }
        "pixel_probe" => {
            let x = params
                .get("x")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| anyhow!("pixel_probe requires integer 'x'"))? as i32;
            let y = params
                .get("y")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| anyhow!("pixel_probe requires integer 'y'"))? as i32;
            Ok(serde_json::to_value(engine.probe_pixel(x, y)?)?)
        }
        "events" => {
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50) as usize;
            let clear = params
                .get("clear")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Ok(serde_json::to_value(engine.recent_events(limit, clear))?)
        }
        "get_guardrails" => Ok(serde_json::to_value(engine.get_guardrails())?),
        "set_guardrails" => {
            let cfg: GuardrailsConfig = serde_json::from_value(params)?;
            let applied = engine.try_set_guardrails(cfg)?;
            Ok(serde_json::to_value(applied)?)
        }
        "flight_recorder" => {
            let action = params
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("status");
            match action {
                "start" => {
                    let opts: FlightRecorderOptions = params
                        .get("options")
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()?
                        .unwrap_or_else(|| serde_json::from_value(params.clone()).unwrap_or_default());
                    Ok(serde_json::to_value(engine.flight_recorder_start(opts))?)
                }
                "stop" => Ok(serde_json::to_value(engine.flight_recorder_stop())?),
                "dump" => {
                    let last_n = params.get("last_n").and_then(|v| v.as_u64()).unwrap_or(12) as usize;
                    let max_width = params.get("max_width").and_then(|v| v.as_u64()).unwrap_or(1440) as u32;
                    Ok(serde_json::to_value(engine.flight_recorder_dump(last_n, max_width)?)?)
                }
                _ => Ok(serde_json::to_value(engine.flight_recorder_status())?),
            }
        }
        "launch_mystery" => {
            if engine.is_guardrails_locked() {
                return Err(anyhow!(
                    "launch_mystery is blocked while daemon guardrails are locked"
                ));
            }
            let level = params.get("level").and_then(|v| v.as_u64()).unwrap_or(3) as u8;
            Ok(serde_json::to_value(launch_mystery_session(level)?)?)
        }
        "mystery_status" => {
            let bus = params
                .get("bus")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("mystery_status requires 'bus'"))?;
            Ok(serde_json::to_value(query_mystery_status(bus)?)?)
        }
        "mystery_stop" => {
            if engine.is_guardrails_locked() {
                return Err(anyhow!(
                    "mystery_stop is blocked while daemon guardrails are locked"
                ));
            }
            let bus = params
                .get("bus")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("mystery_stop requires 'bus'"))?;
            stop_mystery_session(bus)?;
            Ok(json!({ "stopped": true }))
        }
        "benchmark" => {
            let iterations = params
                .get("iterations")
                .and_then(|v| v.as_u64())
                .unwrap_or(15) as usize;
            let closed_loop = params
                .get("closed_loop")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Ok(serde_json::to_value(run_benchmark(
                engine,
                iterations.clamp(3, 100),
                closed_loop,
            )?)?)
        }
        _ => Err(anyhow!("Unknown RPC method '{}'", method)),
    }
}

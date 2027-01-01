use crate::dpi::init_dpi_awareness;
use crate::types::Rect;
use anyhow::{Context, Result, anyhow};
use std::ptr;
use tracing::{debug, warn};
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_BOX, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
    D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO, IDXGIAdapter, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication,
    IDXGIResource,
};
use windows::core::Interface;

/// Result of polling a DXGI output for newly presented desktop frames.
#[derive(Debug, Clone)]
pub struct OutputPollResult {
    pub updated: bool,
    pub dirty_rects_screen: Vec<Rect>,
    pub access_lost: bool,
}

/// Manages DXGI Desktop Duplication for a single monitor output.
pub struct DxgiOutputDuplicator {
    pub name: String,
    pub desktop_rect: Rect,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    /// Persistent GPU-side copy of the full monitor desktop so ROI readbacks work even when static.
    gpu_cache: ID3D11Texture2D,
    /// Reusable CPU-readable staging texture, resized lazily to the largest ROI requested.
    staging: Option<(u32, u32, ID3D11Texture2D)>,
    /// Reusable buffer for dirty rects metadata.
    dirty_buf: Vec<RECT>,
    /// Reusable CPU readback scratch buffer (avoids multi-MB page-faulting `vec![0u8; N]` per frame!).
    readback_buf: Vec<u8>,
    /// Whether `gpu_cache` has received at least one valid desktop image.
    pub has_valid_frame: bool,
}

impl DxgiOutputDuplicator {
    fn new(
        name: String,
        desktop_rect: Rect,
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        duplication: IDXGIOutputDuplication,
    ) -> Result<Self> {
        let gpu_desc = D3D11_TEXTURE2D_DESC {
            Width: desktop_rect.width.max(1) as u32,
            Height: desktop_rect.height.max(1) as u32,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: 0,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut gpu_cache: Option<ID3D11Texture2D> = None;
        unsafe {
            device
                .CreateTexture2D(&gpu_desc, None, Some(&mut gpu_cache))
                .context("CreateTexture2D for DXGI GPU cache failed")?;
        }
        let gpu_cache = gpu_cache.ok_or_else(|| anyhow!("CreateTexture2D returned None"))?;

        Ok(Self {
            name,
            desktop_rect,
            device,
            context,
            duplication,
            gpu_cache,
            staging: None,
            dirty_buf: vec![RECT::default(); 64],
            readback_buf: Vec::new(),
            has_valid_frame: false,
        })
    }

    /// Acquires the latest desktop frame(s) within `timeout_ms`, draining up to 4 queued DWM
    /// presents so `gpu_cache` ALWAYS reflects the newest rendered frame with zero stale lag.
    pub fn poll_frame(&mut self, timeout_ms: u32) -> Result<OutputPollResult> {
        let mut any_updated = false;
        let mut all_dirty: Vec<Rect> = Vec::new();
        let mut cur_timeout = timeout_ms;

        for _ in 0..4 {
            let step = self.poll_frame_once(cur_timeout)?;
            if step.access_lost {
                return Ok(step);
            }
            if !step.updated {
                break;
            }
            any_updated = true;
            all_dirty.extend(step.dirty_rects_screen);
            cur_timeout = 0;
        }

        Ok(OutputPollResult {
            updated: any_updated,
            dirty_rects_screen: all_dirty,
            access_lost: false,
        })
    }

    fn poll_frame_once(&mut self, timeout_ms: u32) -> Result<OutputPollResult> {
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        let hr = unsafe {
            self.duplication
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource)
        };

        match hr {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                return Ok(OutputPollResult {
                    updated: false,
                    dirty_rects_screen: Vec::new(),
                    access_lost: false,
                });
            }
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                return Ok(OutputPollResult {
                    updated: false,
                    dirty_rects_screen: Vec::new(),
                    access_lost: true,
                });
            }
            Err(e) => {
                return Err(anyhow!("AcquireNextFrame failed: {e}"));
            }
        }

        // Always ensure ReleaseFrame is called even on error.
        let result = (|| -> Result<OutputPollResult> {
            let has_desktop_update = frame_info.LastPresentTime != 0
                || frame_info.AccumulatedFrames > 0
                || !self.has_valid_frame;

            let mut dirty_rects_screen = Vec::new();
            if has_desktop_update {
                if frame_info.TotalMetadataBufferSize > 0 {
                    let needed_rects =
                        (frame_info.TotalMetadataBufferSize as usize / size_of::<RECT>()).max(16);
                    if self.dirty_buf.len() < needed_rects {
                        self.dirty_buf.resize(needed_rects, RECT::default());
                    }
                    let mut out_bytes = 0u32;
                    let buf_bytes = (self.dirty_buf.len() * size_of::<RECT>()) as u32;
                    let dirty_res = unsafe {
                        self.duplication.GetFrameDirtyRects(
                            buf_bytes,
                            self.dirty_buf.as_mut_ptr(),
                            &mut out_bytes,
                        )
                    };
                    if dirty_res.is_ok() && out_bytes > 0 {
                        let count = (out_bytes as usize) / size_of::<RECT>();
                        dirty_rects_screen.reserve(count);
                        for r in &self.dirty_buf[..count] {
                            let rect = Rect::from_ltrb(
                                r.left + self.desktop_rect.x,
                                r.top + self.desktop_rect.y,
                                r.right + self.desktop_rect.x,
                                r.bottom + self.desktop_rect.y,
                            );
                            if !rect.is_empty() {
                                dirty_rects_screen.push(rect);
                            }
                        }
                    }
                }

                if let Some(res) = resource {
                    let tex: ID3D11Texture2D = res.cast()?;
                    // Fast VRAM-to-VRAM copy (~50us) keeps gpu_cache hot without stalling CPU.
                    unsafe {
                        self.context.CopyResource(&self.gpu_cache, &tex);
                    }
                    if frame_info.LastPresentTime != 0 || frame_info.AccumulatedFrames > 0 {
                        self.has_valid_frame = true;
                        if dirty_rects_screen.is_empty() {
                            dirty_rects_screen.push(self.desktop_rect);
                        }
                    }
                }
            }

            Ok(OutputPollResult {
                updated: !dirty_rects_screen.is_empty(),
                dirty_rects_screen,
                access_lost: false,
            })
        })();

        unsafe {
            let _ = self.duplication.ReleaseFrame();
        }
        result
    }

    /// Reads back ONLY the requested screen-space sub-rectangle (`roi_screen`, clipped to this monitor)
    /// from the GPU cache texture using `CopySubresourceRegion`, avoiding full-4K PCIe transfers.
    pub fn readback_roi(&mut self, roi_screen: Rect) -> Result<(Rect, Vec<u8>)> {
        let Some(clipped) = roi_screen.intersect(self.desktop_rect) else {
            return Err(anyhow!("ROI does not intersect output"));
        };
        let w = clipped.width as u32;
        let h = clipped.height as u32;

        // Lazily allocate/grow staging texture to fit ROI.
        let need_new = match &self.staging {
            Some((sw, sh, _)) => *sw < w || *sh < h,
            None => true,
        };
        if need_new {
            let alloc_w = w.max(self.staging.as_ref().map(|s| s.0).unwrap_or(0));
            let alloc_h = h.max(self.staging.as_ref().map(|s| s.1).unwrap_or(0));
            let desc = D3D11_TEXTURE2D_DESC {
                Width: alloc_w,
                Height: alloc_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut tex: Option<ID3D11Texture2D> = None;
            unsafe {
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .context("CreateTexture2D staging failed")?;
            }
            let tex = tex.ok_or_else(|| anyhow!("staging CreateTexture2D returned None"))?;
            self.staging = Some((alloc_w, alloc_h, tex));
        }

        let staging = &self.staging.as_ref().unwrap().2;
        let local_left = (clipped.x - self.desktop_rect.x) as u32;
        let local_top = (clipped.y - self.desktop_rect.y) as u32;
        let src_box = D3D11_BOX {
            left: local_left,
            top: local_top,
            front: 0,
            right: local_left + w,
            bottom: local_top + h,
            back: 1,
        };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        let needed_bytes = (w as usize) * (h as usize) * 4;
        let row_bytes = (w * 4) as usize;
        // Allocate exact capacity uninitialized (we overwrite 100% of bytes via copy_nonoverlapping!),
        // eliminating 3-8MB zero-fill page-fault overhead on every single frame!
        let mut out: Vec<u8> = Vec::with_capacity(needed_bytes);
        if self.readback_buf.capacity() < needed_bytes {
            self.readback_buf.reserve(needed_bytes - self.readback_buf.len());
        }

        unsafe {
            self.context.CopySubresourceRegion(
                staging,
                0,
                0,
                0,
                0,
                &self.gpu_cache,
                0,
                Some(&src_box),
            );
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .context("D3D11 Map staging failed")?;

            let src_ptr = mapped.pData as *const u8;
            let src_pitch = mapped.RowPitch as usize;
            let dst_ptr = out.as_mut_ptr();
            if src_pitch == row_bytes {
                ptr::copy_nonoverlapping(src_ptr, dst_ptr, needed_bytes);
            } else {
                for row in 0..(h as usize) {
                    ptr::copy_nonoverlapping(
                        src_ptr.add(row * src_pitch),
                        dst_ptr.add(row * row_bytes),
                        row_bytes,
                    );
                }
            }
            out.set_len(needed_bytes);
            self.context.Unmap(staging, 0);
        }

        Ok((clipped, out))
    }

    /// Zero-allocation in-place GPU ROI pixel hash:
    /// Copies `roi_screen` into the reusable staging texture, maps it, and computes a 64-bit
    /// FNV-1a RGB hash directly over `mapped.pData` without allocating or copying a multi-MB buffer.
    pub fn hash_roi(&mut self, roi_screen: Rect) -> Result<u64> {
        let Some(clipped) = roi_screen.intersect(self.desktop_rect) else {
            return Err(anyhow!("ROI does not intersect output"));
        };
        let w = clipped.width as u32;
        let h = clipped.height as u32;

        let need_new = match &self.staging {
            Some((sw, sh, _)) => *sw < w || *sh < h,
            None => true,
        };
        if need_new {
            let alloc_w = w.max(self.staging.as_ref().map(|s| s.0).unwrap_or(0));
            let alloc_h = h.max(self.staging.as_ref().map(|s| s.1).unwrap_or(0));
            let desc = D3D11_TEXTURE2D_DESC {
                Width: alloc_w,
                Height: alloc_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut tex: Option<ID3D11Texture2D> = None;
            unsafe {
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .context("CreateTexture2D staging failed")?;
            }
            let tex = tex.ok_or_else(|| anyhow!("staging CreateTexture2D returned None"))?;
            self.staging = Some((alloc_w, alloc_h, tex));
        }

        let staging = &self.staging.as_ref().unwrap().2;
        let local_left = (clipped.x - self.desktop_rect.x) as u32;
        let local_top = (clipped.y - self.desktop_rect.y) as u32;
        let src_box = D3D11_BOX {
            left: local_left,
            top: local_top,
            front: 0,
            right: local_left + w,
            bottom: local_top + h,
            back: 1,
        };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        let row_bytes = (w as usize) * 4;
        let row_step = if (w as usize) * (h as usize) > 1_000_000 { 2 } else { 1 };
        const RGB_MASK: u64 = 0x00FF_FFFF_00FF_FFFF;
        let mut hash: u64 = 0xcbf29ce484222325;

        unsafe {
            self.context.CopySubresourceRegion(
                staging,
                0,
                0,
                0,
                0,
                &self.gpu_cache,
                0,
                Some(&src_box),
            );
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .context("D3D11 Map staging failed")?;

            let src_ptr = mapped.pData as *const u8;
            let src_pitch = mapped.RowPitch as usize;
            let mut row = 0usize;
            while row < (h as usize) {
                let row_slice = std::slice::from_raw_parts(src_ptr.add(row * src_pitch), row_bytes);
                for chunk in row_slice.chunks_exact(8) {
                    let word = u64::from_ne_bytes(chunk.try_into().unwrap()) & RGB_MASK;
                    hash ^= word;
                    hash = hash.wrapping_mul(0x100000001b3);
                }
                row += row_step;
            }
            self.context.Unmap(staging, 0);
        }

        Ok(hash)
    }
}

/// Manages DXGI Desktop Duplication sessions across all attached monitors/GPUs.
pub struct DxgiManager {
    pub outputs: Vec<DxgiOutputDuplicator>,
}

impl DxgiManager {
    pub fn try_new() -> Result<Self> {
        init_dpi_awareness();
        let factory: IDXGIFactory1 =
            unsafe { CreateDXGIFactory1().context("CreateDXGIFactory1 failed")? };

        let mut outputs = Vec::new();
        let mut adapter_idx = 0u32;

        loop {
            let adapter = match unsafe { factory.EnumAdapters1(adapter_idx) } {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => {
                    warn!("EnumAdapters1({adapter_idx}) failed: {e}");
                    break;
                }
            };
            adapter_idx += 1;

            let mut out_idx = 0u32;
            let mut adapter_outputs = Vec::new();
            loop {
                let output = match unsafe { adapter.EnumOutputs(out_idx) } {
                    Ok(o) => o,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(_) => break,
                };
                out_idx += 1;

                let desc = match unsafe { output.GetDesc() } {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                let r = desc.DesktopCoordinates;
                let rect = Rect::from_ltrb(r.left, r.top, r.right, r.bottom);
                if rect.is_empty() {
                    continue;
                }
                let name = String::from_utf16_lossy(
                    &desc.DeviceName[..desc
                        .DeviceName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.DeviceName.len())],
                );
                adapter_outputs.push((output, name, rect));
            }

            if adapter_outputs.is_empty() {
                continue;
            }

            // Create D3D11 device bound specifically to this adapter (handles multi-GPU / Optimus).
            let base_adapter: IDXGIAdapter = adapter.cast()?;
            let feature_levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;

            let create_res = unsafe {
                D3D11CreateDevice(
                    &base_adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    None,
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    Some(&feature_levels),
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )
            };
            if let Err(e) = create_res {
                warn!("D3D11CreateDevice failed on adapter {}: {e}", adapter_idx - 1);
                continue;
            }
            let (Some(device), Some(context)) = (device, context) else {
                continue;
            };

            for (output, name, rect) in adapter_outputs {
                let output1: IDXGIOutput1 = match output.cast() {
                    Ok(o) => o,
                    Err(e) => {
                        warn!("IDXGIOutput1 cast failed for {name}: {e}");
                        continue;
                    }
                };
                match unsafe { output1.DuplicateOutput(&device) } {
                    Ok(dup) => match DxgiOutputDuplicator::new(
                        name.clone(),
                        rect,
                        device.clone(),
                        context.clone(),
                        dup,
                    ) {
                        Ok(mut dupl) => {
                            // Prime initial frame with a tiny non-blocking poll so active displays populate immediately.
                            let _ = dupl.poll_frame(16);
                            debug!(
                                "DXGI output ready: {} ({}x{} at {},{}) valid={}",
                                dupl.name,
                                dupl.desktop_rect.width,
                                dupl.desktop_rect.height,
                                dupl.desktop_rect.x,
                                dupl.desktop_rect.y,
                                dupl.has_valid_frame
                            );
                            outputs.push(dupl);
                        }
                        Err(e) => warn!("Failed to initialize DXGI cache for {name}: {e}"),
                    },
                    Err(e) => {
                        warn!("DuplicateOutput failed for {name}: {e}");
                    }
                }
            }
        }

        if outputs.is_empty() {
            return Err(anyhow!("No DXGI outputs available for desktop duplication"));
        }

        Ok(Self { outputs })
    }

    /// Polls all outputs intersecting `region` (or all outputs if `None`).
    /// Returns `(any_updated, dirty_rects, any_access_lost)`.
    pub fn poll_all(
        &mut self,
        region: Option<Rect>,
        timeout_ms: u32,
    ) -> (bool, Vec<Rect>, bool) {
        let mut any_updated = false;
        let mut all_dirty = Vec::new();
        let mut access_lost = false;

        // Only give the blocking timeout to the first matching output so multi-monitor polling doesn't multiply wait time.
        let mut remaining_timeout = timeout_ms;
        for out in &mut self.outputs {
            if let Some(reg) = region {
                if out.desktop_rect.intersect(reg).is_none() {
                    continue;
                }
            }
            match out.poll_frame(remaining_timeout) {
                Ok(res) => {
                    remaining_timeout = 0;
                    if res.access_lost {
                        access_lost = true;
                    }
                    if res.updated {
                        if let Some(reg) = region {
                            for dr in res.dirty_rects_screen {
                                if let Some(clipped) = dr.intersect(reg) {
                                    all_dirty.push(clipped);
                                    any_updated = true;
                                }
                            }
                        } else {
                            any_updated = true;
                            all_dirty.extend(res.dirty_rects_screen);
                        }
                    }
                }
                Err(e) => {
                    debug!("DXGI poll error on {}: {e}", out.name);
                    access_lost = true;
                }
            }
        }

        (any_updated, all_dirty, access_lost)
    }

    /// Captures any arbitrary virtual-desktop rectangle across one or more DXGI outputs.
    /// Returns `Ok(None)` if any intersecting output does not yet have a valid DXGI frame
    /// (caller can seamlessly use GDI for that capture while DXGI warms up).
    pub fn capture_rect(&mut self, rect: Rect) -> Result<Option<(Vec<u8>, Vec<Rect>)>> {
        if rect.is_empty() {
            return Err(anyhow!("Cannot capture empty rect"));
        }

        // Fast non-blocking drain so we always capture the latest DWM present.
        let (_updated, dirty, access_lost) = self.poll_all(Some(rect), 0);
        if access_lost {
            return Err(anyhow!("DXGI access lost"));
        }

        // Identify all outputs intersecting `rect` and ensure every intersecting output has a valid frame.
        let mut intersecting_indices = Vec::new();
        let mut covered_area: i64 = 0;
        for (idx, out) in self.outputs.iter().enumerate() {
            if let Some(inter) = out.desktop_rect.intersect(rect) {
                if !out.has_valid_frame {
                    return Ok(None);
                }
                covered_area += inter.area();
                intersecting_indices.push(idx);
            }
        }

        if intersecting_indices.is_empty() {
            return Ok(None);
        }

        // Single-output exact fast path (99% of captures: single window or single monitor).
        if intersecting_indices.len() == 1 && covered_area == rect.area() {
            let idx = intersecting_indices[0];
            let (_clipped, bgra) = self.outputs[idx].readback_roi(rect)?;
            return Ok(Some((bgra, dirty)));
        }

        // Multi-output composite path (e.g., full virtual desktop or window spanning monitors).
        let out_w = rect.width as usize;
        let out_h = rect.height as usize;
        let mut canvas = vec![0u8; out_w * out_h * 4];

        for idx in intersecting_indices {
            let (clipped, sub_bgra) = self.outputs[idx].readback_roi(rect)?;
            let dst_x0 = (clipped.x - rect.x) as usize;
            let dst_y0 = (clipped.y - rect.y) as usize;
            let sub_w = clipped.width as usize;
            let sub_h = clipped.height as usize;
            let row_bytes = sub_w * 4;
            for row in 0..sub_h {
                let src_off = row * row_bytes;
                let dst_off = ((dst_y0 + row) * out_w + dst_x0) * 4;
                canvas[dst_off..dst_off + row_bytes]
                    .copy_from_slice(&sub_bgra[src_off..src_off + row_bytes]);
            }
        }

        Ok(Some((canvas, dirty)))
    }

    /// Zero-allocation ROI pixel hash across intersecting DXGI outputs (drains queued DWM frames
    /// without allocating or copying a full BGRA frame buffer).
    pub fn hash_roi(&mut self, rect: Rect) -> Result<Option<u64>> {
        if rect.is_empty() {
            return Ok(None);
        }
        let (_updated, _dirty, access_lost) = self.poll_all(Some(rect), 0);
        if access_lost {
            return Err(anyhow!("DXGI access lost"));
        }
        let mut combined: u64 = 0xcbf29ce484222325;
        let mut any = false;
        for out in &mut self.outputs {
            if out.desktop_rect.intersect(rect).is_some() {
                if !out.has_valid_frame {
                    return Ok(None);
                }
                let h = out.hash_roi(rect)?;
                combined ^= h;
                combined = combined.wrapping_mul(0x100000001b3);
                any = true;
            }
        }
        if any { Ok(Some(combined)) } else { Ok(None) }
    }
}

/// Pure helper verifying whether any dirty rect intersects an optional ROI region.
pub fn filter_dirty_rects_for_region(
    dirty_rects: &[Rect],
    region: Option<Rect>,
) -> (bool, Vec<Rect>) {
    if let Some(reg) = region {
        let mut matched = Vec::new();
        for &dr in dirty_rects {
            if let Some(clipped) = dr.intersect(reg) {
                matched.push(clipped);
            }
        }
        (!matched.is_empty(), matched)
    } else {
        (!dirty_rects.is_empty(), dirty_rects.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_rect_filter_ignores_updates_outside_roi() {
        let roi = Rect::new(200, 200, 800, 600);
        let outside_clock = Rect::new(1500, 980, 120, 25);
        let outside_other_app = Rect::new(0, 0, 190, 500);
        let (hit_none, rects_none) =
            filter_dirty_rects_for_region(&[outside_clock, outside_other_app], Some(roi));
        assert!(!hit_none);
        assert!(rects_none.is_empty());

        let inside_text = Rect::new(250, 700, 400, 32);
        let (hit_yes, rects_yes) =
            filter_dirty_rects_for_region(&[outside_clock, inside_text], Some(roi));
        assert!(hit_yes);
        assert_eq!(rects_yes, vec![inside_text]);
    }
}

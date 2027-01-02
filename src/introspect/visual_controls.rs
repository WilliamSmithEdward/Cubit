use crate::capture::encode::RawFrame;
use crate::types::{Point, Rect, VisualControl};
use std::collections::VecDeque;

const CELL_SIZE: usize = 4;
const EDGE_LUMA_DELTA: i32 = 24;
const MIN_WIDTH: i32 = 12;
const MAX_WIDTH: i32 = 260;
const MIN_HEIGHT: i32 = 12;
const MAX_HEIGHT: i32 = 96;
const MAX_CONTROLS: usize = 48;

/// Fast (~1-3 ms on 1080p) pure-Rust visual control / unlabeled icon detector.
///
/// Scans a 4x4 cell grid over a captured BGRA frame, finds connected high-contrast
/// edge clusters of realistic UI button/icon dimensions, and filters out regions
/// already covered by OCR text or UIA leaf controls so only unlabeled visual controls
/// (toolbar icons, checkboxes, toggles, canvas buttons) are surfaced.
pub fn detect_visual_controls(
    frame: &RawFrame,
    exclude_rects: &[Rect],
) -> Vec<VisualControl> {
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w < CELL_SIZE * 4 || h < CELL_SIZE * 4 || frame.bgra.len() < w * h * 4 {
        return Vec::new();
    }

    let gw = w / CELL_SIZE;
    let gh = h / CELL_SIZE;
    let mut active = vec![false; gw * gh];

    // Compute per-cell local luma contrast (max - min across sampled pixels in each 4x4 cell).
    for cy in 0..gh {
        let py0 = cy * CELL_SIZE;
        for cx in 0..gw {
            let px0 = cx * CELL_SIZE;
            let mut min_l = 255i32;
            let mut max_l = 0i32;
            for dy in (0..CELL_SIZE).step_by(2) {
                let row = (py0 + dy) * w;
                for dx in (0..CELL_SIZE).step_by(2) {
                    let off = (row + px0 + dx) * 4;
                    let b = frame.bgra[off] as i32;
                    let g = frame.bgra[off + 1] as i32;
                    let r = frame.bgra[off + 2] as i32;
                    let luma = (r * 77 + g * 150 + b * 29) >> 8;
                    if luma < min_l {
                        min_l = luma;
                    }
                    if luma > max_l {
                        max_l = luma;
                    }
                }
            }
            if max_l - min_l >= EDGE_LUMA_DELTA {
                active[cy * gw + cx] = true;
            }
        }
    }

    // 8-neighbor BFS connected components with 1-cell bridge tolerance for icons with thin gaps.
    let mut visited = vec![false; gw * gh];
    let mut queue = VecDeque::new();
    let mut candidates: Vec<(Rect, u32)> = Vec::new();

    for sy in 0..gh {
        for sx in 0..gw {
            let start = sy * gw + sx;
            if !active[start] || visited[start] {
                continue;
            }
            visited[start] = true;
            queue.clear();
            queue.push_back((sx, sy));

            let mut min_x = sx;
            let mut max_x = sx;
            let mut min_y = sy;
            let mut max_y = sy;
            let mut cell_count = 0u32;

            while let Some((cx, cy)) = queue.pop_front() {
                cell_count += 1;
                if cx < min_x {
                    min_x = cx;
                }
                if cx > max_x {
                    max_x = cx;
                }
                if cy < min_y {
                    min_y = cy;
                }
                if cy > max_y {
                    max_y = cy;
                }

                let y_lo = cy.saturating_sub(1);
                let y_hi = (cy + 1).min(gh - 1);
                let x_lo = cx.saturating_sub(1);
                let x_hi = (cx + 1).min(gw - 1);
                for ny in y_lo..=y_hi {
                    let row = ny * gw;
                    for nx in x_lo..=x_hi {
                        let idx = row + nx;
                        if active[idx] && !visited[idx] {
                            visited[idx] = true;
                            queue.push_back((nx, ny));
                        }
                    }
                }
            }

            let rw = ((max_x - min_x + 1) * CELL_SIZE) as i32;
            let rh = ((max_y - min_y + 1) * CELL_SIZE) as i32;
            if !(MIN_WIDTH..=MAX_WIDTH).contains(&rw) || !(MIN_HEIGHT..=MAX_HEIGHT).contains(&rh) {
                continue;
            }
            let aspect = rw as f32 / rh as f32;
            if !(0.35..=8.0).contains(&aspect) {
                continue;
            }
            let bbox_cells = ((max_x - min_x + 1) * (max_y - min_y + 1)) as u32;
            let fill_ratio = cell_count as f32 / bbox_cells.max(1) as f32;
            if fill_ratio < 0.15 {
                continue;
            }

            let screen_rect = Rect::new(
                frame.rect.x + (min_x * CELL_SIZE) as i32,
                frame.rect.y + (min_y * CELL_SIZE) as i32,
                rw,
                rh,
            );
            if is_heavily_overlapped(screen_rect, exclude_rects) {
                continue;
            }
            candidates.push((screen_rect, cell_count));
        }
    }

    // Sort deterministically top-to-bottom, left-to-right (quantized by 16px rows).
    candidates.sort_by_key(|(r, _)| (r.y / 16, r.x));
    candidates.truncate(MAX_CONTROLS);

    candidates
        .into_iter()
        .enumerate()
        .map(|(i, (rect, _))| {
            let aspect = rect.width as f32 / rect.height.max(1) as f32;
            let kind = if (0.65..=1.55).contains(&aspect) && rect.width <= 64 && rect.height <= 64 {
                "icon_button"
            } else if aspect > 1.55 && rect.height <= 56 {
                "wide_button"
            } else {
                "visual_control"
            };
            VisualControl {
                ref_id: format!("@v{}", i + 1),
                kind: kind.to_string(),
                rect,
                center: Point::new(rect.x + rect.width / 2, rect.y + rect.height / 2),
            }
        })
        .collect()
}

fn is_heavily_overlapped(rect: Rect, excludes: &[Rect]) -> bool {
    let area = (rect.width as i64 * rect.height as i64).max(1);
    for ex in excludes {
        if let Some(inter) = rect.intersect(*ex) {
            let inter_area = inter.width as i64 * inter.height as i64;
            if inter_area * 100 >= area * 40 {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw_box(bgra: &mut [u8], fw: usize, x: usize, y: usize, w: usize, h: usize, rgb: [u8; 3]) {
        for py in y..(y + h) {
            for px in x..(x + w) {
                let is_border = py < y + 2 || py + 2 >= y + h || px < x + 2 || px + 2 >= x + w;
                if is_border {
                    let off = (py * fw + px) * 4;
                    bgra[off] = rgb[2];
                    bgra[off + 1] = rgb[1];
                    bgra[off + 2] = rgb[0];
                    bgra[off + 3] = 255;
                }
            }
        }
    }

    #[test]
    fn detects_unlabeled_icon_and_wide_button_while_excluding_ocr_regions() {
        let fw = 320usize;
        let fh = 120usize;
        let mut bgra = vec![20u8; fw * fh * 4];
        for px in bgra.chunks_exact_mut(4) {
            px[3] = 255;
        }
        // Unlabeled 24x24 icon button at (20, 20)
        draw_box(&mut bgra, fw, 20, 20, 24, 24, [230, 230, 230]);
        // Unlabeled 96x28 wide button at (80, 20)
        draw_box(&mut bgra, fw, 80, 20, 96, 28, [120, 200, 255]);
        // Labeled button at (210, 20) that overlaps an OCR/UIA exclude rect
        draw_box(&mut bgra, fw, 210, 20, 32, 24, [240, 180, 80]);

        let frame = RawFrame {
            rect: Rect::new(100, 50, fw as i32, fh as i32),
            width: fw as u32,
            height: fh as u32,
            bgra,
            seq: 1,
            dirty_rects: Vec::new(),
            backend: "test",
        };
        let excludes = vec![Rect::new(100 + 208, 50 + 18, 36, 28)];
        let controls = detect_visual_controls(&frame, &excludes);

        assert_eq!(controls.len(), 2, "controls={controls:?}");
        assert_eq!(controls[0].ref_id, "@v1");
        assert_eq!(controls[0].kind, "icon_button");
        assert!((controls[0].center.x - 132).abs() <= 4);
        assert_eq!(controls[1].ref_id, "@v2");
        assert_eq!(controls[1].kind, "wide_button");
        assert!((controls[1].center.x - 228).abs() <= 4);
    }
}

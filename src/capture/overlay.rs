use crate::types::{AxNode, Rect};

/// Compact 5x7 crisp bitmap font (ASCII 32..=126) for zero-dependency, sub-0.1ms badge rendering.
/// Each byte encodes a 5-bit row (MSB in bit 4 down to bit 0).
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '#' => [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00],
    }
}

#[inline]
fn set_px_rgb(bgra: &mut [u8], w: u32, h: u32, x: i32, y: i32, rgb: [u8; 3]) {
    if x < 0 || y < 0 || x >= w as i32 || y >= h as i32 {
        return;
    }
    let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
    bgra[idx] = rgb[2];
    bgra[idx + 1] = rgb[1];
    bgra[idx + 2] = rgb[0];
    bgra[idx + 3] = 255;
}

#[inline]
fn blend_px_rgb(bgra: &mut [u8], w: u32, h: u32, x: i32, y: i32, rgb: [u8; 3], alpha: u16) {
    if x < 0 || y < 0 || x >= w as i32 || y >= h as i32 {
        return;
    }
    let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
    let inv = 256 - alpha;
    bgra[idx] = ((bgra[idx] as u16 * inv + rgb[2] as u16 * alpha) >> 8) as u8;
    bgra[idx + 1] = ((bgra[idx + 1] as u16 * inv + rgb[1] as u16 * alpha) >> 8) as u8;
    bgra[idx + 2] = ((bgra[idx + 2] as u16 * inv + rgb[0] as u16 * alpha) >> 8) as u8;
    bgra[idx + 3] = 255;
}

fn fill_rect(bgra: &mut [u8], w: u32, h: u32, r: Rect, rgb: [u8; 3]) {
    let x0 = r.x.max(0);
    let y0 = r.y.max(0);
    let x1 = r.right().min(w as i32);
    let y1 = r.bottom().min(h as i32);
    for y in y0..y1 {
        for x in x0..x1 {
            set_px_rgb(bgra, w, h, x, y, rgb);
        }
    }
}

fn stroke_rect(bgra: &mut [u8], w: u32, h: u32, r: Rect, rgb: [u8; 3], thickness: i32) {
    if r.is_empty() {
        return;
    }
    let t = thickness.max(1);
    for i in 0..t {
        let x0 = r.x + i;
        let y0 = r.y + i;
        let x1 = r.right() - 1 - i;
        let y1 = r.bottom() - 1 - i;
        if x0 > x1 || y0 > y1 {
            break;
        }
        for x in x0..=x1 {
            set_px_rgb(bgra, w, h, x, y0, rgb);
            set_px_rgb(bgra, w, h, x, y1, rgb);
        }
        for y in y0..=y1 {
            set_px_rgb(bgra, w, h, x0, y, rgb);
            set_px_rgb(bgra, w, h, x1, y, rgb);
        }
    }
}

/// Draws a crisp high-contrast label badge onto a BGRA buffer.
pub fn draw_label_badge(
    bgra: &mut [u8],
    w: u32,
    h: u32,
    x: i32,
    y: i32,
    text: &str,
    bg_rgb: [u8; 3],
    fg_rgb: [u8; 3],
) -> Rect {
    let pad_x = 3;
    let pad_y = 2;
    let char_w = 6;
    let char_h = 7;
    let bw = (text.len() as i32) * char_w + pad_x * 2 - 1;
    let bh = char_h + pad_y * 2;
    let bx = x.clamp(0, (w as i32 - bw).max(0));
    let by = y.clamp(0, (h as i32 - bh).max(0));
    let badge = Rect::new(bx, by, bw, bh);

    fill_rect(bgra, w, h, badge, bg_rgb);
    stroke_rect(bgra, w, h, badge, [255, 255, 255], 1);

    let mut cx = bx + pad_x;
    let cy = by + pad_y;
    for ch in text.chars() {
        let g = glyph_5x7(ch);
        for (ry, bits) in g.iter().enumerate() {
            for rx in 0..5 {
                if (bits & (1 << (4 - rx))) != 0 {
                    set_px_rgb(bgra, w, h, cx + rx, cy + ry as i32, fg_rgb);
                }
            }
        }
        cx += char_w;
    }
    badge
}

/// Distinct, high-contrast color palette per semantic control type for Set-of-Marks (SoM).
fn color_for_control(control_type: &str) -> [u8; 3] {
    match control_type {
        "Button" | "SplitButton" => [220, 48, 48],
        "Edit" | "Document" => [32, 145, 240],
        "Hyperlink" => [138, 60, 230],
        "MenuItem" | "ListItem" | "TreeItem" | "TabItem" => [24, 165, 88],
        "CheckBox" | "RadioButton" | "ComboBox" => [224, 128, 20],
        _ => [180, 50, 140],
    }
}

/// Draws Set-of-Marks (SoM) bounding boxes and numbered badges (`e1`, `e2`...) matching `AxNode::ref_id`.
pub fn draw_som_overlay(
    bgra: &mut [u8],
    width: u32,
    height: u32,
    capture_rect: Rect,
    nodes: &[AxNode],
) {
    let mut placed_badges: Vec<Rect> = Vec::with_capacity(nodes.len().min(128));

    for node in nodes {
        let Some(ref_id) = &node.ref_id else {
            continue;
        };
        if node.is_offscreen || node.rect.is_empty() {
            continue;
        }
        let Some(visible) = node.rect.intersect(capture_rect) else {
            continue;
        };
        // Skip full-window wrappers so we don't draw a box around the entire screenshot.
        if visible.width >= capture_rect.width - 6 && visible.height >= capture_rect.height - 6 {
            continue;
        }

        let local = Rect::new(
            visible.x - capture_rect.x,
            visible.y - capture_rect.y,
            visible.width,
            visible.height,
        );
        let color = color_for_control(&node.control_type);
        stroke_rect(bgra, width, height, local, color, 2);

        // Compact numeric label: "@e14" -> "14"
        let short_label = ref_id.trim_start_matches("@e");
        let mut bx = local.x;
        let mut by = if local.y >= 12 { local.y - 11 } else { local.y };

        // Lightweight overlap avoidance so tightly packed toolbar buttons stay legible.
        for _ in 0..4 {
            let probe = Rect::new(bx, by, (short_label.len() as i32) * 6 + 6, 11);
            if placed_badges.iter().any(|b| b.intersect(probe).is_some()) {
                bx += 14;
                if bx + 20 > width as i32 {
                    bx = local.x;
                    by += 12;
                }
            } else {
                break;
            }
        }

        let placed = draw_label_badge(
            bgra,
            width,
            height,
            bx,
            by,
            short_label,
            color,
            [255, 255, 255],
        );
        placed_badges.push(placed);
    }
}

/// Draws a subtle physical-pixel coordinate grid + axis labels (ideal for canvas/game/non-UIA surfaces).
pub fn draw_grid_overlay(bgra: &mut [u8], width: u32, height: u32, capture_rect: Rect) {
    let step = if width >= 1600 { 200 } else { 100 };
    let line_rgb = [0, 220, 255];

    // Vertical lines
    let first_x = ((capture_rect.x + step - 1) / step) * step;
    let mut sx = first_x;
    while sx < capture_rect.right() {
        let lx = sx - capture_rect.x;
        for ly in 0..(height as i32) {
            if ly % 4 != 0 {
                blend_px_rgb(bgra, width, height, lx, ly, line_rgb, 72);
            }
        }
        draw_label_badge(
            bgra,
            width,
            height,
            lx + 2,
            2,
            &sx.to_string(),
            [16, 24, 32],
            [160, 245, 255],
        );
        sx += step;
    }

    // Horizontal lines
    let first_y = ((capture_rect.y + step - 1) / step) * step;
    let mut sy = first_y;
    while sy < capture_rect.bottom() {
        let ly = sy - capture_rect.y;
        for lx in 0..(width as i32) {
            if lx % 4 != 0 {
                blend_px_rgb(bgra, width, height, lx, ly, line_rgb, 72);
            }
        }
        draw_label_badge(
            bgra,
            width,
            height,
            2,
            ly + 2,
            &sy.to_string(),
            [16, 24, 32],
            [160, 245, 255],
        );
        sy += step;
    }
}

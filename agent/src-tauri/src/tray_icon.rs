// Tray-icon variants. The agent's tray icon serves as a low-friction
// state indicator: ready (default) vs. TPM-unavailable (badged).
//
// We render the variants at startup by reading the bundled tray PNG
// (icons/tray-256.png), decoding to RGBA, optionally compositing a
// solid red dot in the bottom-right corner, and handing the raw RGBA
// to `tauri::image::Image::new_owned`. Keeping the rendering at runtime
// means we don't ship a second `.ico` (which requires external tooling
// to generate cleanly) and don't drift the two icon files out of sync.
//
// Tauri 2's `Image` constructor takes raw RGBA bytes — it's not a PNG
// container. Decoding via the `image` crate at startup costs ~1ms,
// which we eat once per agent launch.
//
// We do NOT use `tauri::image::Image::from_path`: that path would
// re-read the icon at runtime, which is wrong for two reasons —
// (1) the icon is in `agent/src-tauri/icons/`, not in any OS directory
// the agent has stable access to, and (2) embedding via `include_bytes!`
// keeps the binary self-contained.

use image::{ImageBuffer, ImageFormat, Rgba, RgbaImage};
use tauri::image::Image;

/// PNG bytes of the base tray icon, embedded at compile time so the
/// runtime never has to look at the filesystem. The 256×256 source is
/// what the bundle config uses for the tray; Windows will downscale it
/// to 16/24/32 as needed.
const BASE_TRAY_PNG: &[u8] = include_bytes!("../icons/tray-256.png");

/// Render the default tray icon (no badge).
pub fn default_icon() -> Result<Image<'static>, String> {
    let rgba = decode_base()?;
    let (w, h) = (rgba.width(), rgba.height());
    Ok(Image::new_owned(rgba.into_raw(), w, h))
}

/// Render the TPM-unavailable tray icon: base icon + a solid red dot
/// in the bottom-right quadrant. The dot is sized to remain legible at
/// 16×16 and 32×32 (Windows tray downscales to those sizes).
pub fn tpm_unavailable_icon() -> Result<Image<'static>, String> {
    let base = decode_base()?;
    let badged = composite_red_dot(base);
    let (w, h) = (badged.width(), badged.height());
    Ok(Image::new_owned(badged.into_raw(), w, h))
}

fn decode_base() -> Result<RgbaImage, String> {
    Ok(
        image::load_from_memory_with_format(BASE_TRAY_PNG, ImageFormat::Png)
            .map_err(|e| format!("decode base tray PNG: {e}"))?
            .to_rgba8(),
    )
}

/// Composite a solid red circle in the bottom-right corner of `img`.
/// Geometry: dot radius = 16% of icon edge, with 8% padding from the
/// right and bottom edges. That keeps the dot in the corner (not
/// floating in the middle of the icon) at every Windows-tray size
/// (16/24/32) without obscuring the brand mark in the center.
/// A white outline ring keeps the dot legible against dark Win11
/// taskbar backgrounds.
fn composite_red_dot(mut img: RgbaImage) -> RgbaImage {
    let (w, h) = (img.width(), img.height());
    let edge = w.min(h) as f32;
    let radius = edge * 0.16;
    let pad = edge * 0.08;
    // Center the dot so its right edge sits `pad` away from the icon's
    // right edge; same for the bottom.
    let cx = w as f32 - pad - radius;
    let cy = h as f32 - pad - radius;
    // Outline thickness scales with icon size to stay visible at 16×16.
    let ring_thickness = (edge * 0.04).max(1.0);

    let red = Rgba([0xE5u8, 0x3Eu8, 0x3Eu8, 0xFFu8]);
    let ring = Rgba([0xFFu8, 0xFFu8, 0xFFu8, 0xFFu8]);

    for y in 0..h {
        for x in 0..w {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let d = (dx * dx + dy * dy).sqrt();
            if d <= radius {
                img.put_pixel(x, y, red);
            } else if d <= radius + ring_thickness {
                img.put_pixel(x, y, ring);
            }
        }
    }

    let buf: ImageBuffer<Rgba<u8>, Vec<u8>> = img;
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_icon_decodes() {
        default_icon().expect("default tray icon decodes");
    }

    #[test]
    fn tpm_unavailable_icon_decodes() {
        tpm_unavailable_icon().expect("badged tray icon decodes");
    }

    #[test]
    fn red_dot_is_in_bottom_right_quadrant() {
        let base = decode_base().expect("decode");
        let original_top_left = *base.get_pixel(2, 2);
        let badged = composite_red_dot(base);
        let (w, h) = (badged.width(), badged.height());
        // Sample a point well inside the dot.
        let dot_x = (w as f32 * 0.85) as u32;
        let dot_y = (h as f32 * 0.85) as u32;
        let sampled = *badged.get_pixel(dot_x, dot_y);
        assert!(
            sampled.0[0] > 0xC0 && sampled.0[1] < 0x60 && sampled.0[2] < 0x60,
            "expected red-ish pixel at ({dot_x},{dot_y}), got {:?}",
            sampled.0
        );
        assert_eq!(
            *badged.get_pixel(2, 2),
            original_top_left,
            "top-left should be untouched"
        );
    }
}

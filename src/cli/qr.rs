//! Terminal rendering of QR codes.
use anyhow::{Result, anyhow};
use qrcode::{Color, EcLevel, QrCode};

const QUIET_ZONE: i32 = 4;

enum Format {
    /// Two rows of modules per line of text.
    HalfBlocks,
    FullBlocks,
    Ascii,
}

fn detect_format() -> Format {
    if !cfg!(target_os = "linux") {
        return Format::HalfBlocks;
    }
    let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !(locale.contains("utf-8") || locale.contains("utf8")) {
        Format::Ascii
    } else if std::env::var("TERM").is_ok_and(|term| term == "linux") {
        Format::FullBlocks
    } else {
        Format::HalfBlocks
    }
}

/// Render `text` with printed characters for the light modules, which suits a
/// dark terminal; scanners also accept the inverse.
pub fn render(text: &str) -> Result<String> {
    let code = QrCode::with_error_correction_level(text, EcLevel::M)
        .map_err(|error| anyhow!("can't make a QR code of the address: {error}"))?;
    let width = code.width() as i32;
    let light = |x: i32, y: i32| {
        let inside = (0..width).contains(&x) && (0..width).contains(&y);
        !inside || code[(x as usize, y as usize)] == Color::Light
    };
    let format = detect_format();
    let range = -QUIET_ZONE..width + QUIET_ZONE;
    let mut out = String::new();
    let step = if matches!(format, Format::HalfBlocks) {
        2
    } else {
        1
    };
    for y in range.clone().step_by(step) {
        for x in range.clone() {
            out.push_str(match format {
                Format::HalfBlocks => match (light(x, y), light(x, y + 1)) {
                    (true, true) => "█",
                    (true, false) => "▀",
                    (false, true) => "▄",
                    (false, false) => " ",
                },
                Format::FullBlocks if light(x, y) => "██",
                Format::Ascii if light(x, y) => "##",
                _ => "  ",
            });
        }
        out.push('\n');
    }
    Ok(out)
}

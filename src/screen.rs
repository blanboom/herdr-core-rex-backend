//! Convert Rex snapshots to VT bytes accepted by unmodified Herdr.
use anyhow::{Result, ensure};
use base64::Engine as _;
use ghostty_sys::*;
use std::{ffi::c_void, ptr};
const SNAPSHOT_TAGS: std::ops::RangeInclusive<u16> = 1..=10;
const SNAPSHOT_FINISH: u16 = 6;
/// What a snapshot may take to import (Rex's own bound).
const MAX_SNAPSHOT_BYTES: usize = 64 << 20;
/// What a snapshot's screen may hold.
const MAX_SNAPSHOT_CELLS: usize = 65_536;

/// The snapshot with records of unknown tags left out, as newer Ghostty
/// decoders skip them: each is checked (CRC32C) first, so a damaged one still
/// fails. Known records stay byte for byte, for Ghostty to validate.
fn known_snapshot_records(bytes: &[u8]) -> anyhow::Result<std::borrow::Cow<'_, [u8]>> {
    use anyhow::{Context, ensure};
    ensure!(
        bytes.len() <= MAX_SNAPSHOT_BYTES,
        "the snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes"
    );
    ensure!(
        bytes.len() >= 10 && &bytes[..8] == b"GHOSTSNP",
        "not a Ghostty snapshot"
    );
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    ensure!(
        version == 1,
        "unsupported Ghostty snapshot version {version}"
    );
    let mut known: Option<Vec<u8>> = None;
    let mut at = 10;
    loop {
        ensure!(bytes.len() - at >= 10, "truncated snapshot record");
        let header = &bytes[at..at + 10];
        let tag = u16::from_le_bytes([header[0], header[1]]);
        let len = u32::from_le_bytes([header[2], header[3], header[4], header[5]]) as usize;
        let end = (at + 10)
            .checked_add(len)
            .filter(|end| *end <= bytes.len())
            .context("truncated snapshot record")?;
        if SNAPSHOT_TAGS.contains(&tag) {
            if let Some(known) = &mut known {
                known.extend_from_slice(&bytes[at..end]);
            }
        } else {
            let crc = u32::from_le_bytes([header[6], header[7], header[8], header[9]]);
            ensure!(
                crc32c(&[&header[..6], &bytes[at + 10..end]]) == crc,
                "snapshot record {tag} fails its checksum"
            );
            known.get_or_insert_with(|| bytes[..at].to_vec());
        }
        at = end;
        if tag == SNAPSHOT_FINISH {
            break;
        }
    }
    ensure!(at == bytes.len(), "bytes follow the snapshot's FINISH");
    Ok(known.map_or(std::borrow::Cow::Borrowed(bytes), std::borrow::Cow::Owned))
}

/// CRC32C (Castagnoli), as Ghostty's snapshot records use.
fn crc32c(parts: &[&[u8]]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut v = i as u32;
            let mut bit = 0;
            while bit < 8 {
                v = if v & 1 == 0 {
                    v >> 1
                } else {
                    (v >> 1) ^ 0x82f6_3b78
                };
                bit += 1;
            }
            table[i] = v;
            i += 1;
        }
        table
    };
    let mut crc = u32::MAX;
    for b in parts.iter().flat_map(|p| p.iter()) {
        crc = (crc >> 8) ^ TABLE[((crc ^ u32::from(*b)) & 0xff) as usize];
    }
    !crc
}

/// Restores a terminal from a whole snapshot with Ghostty's decoder, which
/// validates every record (checksums, order, counts, contents).
fn decode_snapshot(bytes: &[u8]) -> anyhow::Result<GhosttyTerminal> {
    unsafe {
        let mut decoder: GhosttySnapshotDecoder = std::ptr::null_mut();
        let r = ghostty_snapshot_decoder_new_buf(
            std::ptr::null(),
            &mut decoder,
            bytes.as_ptr(),
            bytes.len(),
        );
        anyhow::ensure!(
            r == GHOSTTY_SUCCESS && !decoder.is_null(),
            "cannot start decoding the snapshot ({r})"
        );
        let mut term: GhosttyTerminal = std::ptr::null_mut();
        let r = ghostty_snapshot_decoder_decode(decoder, &mut term);
        let mut used = 0usize;
        let offset = ghostty_snapshot_decoder_get(
            decoder,
            GHOSTTY_SNAPSHOT_DECODER_DATA_SOURCE_OFFSET,
            &mut used as *mut _ as *mut c_void,
        );
        ghostty_snapshot_decoder_free(decoder);
        if r != GHOSTTY_SUCCESS || term.is_null() {
            anyhow::bail!("invalid snapshot ({r})");
        }
        if offset != GHOSTTY_SUCCESS || used != bytes.len() {
            ghostty_terminal_free(term);
            anyhow::bail!(
                "the snapshot decoder stopped at byte {used} of {}",
                bytes.len()
            );
        }
        Ok(term)
    }
}

struct Terminal(GhosttyTerminal);
impl Drop for Terminal {
    fn drop(&mut self) {
        unsafe { ghostty_terminal_free(self.0) };
    }
}
fn check(r: GhosttyResult, what: &str) -> Result<()> {
    ensure!(r == GHOSTTY_SUCCESS, "{what}: libghostty error {r}");
    Ok(())
}
fn allocated(call: impl FnOnce(*mut *mut u8, *mut usize) -> GhosttyResult) -> Result<Vec<u8>> {
    let (mut p, mut n) = (ptr::null_mut(), 0);
    check(call(&mut p, &mut n), "format terminal")?;
    let bytes = if n == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(p, n).to_vec() }
    };
    unsafe { ghostty_free(ptr::null(), p, n) };
    Ok(bytes)
}
fn format(term: GhosttyTerminal, emit: GhosttyFormatterFormat, extras: bool) -> Result<Vec<u8>> {
    format_selected(term, emit, extras, None)
}

fn format_selected(
    term: GhosttyTerminal,
    emit: GhosttyFormatterFormat,
    extras: bool,
    selection: Option<&GhosttySelection>,
) -> Result<Vec<u8>> {
    let mut f = ptr::null_mut();
    check(
        unsafe { ghostty_formatter_terminal_new(ptr::null(), &mut f, term) },
        "create formatter",
    )?;
    let emit_value = emit;
    check(
        unsafe {
            ghostty_formatter_set(
                f,
                GHOSTTY_FORMATTER_OPT_EMIT,
                &emit_value as *const _ as *const c_void,
            )
        },
        "set formatter output",
    )?;
    // VT repaints must keep their trailing blank rows: omitting them scrolls
    // the replay too little and moves the preceding screen upward.
    let trim = emit == GHOSTTY_FORMATTER_FORMAT_PLAIN;
    check(
        unsafe {
            ghostty_formatter_set(
                f,
                GHOSTTY_FORMATTER_OPT_TRIM,
                &trim as *const _ as *const c_void,
            )
        },
        "set formatter trimming",
    )?;
    let extras_value = if extras {
        GHOSTTY_FORMATTER_EXTRAS_ALL
    } else {
        GHOSTTY_FORMATTER_EXTRAS_NONE
    };
    check(
        unsafe {
            ghostty_formatter_set(
                f,
                GHOSTTY_FORMATTER_OPT_EXTRAS,
                &extras_value as *const _ as *const c_void,
            )
        },
        "set formatter extras",
    )?;
    if let Some(selection) = selection {
        check(
            unsafe {
                ghostty_formatter_set(
                    f,
                    GHOSTTY_FORMATTER_OPT_SELECTION,
                    selection as *const _ as *const c_void,
                )
            },
            "set formatter selection",
        )?;
    }
    let out = allocated(|p, n| unsafe { ghostty_formatter_format_alloc(f, ptr::null(), p, n) });
    unsafe { ghostty_formatter_free(f) };
    out
}

fn without_screen_switches(bytes: &[u8]) -> Vec<u8> {
    // The formatter's independent 47/1047/1049 bits can disagree with the
    // actual screen. Choose it explicitly above; synchronized output belongs
    // to the old display and must not freeze a new one.
    let skip: &[&[u8]] = &[b"\x1b[?47h", b"\x1b[?1047h", b"\x1b[?1049h", b"\x1b[?2026h"];
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if let Some(seq) = skip.iter().find(|s| bytes[at..].starts_with(s)) {
            at += seq.len();
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    out
}

fn grid_ref(term: GhosttyTerminal, tag: GhosttyPointTag, x: u16, y: u32) -> Option<GhosttyGridRef> {
    let point = GhosttyPoint {
        tag,
        value: GhosttyPointValue {
            coordinate: GhosttyPointCoordinate { x, y },
        },
    };
    let mut out = GhosttyGridRef::default();
    (unsafe { ghostty_terminal_grid_ref(term, point, &mut out) } == GHOSTTY_SUCCESS).then_some(out)
}

fn selection(
    term: GhosttyTerminal,
    tag: GhosttyPointTag,
    start: (u16, u32),
    end: (u16, u32),
) -> Option<GhosttySelection> {
    Some(GhosttySelection {
        start: grid_ref(term, tag, start.0, start.1)?,
        end: grid_ref(term, tag, end.0, end.1)?,
        rectangle: false,
    })
}

/// The stock attach repaint: up to `history` scrollback rows, then exactly
/// the active viewport. Keeping this as two paints is deliberate; it matches
/// herdr-core's non-reflow repaint rather than dumping the whole scrollback.
fn paint_screen_vt(term: GhosttyTerminal, history: usize) -> Result<Vec<u8>> {
    let cols = terminal_data::<u16>(term, GHOSTTY_TERMINAL_DATA_COLS)
        .unwrap_or(80)
        .max(1);
    let rows = terminal_data::<u16>(term, GHOSTTY_TERMINAL_DATA_ROWS)
        .unwrap_or(24)
        .max(1);
    let active = terminal_data::<GhosttyTerminalScreen>(term, GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN)
        .unwrap_or(GHOSTTY_TERMINAL_SCREEN_PRIMARY);
    let available =
        terminal_data::<usize>(term, GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS).unwrap_or(0);
    let mut out = Vec::new();
    if available > 0 && active == GHOSTTY_TERMINAL_SCREEN_PRIMARY {
        let available = u32::try_from(available).unwrap_or(u32::MAX);
        let history = u32::try_from(history).unwrap_or(u32::MAX);
        let from = available.saturating_sub(history);
        if from < available
            && let Some(sel) = selection(
                term,
                GHOSTTY_POINT_TAG_HISTORY,
                (0, from),
                (cols - 1, available - 1),
            )
        {
            out.extend(without_screen_switches(&format_selected(
                term,
                GHOSTTY_FORMATTER_FORMAT_VT,
                false,
                Some(&sel),
            )?));
            out.extend(b"\x1b[0m\r");
            out.extend(std::iter::repeat_n(b'\n', usize::from(rows)));
            out.extend(b"\x1b[H\x1b[2J");
        }
    }
    if let Some(sel) = selection(
        term,
        GHOSTTY_POINT_TAG_ACTIVE,
        (0, 0),
        (cols - 1, u32::from(rows - 1)),
    ) {
        out.extend(without_screen_switches(&format_selected(
            term,
            GHOSTTY_FORMATTER_FORMAT_VT,
            true,
            Some(&sel),
        )?));
    }
    Ok(out)
}
fn placement_data<T: Default>(
    it: GhosttyKittyGraphicsPlacementIterator,
    data: GhosttyKittyGraphicsPlacementData,
) -> Option<T> {
    let mut out = T::default();
    ((unsafe { ghostty_kitty_graphics_placement_get(it, data, &mut out as *mut _ as *mut c_void) })
        == GHOSTTY_SUCCESS)
        .then_some(out)
}

fn image_data<T: Default>(
    image: GhosttyKittyGraphicsImage,
    data: GhosttyKittyGraphicsImageData,
) -> Option<T> {
    let mut out = T::default();
    ((unsafe { ghostty_kitty_graphics_image_get(image, data, &mut out as *mut _ as *mut c_void) })
        == GHOSTTY_SUCCESS)
        .then_some(out)
}

fn terminal_data<T: Default>(term: GhosttyTerminal, data: GhosttyTerminalData) -> Option<T> {
    let mut out = T::default();
    ((unsafe { ghostty_terminal_get(term, data, &mut out as *mut _ as *mut c_void) })
        == GHOSTTY_SUCCESS)
        .then_some(out)
}

fn private_mode(term: GhosttyTerminal, mode: u16) -> bool {
    let mut value = GhosttyTerminalModeConfig {
        mode: mode | 0x8000,
        value: false,
    };
    (unsafe {
        ghostty_terminal_get(
            term,
            GHOSTTY_TERMINAL_DATA_MODE,
            &mut value as *mut _ as *mut c_void,
        )
    }) == GHOSTTY_SUCCESS
        && value.value
}

fn kitty_image_ref(id: u32, number: u32) -> String {
    if number == 0 {
        format!("i={id}")
    } else {
        format!("I={number}")
    }
}

fn write_kitty_upload(
    out: &mut Vec<u8>,
    id: u32,
    number: u32,
    format: GhosttyKittyImageFormat,
    width: u32,
    height: u32,
    pixels: &[u8],
) -> bool {
    let (f, bytes_per_pixel) = match format {
        GHOSTTY_KITTY_IMAGE_FORMAT_RGB => (24, 3),
        GHOSTTY_KITTY_IMAGE_FORMAT_RGBA => (32, 4),
        _ => return false,
    };
    let expected_len = usize::try_from(width)
        .ok()
        .zip(usize::try_from(height).ok())
        .and_then(|(w, h)| w.checked_mul(h))
        .and_then(|cells| cells.checked_mul(bytes_per_pixel));
    if width == 0 || height == 0 || pixels.is_empty() || expected_len != Some(pixels.len()) {
        return false;
    }
    const RAW_CHUNK: usize = 3072; // Exactly 4096 base64 bytes per Kitty chunk.
    let chunks: Vec<&[u8]> = pixels.chunks(RAW_CHUNK).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let more = i + 1 < chunks.len();
        let header = if i == 0 {
            let image_ref = kitty_image_ref(id, number);
            format!(
                "a=t,f={f},{image_ref},s={width},v={height},q=2{}",
                if more { ",m=1" } else { "" }
            )
        } else {
            format!("m={},q=2", u8::from(more))
        };
        out.extend(b"\x1b_G");
        out.extend(header.as_bytes());
        out.push(b';');
        out.extend(
            base64::engine::general_purpose::STANDARD
                .encode(chunk)
                .as_bytes(),
        );
        out.extend(b"\x1b\\");
    }
    true
}

/// Crop the source pixels hidden in whole rows or columns above or left of
/// the viewport. The first cell shows less of the image when the placement
/// has a pixel offset; later cells are whole. Kitty scales the source evenly
/// across the rendered pixels, whatever combination of sizing keys was used.
fn hidden_source_pixels(
    source_len: u32,
    rendered_len: u32,
    clip: u32,
    cell_len: u32,
    cell_offset: u32,
) -> u32 {
    if clip == 0 || source_len == 0 {
        return 0;
    }
    let first = u64::from(cell_len.saturating_sub(cell_offset));
    let rest = u64::from(clip - 1).saturating_mul(u64::from(cell_len));
    let hidden = first.saturating_add(rest);
    let scaled = if rendered_len > 0 {
        u64::from(source_len).saturating_mul(hidden) / u64::from(rendered_len)
    } else {
        hidden
    };
    scaled.min(u64::from(source_len)) as u32
}

/// Re-upload direct images from a decoded snapshot and place their visible,
/// non-virtual rectangles. This is a repaint, not a program query: q=2 keeps
/// the viewer silent because Rex owns the answer to the original program.
fn kitty_replay_vt(term: GhosttyTerminal) -> Vec<u8> {
    let mut body = Vec::new();
    unsafe {
        let mut graphics: GhosttyKittyGraphics = ptr::null_mut();
        if ghostty_terminal_get(
            term,
            GHOSTTY_TERMINAL_DATA_KITTY_GRAPHICS,
            &mut graphics as *mut _ as *mut c_void,
        ) != GHOSTTY_SUCCESS
            || graphics.is_null()
        {
            return body;
        }
        let mut it: GhosttyKittyGraphicsPlacementIterator = ptr::null_mut();
        if ghostty_kitty_graphics_placement_iterator_new(ptr::null(), &mut it) != GHOSTTY_SUCCESS {
            return body;
        }
        if ghostty_kitty_graphics_get(
            graphics,
            GHOSTTY_KITTY_GRAPHICS_DATA_PLACEMENT_ITERATOR,
            &mut it as *mut _ as *mut c_void,
        ) == GHOSTTY_SUCCESS
        {
            let mut uploaded = std::collections::BTreeSet::new();
            while ghostty_kitty_graphics_placement_next(it) {
                if placement_data::<bool>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_IS_VIRTUAL)
                    .unwrap_or(true)
                {
                    continue;
                }
                let Some(id) =
                    placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_IMAGE_ID)
                else {
                    continue;
                };
                let image = ghostty_kitty_graphics_image(graphics, id);
                if image.is_null() {
                    continue;
                }
                let mut info = GhosttyKittyGraphicsPlacementRenderInfo {
                    size: std::mem::size_of::<GhosttyKittyGraphicsPlacementRenderInfo>(),
                    ..Default::default()
                };
                if ghostty_kitty_graphics_placement_render_info(it, image, term, &mut info)
                    != GHOSTTY_SUCCESS
                    || !info.viewport_visible
                    || info.grid_cols == 0
                    || info.grid_rows == 0
                    || info.source_width == 0
                    || info.source_height == 0
                {
                    continue;
                }
                if !uploaded.contains(&id) {
                    let (Some(format), Some(width), Some(height), Some(pixels)) = (
                        image_data::<GhosttyKittyImageFormat>(
                            image,
                            GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_FORMAT,
                        ),
                        image_data::<u32>(image, GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_WIDTH),
                        image_data::<u32>(image, GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_HEIGHT),
                        image_data::<GhosttyString>(
                            image,
                            GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_PIXELS,
                        ),
                    ) else {
                        continue;
                    };
                    let number = image_data::<u32>(image, GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_NUMBER)
                        .unwrap_or(0);
                    if pixels.ptr.is_null()
                        || !write_kitty_upload(
                            &mut body,
                            id,
                            number,
                            format,
                            width,
                            height,
                            std::slice::from_raw_parts(pixels.ptr, pixels.len),
                        )
                    {
                        continue;
                    }
                    uploaded.insert(id);
                }
                if !uploaded.contains(&id) {
                    continue;
                }
                let placement =
                    placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_PLACEMENT_ID)
                        .unwrap_or(0);
                let mut x_offset =
                    placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_X_OFFSET)
                        .unwrap_or(0);
                let mut y_offset =
                    placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_Y_OFFSET)
                        .unwrap_or(0);
                let z =
                    placement_data::<i32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_Z).unwrap_or(0);
                let mut columns =
                    placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_COLUMNS)
                        .unwrap_or(0);
                let mut rows =
                    placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_ROWS)
                        .unwrap_or(0);
                let clip_cols = info.viewport_col.min(0).unsigned_abs();
                let clip_rows = info.viewport_row.min(0).unsigned_abs();
                if clip_cols >= info.grid_cols || clip_rows >= info.grid_rows {
                    continue;
                }
                let (Some(term_cols), Some(term_rows), Some(width_px), Some(height_px)) = (
                    terminal_data::<u16>(term, GHOSTTY_TERMINAL_DATA_COLS),
                    terminal_data::<u16>(term, GHOSTTY_TERMINAL_DATA_ROWS),
                    terminal_data::<u32>(term, GHOSTTY_TERMINAL_DATA_WIDTH_PX),
                    terminal_data::<u32>(term, GHOSTTY_TERMINAL_DATA_HEIGHT_PX),
                ) else {
                    continue;
                };
                let cell_width = width_px / u32::from(term_cols).max(1);
                let cell_height = height_px / u32::from(term_rows).max(1);
                let hidden_width = hidden_source_pixels(
                    info.source_width,
                    info.pixel_width,
                    clip_cols,
                    cell_width,
                    x_offset,
                );
                let hidden_height = hidden_source_pixels(
                    info.source_height,
                    info.pixel_height,
                    clip_rows,
                    cell_height,
                    y_offset,
                );
                let source_width = info.source_width.saturating_sub(hidden_width);
                let source_height = info.source_height.saturating_sub(hidden_height);
                if source_width == 0 || source_height == 0 {
                    continue;
                }
                let source_x = info.source_x.saturating_add(hidden_width);
                let source_y = info.source_y.saturating_add(hidden_height);
                if clip_cols > 0 {
                    columns = columns.saturating_sub(clip_cols);
                    x_offset = 0;
                }
                if clip_rows > 0 {
                    rows = rows.saturating_sub(clip_rows);
                    y_offset = 0;
                }
                if columns == 0
                    && placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_COLUMNS)
                        .unwrap_or(0)
                        > 0
                {
                    continue;
                }
                if rows == 0
                    && placement_data::<u32>(it, GHOSTTY_KITTY_GRAPHICS_PLACEMENT_DATA_ROWS)
                        .unwrap_or(0)
                        > 0
                {
                    continue;
                }
                body.extend(
                    format!(
                        "\x1b[{};{}H",
                        info.viewport_row.max(0) + 1,
                        info.viewport_col.max(0) + 1
                    )
                    .as_bytes(),
                );
                let placement_id = if placement == 0 {
                    String::new()
                } else {
                    format!(",p={placement}")
                };
                let number =
                    image_data::<u32>(image, GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_NUMBER).unwrap_or(0);
                let image_ref = kitty_image_ref(id, number);
                let mut command = format!("\x1b_Ga=p,{image_ref}{placement_id}");
                if columns > 0 {
                    command.push_str(&format!(",c={columns}"));
                }
                if rows > 0 {
                    command.push_str(&format!(",r={rows}"));
                }
                command.push_str(&format!(
                    ",x={source_x},y={source_y},w={source_width},h={source_height},X={x_offset},Y={y_offset},z={z},C=1,q=2\x1b\\"
                ));
                body.extend(command.as_bytes());
            }
        }
        ghostty_kitty_graphics_placement_iterator_free(it);
    }
    if body.is_empty() {
        return body;
    }
    let origin = private_mode(term, 6);
    let mut out = b"\x1b7\x1b[?6l".to_vec();
    out.extend(body);
    if origin {
        out.extend(b"\x1b[?6h");
    }
    out.extend(b"\x1b8");
    out
}

pub fn snapshot_vt(bytes: &[u8]) -> Result<Vec<u8>> {
    snapshot_vt_history(bytes, usize::MAX)
}

pub fn snapshot_vt_history(bytes: &[u8], history: usize) -> Result<Vec<u8>> {
    let records = known_snapshot_records(bytes)?;
    let mut decoder = ptr::null_mut();
    check(
        unsafe {
            ghostty_snapshot_decoder_new_buf(
                ptr::null(),
                &mut decoder,
                records.as_ptr(),
                records.len(),
            )
        },
        "create snapshot decoder",
    )?;
    let retain = true;
    check(
        unsafe {
            ghostty_snapshot_decoder_set(
                decoder,
                GHOSTTY_SNAPSHOT_DECODER_OPT_RETAIN_CONTINUATION,
                &retain as *const _ as *const c_void,
            )
        },
        "retain continuation",
    )?;
    let mut raw = ptr::null_mut();
    let result = unsafe { ghostty_snapshot_decoder_decode(decoder, &mut raw) };
    unsafe { ghostty_snapshot_decoder_free(decoder) };
    check(result, "decode snapshot")?;
    ensure!(!raw.is_null(), "snapshot returned no terminal");
    let term = Terminal(raw);
    let off = false;
    unsafe {
        ghostty_terminal_set(
            raw,
            GHOSTTY_TERMINAL_OPT_KITTY_IMAGE_MEDIUM_FILE,
            &off as *const _ as *const c_void,
        );
        ghostty_terminal_set(
            raw,
            GHOSTTY_TERMINAL_OPT_KITTY_IMAGE_MEDIUM_TEMP_FILE,
            ptr::null(),
        );
        ghostty_terminal_set(
            raw,
            GHOSTTY_TERMINAL_OPT_KITTY_IMAGE_MEDIUM_SHARED_MEM,
            &off as *const _ as *const c_void,
        );
    }
    let mut out = b"\x1bc".to_vec(); // Fresh repaint, including keyboard and mouse defaults.
    let mut active = GHOSTTY_TERMINAL_SCREEN_PRIMARY;
    check(
        unsafe {
            ghostty_terminal_get(
                raw,
                GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN,
                &mut active as *mut _ as *mut c_void,
            )
        },
        "active screen",
    )?;
    if active == GHOSTTY_TERMINAL_SCREEN_ALTERNATE {
        // Populate the primary screen too: leaving an editor after reconnect
        // must reveal the shell and its history, rather than an empty screen.
        let primary = Terminal(decode_snapshot(&records)?);
        let switch = b"\x18\x1b[?1049l\x1b[?1047l\x1b[?47l";
        unsafe { ghostty_terminal_vt_write(primary.0, switch.as_ptr(), switch.len()) };
        out.extend(paint_screen_vt(primary.0, history)?);
        out.extend(kitty_replay_vt(primary.0));
        out.extend(b"\x1b[?1049h");
    }
    out.extend(paint_screen_vt(raw, history)?);
    let mut title = GhosttyString::default();
    if unsafe {
        ghostty_terminal_get(
            raw,
            GHOSTTY_TERMINAL_DATA_TITLE,
            &mut title as *mut _ as *mut c_void,
        )
    } == GHOSTTY_SUCCESS
        && !title.ptr.is_null()
    {
        out.extend(b"\x1b]2;");
        out.extend(
            unsafe { std::slice::from_raw_parts(title.ptr, title.len) }
                .iter()
                .copied()
                .filter(|b| *b >= 0x20 && *b != 0x7f),
        );
        out.extend(b"\x1b\\");
    }
    out.extend(kitty_replay_vt(raw));
    out.extend(allocated(|p, n| unsafe {
        ghostty_terminal_continuation_alloc(raw, ptr::null(), p, n)
    })?);
    drop(term);
    Ok(out)
}

/// Rex already answered device queries. Never ask Herdr to answer again.
/// Kitty graphics pass only as direct pixel data, with viewer replies quieted:
/// Rex owns the program-facing answer, and file/shared-memory media must never
/// be resolved on the viewer's machine.
#[derive(Default)]
pub struct OutputFilter {
    held: Vec<u8>,
    discarding: bool,
    kitty: Option<KittyFilter>,
}

enum KittyFilter {
    Header { bytes: Vec<u8>, esc: bool },
    Payload { discard: bool, esc: bool },
}

impl KittyFilter {
    fn feed(&mut self, b: u8, out: &mut Vec<u8>) -> bool {
        match self {
            Self::Header { bytes, esc } => {
                if *esc {
                    *esc = false;
                    if b == b'\\' {
                        write_kitty_header(bytes, false, out);
                        return true;
                    }
                    if b == 0x18 || b == 0x1a {
                        return true;
                    }
                    bytes.push(0x1b);
                }
                if b == 0x1b {
                    *esc = true;
                } else if b == 0x18 || b == 0x1a {
                    return true;
                } else if b == b';' {
                    let discard = !write_kitty_header(bytes, true, out);
                    *self = Self::Payload {
                        discard,
                        esc: false,
                    };
                } else {
                    bytes.push(b);
                    if bytes.len() > 1024 {
                        *self = Self::Payload {
                            discard: true,
                            esc: false,
                        };
                    }
                }
                false
            }
            Self::Payload { discard, esc } => {
                if *esc {
                    *esc = false;
                    if b == b'\\' {
                        if !*discard {
                            out.extend(b"\x1b\\");
                        }
                        return true;
                    }
                    if b == 0x18 || b == 0x1a {
                        return true;
                    }
                    if !*discard {
                        out.extend(b"\x1b\\");
                        *discard = true;
                    }
                    return false;
                }
                if b == 0x1b {
                    *esc = true;
                } else if b == 0x18 || b == 0x1a {
                    return true;
                } else if base64_byte(b) {
                    if !*discard {
                        out.push(b);
                    }
                } else if !*discard {
                    out.extend(b"\x1b\\");
                    *discard = true;
                }
                false
            }
        }
    }
}

fn kitty_value(part: &[u8], key: u8) -> Option<u32> {
    if part.len() < 3 || part[0] != key || part[1] != b'=' {
        return None;
    }
    let value = &part[2..];
    if value.len() == 1 && value[0].is_ascii_alphabetic() {
        return Some(u32::from(value[0]));
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

fn base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// Quiet the viewer's answer and allow only direct pixel data. Returns whether
/// the rewritten header was emitted.
fn write_kitty_header(header: &[u8], payload: bool, out: &mut Vec<u8>) -> bool {
    let mut rewritten = Vec::with_capacity(header.len() + 5);
    let mut quiet = false;
    let mut action = None;
    let mut direct_medium = true;
    for part in header.split(|b| *b == b',') {
        if let Some(value) = kitty_value(part, b'a') {
            action = Some(value);
        }
        if let Some(value) = kitty_value(part, b't') {
            direct_medium = value == u32::from(b'd');
        }
    }
    let action = action.unwrap_or(u32::from(b't'));
    if ![
        u32::from(b't'),
        u32::from(b'T'),
        u32::from(b'p'),
        u32::from(b'd'),
        u32::from(b'f'),
        u32::from(b'a'),
        u32::from(b'c'),
    ]
    .contains(&action)
    {
        return false;
    }
    if !direct_medium
        && matches!(action, x if x == u32::from(b't') || x == u32::from(b'T') || x == u32::from(b'f'))
    {
        return false;
    }
    for (i, part) in header.split(|b| *b == b',').enumerate() {
        if i > 0 {
            rewritten.push(b',');
        }
        if part.len() >= 2 && part[0] == b'q' && part[1] == b'=' {
            rewritten.extend(b"q=2");
            quiet = true;
        } else {
            rewritten.extend_from_slice(part);
        }
    }
    if !quiet {
        if !header.is_empty() {
            rewritten.push(b',');
        }
        rewritten.extend(b"q=2");
    }
    out.extend(b"\x1b_G");
    out.extend(rewritten);
    if payload {
        out.push(b';');
    } else {
        out.extend(b"\x1b\\");
    }
    true
}

impl OutputFilter {
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        for &b in bytes {
            if let Some(kitty) = &mut self.kitty {
                if kitty.feed(b, &mut out) {
                    self.kitty = None;
                }
                continue;
            }
            if self.held.is_empty() {
                if b == 0x1b {
                    self.held.push(b);
                } else {
                    out.push(b);
                }
                continue;
            }
            let last = self.held.last().copied();
            if self.held.len() < 65536 {
                self.held.push(b);
            } else {
                self.discarding = true;
            }
            if self.held == b"\x1b_G" {
                self.held.clear();
                self.kitty = Some(KittyFilter::Header {
                    bytes: Vec::new(),
                    esc: false,
                });
                continue;
            }
            let kind = self.held.get(1).copied();
            let done = match kind {
                None => false,
                Some(b'[') => self.held.len() > 2 && (0x40..=0x7e).contains(&b),
                Some(b']' | b'P' | b'_') => {
                    (kind == Some(b']') && b == 7)
                        || (last == Some(0x1b) && b == b'\\')
                        || b == 0x18
                        || b == 0x1a
                }
                _ => true,
            };
            // Remember the terminator even when a large string is being discarded.
            if self.discarding && !done {
                let n = self.held.len();
                self.held[n - 1] = b;
            }
            if done {
                if !self.discarding && !query(&self.held) {
                    display_sequence(&self.held, &mut out);
                }
                self.held.clear();
                self.discarding = false;
            }
        }
        out
    }
}
fn display_sequence(seq: &[u8], out: &mut Vec<u8>) {
    // Rex already sends in-band resize reports. Stock Herdr would generate
    // a second report if its display copy enabled mode 2048.
    if let Some(body) = seq.strip_prefix(b"\x1b[?")
        && let Some((&last, params)) = body.split_last()
        && matches!(last, b'h' | b'l')
    {
        let modes: Vec<&[u8]> = params.split(|b| *b == b';').collect();
        if modes.contains(&b"2048".as_slice()) {
            let modes: Vec<_> = modes.into_iter().filter(|m| *m != b"2048").collect();
            if !modes.is_empty() {
                out.extend(b"\x1b[?");
                for (i, m) in modes.iter().enumerate() {
                    if i > 0 {
                        out.push(b';');
                    }
                    out.extend_from_slice(m);
                }
                out.push(last);
            }
            return;
        }
    }
    out.extend_from_slice(seq);
}

fn query(s: &[u8]) -> bool {
    if let Some(p) = s.strip_prefix(b"\x1b[") {
        let (&last, args) = p.split_last().unwrap_or((&0, &[]));
        return matches!(last, b'c' | b'n')
            || (last == b'p' && args.ends_with(b"$"))
            || (last == b'q' && args.starts_with(b">"))
            || (last == b'u' && args == b"?")
            || (last == b't' && [b"14".as_slice(), b"16", b"18", b"19"].contains(&args));
    }
    if let Some(body) = s.strip_prefix(b"\x1b]") {
        let command = body.split(|b| *b == b';').next().unwrap_or_default();
        return body.contains(&b'?')
            && matches!(
                command,
                b"4" | b"10"
                    | b"11"
                    | b"12"
                    | b"13"
                    | b"14"
                    | b"15"
                    | b"16"
                    | b"17"
                    | b"18"
                    | b"19"
                    | b"52"
            );
    }
    s.starts_with(b"\x1bP$q") || s.starts_with(b"\x1bP+q")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn new() -> Terminal {
        let mut t = ptr::null_mut();
        check(
            unsafe { ghostty_terminal_new(ptr::null(), &mut t, 30, 5) },
            "new",
        )
        .unwrap();
        let n: usize = 65536;
        unsafe {
            ghostty_terminal_set(
                t,
                GHOSTTY_TERMINAL_OPT_CONTINUATION_MAX_BYTES,
                &n as *const _ as *const c_void,
            );
        }
        Terminal(t)
    }
    fn write(t: &Terminal, b: &[u8]) {
        unsafe { ghostty_terminal_vt_write(t.0, b.as_ptr(), b.len()) };
    }
    fn snapshot(t: &Terminal) -> Vec<u8> {
        allocated(|p, n| unsafe { ghostty_snapshot_encode_alloc(t.0, ptr::null(), p, n) }).unwrap()
    }
    fn text(t: &Terminal) -> String {
        String::from_utf8(format(t.0, GHOSTTY_FORMATTER_FORMAT_PLAIN, false).unwrap()).unwrap()
    }
    fn pos(t: &Terminal) -> (u16, u16) {
        let (mut x, mut y) = (0, 0);
        unsafe {
            ghostty_terminal_get(
                t.0,
                GHOSTTY_TERMINAL_DATA_CURSOR_X,
                &mut x as *mut _ as *mut c_void,
            );
            ghostty_terminal_get(
                t.0,
                GHOSTTY_TERMINAL_DATA_CURSOR_Y,
                &mut y as *mut _ as *mut c_void,
            );
        }
        (x, y)
    }
    fn kitty_placement_count(t: &Terminal) -> usize {
        unsafe {
            let mut graphics: GhosttyKittyGraphics = ptr::null_mut();
            if ghostty_terminal_get(
                t.0,
                GHOSTTY_TERMINAL_DATA_KITTY_GRAPHICS,
                &mut graphics as *mut _ as *mut c_void,
            ) != GHOSTTY_SUCCESS
            {
                return 0;
            }
            let mut it: GhosttyKittyGraphicsPlacementIterator = ptr::null_mut();
            if ghostty_kitty_graphics_placement_iterator_new(ptr::null(), &mut it)
                != GHOSTTY_SUCCESS
            {
                return 0;
            }
            let mut count = 0;
            if ghostty_kitty_graphics_get(
                graphics,
                GHOSTTY_KITTY_GRAPHICS_DATA_PLACEMENT_ITERATOR,
                &mut it as *mut _ as *mut c_void,
            ) == GHOSTTY_SUCCESS
            {
                while ghostty_kitty_graphics_placement_next(it) {
                    count += 1;
                }
            }
            ghostty_kitty_graphics_placement_iterator_free(it);
            count
        }
    }

    #[test]
    fn snapshot_replays_screen_history_cursor_and_continuation() {
        let src = new();
        for i in 0..14 {
            write(&src, format!("history-{i}\r\n").as_bytes());
        }
        write(
            &src,
            b"\x1b[31mred\x1b[0m\r\n\xe4\xb8\xad wide\x1b[3;4H\x1b[1;3",
        );
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let dst = new();
        write(&dst, &vt);
        assert_eq!(text(&src), text(&dst));
        assert_eq!(pos(&src), pos(&dst));
        write(&src, b"2mX");
        write(&dst, b"2mX");
        assert_eq!(text(&src), text(&dst));
        assert_eq!(
            format(src.0, GHOSTTY_FORMATTER_FORMAT_VT, true).unwrap(),
            format(dst.0, GHOSTTY_FORMATTER_FORMAT_VT, true).unwrap()
        );
    }
    #[test]
    fn attach_history_repaints_only_the_requested_bottom_rows() {
        let src = new();
        for i in 0..14 {
            write(&src, format!("history-{i}\r\n").as_bytes());
        }
        let snapshot = snapshot(&src);
        let full = snapshot_vt(&snapshot).unwrap();
        let zero = snapshot_vt_history(&snapshot, 0).unwrap();
        assert!(zero.len() < full.len());
        let dst = new();
        write(&dst, &zero);
        assert_eq!(text(&dst), "history-10\nhistory-11\nhistory-12\nhistory-13");
        assert_eq!(pos(&src), pos(&dst));

        let three = snapshot_vt_history(&snapshot, 3).unwrap();
        let dst = new();
        write(&dst, &three);
        assert_eq!(
            text(&dst),
            "history-7\nhistory-8\nhistory-9\nhistory-10\nhistory-11\nhistory-12\nhistory-13"
        );
        assert_eq!(pos(&src), pos(&dst));
    }

    #[test]
    fn snapshot_replays_alternate_screen_and_input_modes() {
        let src = new();
        write(
            &src,
            b"primary\x1b[?1049halt screen\x1b[?2004h\x1b[?1006h\x1b[?1003h\x1b[4;7H",
        );
        let dst = new();
        write(&dst, &snapshot_vt(&snapshot(&src)).unwrap());
        assert_eq!(text(&src), text(&dst));
        assert_eq!(pos(&src), pos(&dst));
        for mode in [2004, 1006, 1003] {
            let mut a = GhosttyTerminalModeConfig {
                mode: (mode | 0x8000),
                value: false,
            };
            let mut b = a;
            unsafe {
                ghostty_terminal_get(
                    src.0,
                    GHOSTTY_TERMINAL_DATA_MODE,
                    &mut a as *mut _ as *mut c_void,
                );
                ghostty_terminal_get(
                    dst.0,
                    GHOSTTY_TERMINAL_DATA_MODE,
                    &mut b as *mut _ as *mut c_void,
                );
            }
            assert_eq!(a.value, b.value);
        }
        write(&src, b"\x1b[?1049l");
        write(&dst, b"\x1b[?1049l");
        assert_eq!(
            text(&src),
            text(&dst),
            "leaving the alternate screen restores the primary shell"
        );
        assert_eq!(pos(&src), pos(&dst));
    }
    #[test]
    fn filter_removes_queries_and_kitty_at_every_chunk_boundary() {
        let input=b"before\x1b[6n\x1b[c\x1b[>q\x1b[?2004$p\x1b[16t\x1b[?u\x1b]11;?\x07\x1bP$qm\x1b\\\x1b_Ga=T,t=f;L2V0Yy9wYXNzd2Q=\x1b\\after\x1b[31mred\x1b[0m\x1b]2;why?\x07";
        let want = b"beforeafter\x1b[31mred\x1b[0m\x1b]2;why?\x07";
        for n in 1..input.len() {
            let mut f = OutputFilter::default();
            let out: Vec<u8> = input.chunks(n).flat_map(|c| f.feed(c)).collect();
            assert_eq!(out, want, "chunk {n}");
        }
    }
    #[test]
    fn snapshot_replays_a_visible_direct_kitty_image() {
        let src = new();
        write(
            &src,
            b"pre\x1b_Ga=T,f=32,i=7,s=1,v=1,c=1,r=1,q=2;/wAA/w==\x1b\\post",
        );
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let text = String::from_utf8_lossy(&vt);
        assert!(text.contains("\x1b_Ga=t,f=32,i=7,s=1,v=1,q=2;/wAA/w==\x1b\\"));
        assert!(text.contains("\x1b[1;4H"));
        assert!(text.contains("\x1b_Ga=p,i=7"));
        assert!(text.contains("x=0,y=0,w=1,h=1"));
        assert!(text.contains("C=1,q=2\x1b\\"));
        let dst = new();
        write(&dst, &vt);
        assert_eq!(kitty_placement_count(&dst), 1);
    }

    fn rgba_base64(width: usize, height: usize) -> String {
        let pixels: Vec<u8> = (0..width * height)
            .flat_map(|i| [i as u8, 0, 255, 255])
            .collect();
        base64::engine::general_purpose::STANDARD.encode(pixels)
    }

    #[test]
    fn snapshot_replays_numbered_kitty_images_with_their_number() {
        let src = new();
        let payload = rgba_base64(1, 1);
        write(
            &src,
            format!("\x1b_Ga=T,f=32,I=42,s=1,v=1,c=1,r=1,q=2;{payload}\x1b\\").as_bytes(),
        );
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let text = String::from_utf8_lossy(&vt);
        assert!(text.contains(",I=42,"), "{text}");
        let dst = new();
        write(&dst, &vt);
        assert_eq!(kitty_placement_count(&dst), 1);
    }

    #[test]
    fn snapshot_replays_native_sized_images_without_cell_scaling() {
        let src = new();
        unsafe { ghostty_terminal_resize(src.0, 30, 5, 10, 20) };
        let payload = rgba_base64(10, 20);
        write(
            &src,
            format!("\x1b_Ga=T,f=32,i=9,s=10,v=20,q=2;{payload}\x1b\\").as_bytes(),
        );
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let text = String::from_utf8_lossy(&vt);
        let placement = text
            .split("\x1b_Ga=p,")
            .nth(1)
            .and_then(|rest| rest.split("\x1b\\").next())
            .expect("placement command");
        assert!(!placement.contains(",c="), "{placement}");
        assert!(!placement.contains(",r="), "{placement}");
        let dst = new();
        unsafe { ghostty_terminal_resize(dst.0, 30, 5, 10, 20) };
        write(&dst, &vt);
        assert_eq!(kitty_placement_count(&dst), 1);
    }

    #[test]
    fn snapshot_replays_images_partly_scrolled_above_the_viewport() {
        let src = new();
        unsafe { ghostty_terminal_resize(src.0, 30, 5, 10, 20) };
        let payload = rgba_base64(10, 40);
        write(&src, b"\x1b[4;1H");
        write(
            &src,
            format!("\x1b_Ga=T,f=32,i=10,s=10,v=40,c=1,r=2,q=2;{payload}\x1b\\").as_bytes(),
        );
        write(&src, b"\n\n\n\n");
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let text = String::from_utf8_lossy(&vt);
        assert!(text.contains("\x1b_Ga=p,i=10"), "{text}");
        assert!(text.contains("\x1b[1;1H"), "{text}");
        assert!(text.contains("y=20"), "{text}");
        assert!(text.contains("h=20"), "{text}");
        assert!(text.contains(",r=1,"), "{text}");
        let dst = new();
        unsafe { ghostty_terminal_resize(dst.0, 30, 5, 10, 20) };
        write(&dst, &vt);
        assert_eq!(kitty_placement_count(&dst), 1);
    }

    #[test]
    fn snapshot_replays_primary_images_behind_the_alternate_screen() {
        let src = new();
        write(
            &src,
            b"\x1b_Ga=T,f=32,i=6,s=1,v=1,c=1,r=1,q=2;/wAA/w==\x1b\\primary\x1b[?1049halt",
        );
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let dst = new();
        write(&dst, &vt);
        assert_eq!(kitty_placement_count(&dst), 0);
        write(&dst, b"\x1b[?1049l");
        assert_eq!(kitty_placement_count(&dst), 1);
    }

    #[test]
    fn snapshot_replays_chunked_kitty_uploads() {
        let src = new();
        let pixels: Vec<u8> = (0..800).flat_map(|i| [i as u8, 0, 255, 255]).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(pixels);
        let (first, rest) = encoded.split_at(4096);
        let mut input = format!(
            "\x1b_Ga=t,f=32,i=8,s=800,v=1,q=2,m=1;{first}\x1b\\\x1b_Gm=0,q=2;{rest}\x1b\\\x1b_Ga=p,i=8,c=1,r=1,q=2\x1b\\"
        )
        .into_bytes();
        input.extend(b"chunked-image-ready");
        write(&src, &input);
        let vt = snapshot_vt(&snapshot(&src)).unwrap();
        let text = String::from_utf8_lossy(&vt);
        assert!(text.contains("m=1;"), "{text}");
        assert!(text.contains("m=0,q=2"), "{text}");
        let dst = new();
        write(&dst, &vt);
        assert_eq!(kitty_placement_count(&dst), 1);
    }

    #[test]
    fn direct_kitty_graphics_pass_quietly_at_every_chunk_boundary() {
        let input = b"pre\x1b_Ga=T,f=32,i=7,s=1,v=1,q=1;/wAA/w==\x1b\\post";
        let want = b"pre\x1b_Ga=T,f=32,i=7,s=1,v=1,q=2;/wAA/w==\x1b\\post";
        for n in 1..input.len() {
            let mut f = OutputFilter::default();
            let out: Vec<u8> = input.chunks(n).flat_map(|c| f.feed(c)).collect();
            assert_eq!(out, want, "chunk {n}");
        }
    }

    #[test]
    fn kitty_graphics_stream_large_direct_payloads() {
        let payload = vec![b'A'; 100_000];
        let mut input = b"\x1b_Ga=T,f=32,i=7,s=1,v=1;".to_vec();
        input.extend(&payload);
        input.extend(b"\x1b\\after");
        let mut want = b"\x1b_Ga=T,f=32,i=7,s=1,v=1,q=2;".to_vec();
        want.extend(&payload);
        want.extend(b"\x1b\\after");
        let mut f = OutputFilter::default();
        assert_eq!(f.feed(&input), want);
    }

    #[test]
    fn kitty_queries_and_invalid_payloads_never_reach_viewers() {
        let mut f = OutputFilter::default();
        assert_eq!(
            f.feed(b"\x1b_Ga=q,i=1;AAD//w==\x1b\\kept"),
            b"kept",
            "graphics queries belong to Rex alone"
        );

        let mut f = OutputFilter::default();
        let out = f.feed(b"\x1b_Ga=T,f=32,i=7,s=1,v=1;AA#D//w==\x1b\\kept");
        assert_eq!(
            out, b"\x1b_Ga=T,f=32,i=7,s=1,v=1,q=2;AA\x1b\\kept",
            "invalid payload bytes close the emitted command instead of passing through"
        );

        let mut f = OutputFilter::default();
        let out = f.feed(b"\x1b_Ga=T,f=32,i=7,s=1,v=1;AA\x1bxD//w==\x1b\\kept");
        assert_eq!(
            out, b"\x1b_Ga=T,f=32,i=7,s=1,v=1,q=2;AA\x1b\\kept",
            "a non-terminating escape inside payload data is not forwarded"
        );
    }

    #[test]
    fn ordinary_osc_sequences_pass_while_color_queries_are_removed() {
        let input = b"\x1b]7;file:///tmp/work\x07\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\\x1b]9;notice\x07\x1b]52;c;aGVsbG8=\x07\x1b]7501;status\x07\x1b]1337;File=inline=1:AA==\x07\x1b]11;?\x07after";
        let want = b"\x1b]7;file:///tmp/work\x07\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\\x1b]9;notice\x07\x1b]52;c;aGVsbG8=\x07\x1b]7501;status\x07\x1b]1337;File=inline=1:AA==\x07after";
        let mut f = OutputFilter::default();
        assert_eq!(f.feed(input), want);
    }

    #[test]
    fn unsafe_kitty_media_are_dropped() {
        for medium in [
            b"f".as_slice(),
            b"s".as_slice(),
            b"t".as_slice(),
            b"x".as_slice(),
        ] {
            let mut input = b"\x1b_Ga=T,t=".to_vec();
            input.extend(medium);
            input.extend(b";L2V0Yy9wYXNzd2Q=\x1b\\kept");
            let mut f = OutputFilter::default();
            assert_eq!(f.feed(&input), b"kept", "medium {medium:?}");
        }
    }

    #[test]
    fn filter_bounds_large_strings_and_recovers_after_st() {
        let mut f = OutputFilter::default();
        assert!(f.feed(b"\x1b_G").is_empty());
        for _ in 0..70 {
            assert!(f.feed(&vec![b'a'; 1024]).is_empty());
        }
        assert_eq!(f.feed(b"\x1b\\kept"), b"kept");
    }
    #[test]
    fn display_never_generates_a_second_in_band_resize_report() {
        let mut filter = OutputFilter::default();
        assert_eq!(
            filter.feed(b"\x1b[?2048h\x1b[?2004;2048;1003h\x1b[?2048l"),
            b"\x1b[?2004;1003h"
        );
    }

    #[test]
    fn malformed_snapshot_is_rejected() {
        for b in [b"".as_slice(), b"GHOSTSNP\x01\x00", b"not a snapshot"] {
            assert!(snapshot_vt(b).is_err());
        }
    }
}

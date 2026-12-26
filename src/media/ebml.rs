//! Pure-Rust bounded `WebM` / Matroska EBML header metadata parser (`CS-36`, `CS-37`).

use crate::{
    bounds::{MediaContainerKind, truncate_utf8_bounded},
    error::DocsError,
    media::{AudioStreamInfo, MediaMetadata, VideoStreamInfo},
};

/// EBML magic header bytes (`0x1A 0x45 0xDF 0xA3`).
const EBML_MAGIC: [u8; 4] = [0x1a, 0x45, 0xdf, 0xa3];

/// Maximum EBML elements walked during header inspection (`CS-37`).
const MAX_EBML_ELEMENTS: usize = 4_096;

/// Maximum EBML element nesting depth (`CS-37`).
const MAX_EBML_DEPTH: usize = 12;

/// Maximum UTF-8 byte length retained for EBML string metadata fields (`DocType`, `CodecID`) (`CS-37`).
const MAX_EBML_STRING_BYTES: usize = 128;

/// Maximum streams per media kind (`video` or `audio`) retained from an EBML header (`CS-37`).
const MAX_EBML_STREAMS: usize = 64;

// Standard EBML / Matroska / WebM element IDs
const ID_EBML: u32 = 0x1a45_dfa3;
const ID_DOCTYPE: u32 = 0x4282;
const ID_SEGMENT: u32 = 0x1853_8067;
const ID_INFO: u32 = 0x1549_a966;
const ID_TIMESTAMP_SCALE: u32 = 0x002a_d7b1;
const ID_DURATION: u32 = 0x4489;
const ID_TRACKS: u32 = 0x1654_ae6b;
const ID_TRACK_ENTRY: u32 = 0xae;
const ID_TRACK_TYPE: u32 = 0x83;
const ID_CODEC_ID: u32 = 0x86;
const ID_VIDEO: u32 = 0xe0;
const ID_PIXEL_WIDTH: u32 = 0xb0;
const ID_PIXEL_HEIGHT: u32 = 0xba;
const ID_AUDIO: u32 = 0xe1;
const ID_SAMPLING_FREQ: u32 = 0xb5;
const ID_CHANNELS: u32 = 0x9f;
const ID_BIT_DEPTH: u32 = 0x6264;
const ID_CLUSTER: u32 = 0x1f43_b675;

/// Returns `true` if `bytes` begins with the EBML header magic (`0x1A45DFA3`).
pub(crate) fn looks_like_ebml(bytes: &[u8]) -> bool {
    bytes.starts_with(&EBML_MAGIC)
}

fn read_vint_id(buf: &[u8], pos: usize) -> Option<(u32, usize)> {
    let first = *buf.get(pos)?;
    if first == 0 {
        return None;
    }
    let width = usize::try_from(first.leading_zeros())
        .ok()?
        .saturating_add(1);
    if width == 0 || width > 4 {
        return None;
    }
    let slice = buf.get(pos..pos.checked_add(width)?)?;
    let mut id = 0_u32;
    for &byte in slice {
        id = (id << 8) | u32::from(byte);
    }
    Some((id, width))
}

fn read_vint_size(buf: &[u8], pos: usize) -> Option<(Option<u64>, usize)> {
    let first = *buf.get(pos)?;
    if first == 0 {
        return None;
    }
    let zeros = first.leading_zeros();
    let width = usize::try_from(zeros).ok()?.saturating_add(1);
    if width == 0 || width > 8 {
        return None;
    }
    let slice = buf.get(pos..pos.checked_add(width)?)?;
    let mask = 0xff_u8
        .checked_shr(u32::try_from(width).unwrap_or(8))
        .unwrap_or(0);
    let mut value = u64::from(first & mask);
    let mut all_ones = (first & mask) == mask;

    for &byte in slice.get(1..).unwrap_or(&[]) {
        value = (value << 8) | u64::from(byte);
        if byte != 0xff {
            all_ones = false;
        }
    }

    if all_ones {
        Some((None, width))
    } else {
        Some((Some(value), width))
    }
}

fn read_uint_be(payload: &[u8]) -> Option<u64> {
    if payload.is_empty() || payload.len() > 8 {
        return None;
    }
    let mut val = 0_u64;
    for &byte in payload {
        val = (val << 8) | u64::from(byte);
    }
    Some(val)
}

fn read_float_be(payload: &[u8]) -> Option<f64> {
    if payload.len() == 4 {
        let val = f32::from_be_bytes([
            *payload.first()?,
            *payload.get(1)?,
            *payload.get(2)?,
            *payload.get(3)?,
        ]);
        Some(f64::from(val))
    } else if payload.len() == 8 {
        let val = f64::from_be_bytes([
            *payload.first()?,
            *payload.get(1)?,
            *payload.get(2)?,
            *payload.get(3)?,
            *payload.get(4)?,
            *payload.get(5)?,
            *payload.get(6)?,
            *payload.get(7)?,
        ]);
        Some(val)
    } else {
        None
    }
}

/// Decode a bounded, sanitized EBML text metadata field (`DocType` or `CodecID`), stopping at the
/// first `0x00` padding byte, stripping control characters, and capping UTF-8 byte length (`CS-37`).
fn decode_ebml_text(payload: &[u8], lowercase: bool) -> Option<String> {
    let prefix = payload
        .get(..payload.len().min(MAX_EBML_STRING_BYTES))
        .unwrap_or(payload);
    let before_nul = prefix.split(|&byte| byte == 0).next().unwrap_or(&[]);
    let decoded = String::from_utf8_lossy(before_nul);
    let sanitized: String = decoded.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if lowercase {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    };
    let (bounded, _) = truncate_utf8_bounded(normalized, MAX_EBML_STRING_BYTES);
    (!bounded.is_empty()).then_some(bounded)
}

struct EbmlState {
    elements_seen: usize,
    doc_type: Option<String>,
    timestamp_scale_ns: u64,
    raw_duration: Option<f64>,
    video_streams: Vec<VideoStreamInfo>,
    audio_streams: Vec<AudioStreamInfo>,
}

impl EbmlState {
    const fn new() -> Self {
        Self {
            elements_seen: 0,
            doc_type: None,
            timestamp_scale_ns: 1_000_000,
            raw_duration: None,
            video_streams: Vec::new(),
            audio_streams: Vec::new(),
        }
    }

    fn record_element(&mut self) -> Result<(), DocsError> {
        let next = self.elements_seen.checked_add(1).ok_or_else(|| {
            DocsError::LimitExceeded("EBML element counter overflowed".to_owned())
        })?;
        if next > MAX_EBML_ELEMENTS {
            return Err(DocsError::LimitExceeded(format!(
                "EBML header exceeded maximum inspected element count ({MAX_EBML_ELEMENTS})"
            )));
        }
        self.elements_seen = next;
        Ok(())
    }
}

#[derive(Default)]
struct EbmlTrackAccum {
    track_type: Option<u64>,
    codec_id: Option<String>,
    pixel_width: Option<u32>,
    pixel_height: Option<u32>,
    sampling_freq: Option<u32>,
    channels: Option<u16>,
    bit_depth: Option<u16>,
}

/// Parse `WebM` / Matroska EBML header metadata from a bounded byte slice.
pub(crate) fn parse_ebml_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if !looks_like_ebml(bytes) {
        return Err(DocsError::MediaFormat(
            "input does not start with EBML magic header".to_owned(),
        ));
    }

    let mut state = EbmlState::new();
    walk_elements(bytes, 0, bytes.len(), 0, &mut state)?;

    let container = match state.doc_type.as_deref() {
        Some("webm") => MediaContainerKind::Webm,
        _ => MediaContainerKind::Matroska,
    };

    let duration_seconds = state.raw_duration.and_then(|dur| {
        if dur > 0.0 && dur.is_finite() {
            let scale_high = u32::try_from(state.timestamp_scale_ns >> 32).unwrap_or(0);
            let scale_low = u32::try_from(state.timestamp_scale_ns & 0xffff_ffff).unwrap_or(0);
            let scale_f64 = f64::from(scale_high).mul_add(4_294_967_296.0, f64::from(scale_low));
            let secs = dur * (scale_f64 / 1_000_000_000.0);
            if secs.is_finite() {
                let rounded = (secs * 1000.0).round() / 1000.0;
                if rounded.is_finite() {
                    return Some(rounded);
                }
            }
            None
        } else {
            None
        }
    });

    Ok(MediaMetadata {
        container,
        file_size_bytes: total_file_bytes,
        duration_seconds,
        major_brand: state.doc_type,
        compatible_brands: Vec::new(),
        video_streams: state.video_streams,
        audio_streams: state.audio_streams,
        image: None,
    })
}

fn walk_elements(
    buf: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    state: &mut EbmlState,
) -> Result<(), DocsError> {
    if depth >= MAX_EBML_DEPTH {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let Some((elem_id, id_len)) = read_vint_id(buf, pos) else {
            break;
        };
        let Some((maybe_size, size_len)) = read_vint_size(buf, pos.saturating_add(id_len)) else {
            break;
        };
        state.record_element()?;
        let payload_start = pos.saturating_add(id_len).saturating_add(size_len);
        if payload_start > end {
            break;
        }
        let elem_end = match maybe_size {
            Some(sz) => usize::try_from(sz)
                .ok()
                .and_then(|len| payload_start.checked_add(len))
                .map_or(end, |bound| bound.min(end)),
            None => end,
        };
        let payload = buf.get(payload_start..elem_end).unwrap_or(&[]);

        match elem_id {
            ID_EBML | ID_SEGMENT | ID_INFO => {
                walk_elements(buf, payload_start, elem_end, depth.saturating_add(1), state)?;
            }
            ID_DOCTYPE => {
                if let Some(text) = decode_ebml_text(payload, true) {
                    state.doc_type = Some(text);
                }
            }
            ID_TIMESTAMP_SCALE => {
                if let Some(scale) = read_uint_be(payload) {
                    if scale > 0 {
                        state.timestamp_scale_ns = scale;
                    }
                }
            }
            ID_DURATION => {
                state.raw_duration = read_float_be(payload);
            }
            ID_TRACKS => {
                walk_tracks(buf, payload_start, elem_end, depth.saturating_add(1), state)?;
            }
            ID_CLUSTER => {
                // Media payload clusters begin after metadata headers; stop scanning.
                break;
            }
            _ => {}
        }

        if elem_end <= pos {
            break;
        }
        pos = elem_end;
    }
    Ok(())
}

fn walk_tracks(
    buf: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    state: &mut EbmlState,
) -> Result<(), DocsError> {
    if depth >= MAX_EBML_DEPTH {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let Some((elem_id, id_len)) = read_vint_id(buf, pos) else {
            break;
        };
        let Some((maybe_size, size_len)) = read_vint_size(buf, pos.saturating_add(id_len)) else {
            break;
        };
        state.record_element()?;
        let payload_start = pos.saturating_add(id_len).saturating_add(size_len);
        if payload_start > end {
            break;
        }
        let elem_end = match maybe_size {
            Some(sz) => usize::try_from(sz)
                .ok()
                .and_then(|len| payload_start.checked_add(len))
                .map_or(end, |bound| bound.min(end)),
            None => end,
        };

        if elem_id == ID_TRACK_ENTRY {
            let mut track = EbmlTrackAccum::default();
            walk_track_entry(
                buf,
                payload_start,
                elem_end,
                depth.saturating_add(1),
                state,
                &mut track,
            )?;
            finalize_ebml_track(track, state);
        }

        if elem_end <= pos {
            break;
        }
        pos = elem_end;
    }
    Ok(())
}

fn walk_track_entry(
    buf: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    state: &mut EbmlState,
    track: &mut EbmlTrackAccum,
) -> Result<(), DocsError> {
    if depth >= MAX_EBML_DEPTH {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let Some((elem_id, id_len)) = read_vint_id(buf, pos) else {
            break;
        };
        let Some((maybe_size, size_len)) = read_vint_size(buf, pos.saturating_add(id_len)) else {
            break;
        };
        state.record_element()?;
        let payload_start = pos.saturating_add(id_len).saturating_add(size_len);
        if payload_start > end {
            break;
        }
        let elem_end = match maybe_size {
            Some(sz) => usize::try_from(sz)
                .ok()
                .and_then(|len| payload_start.checked_add(len))
                .map_or(end, |bound| bound.min(end)),
            None => end,
        };
        let payload = buf.get(payload_start..elem_end).unwrap_or(&[]);

        match elem_id {
            ID_TRACK_TYPE => track.track_type = read_uint_be(payload),
            ID_CODEC_ID => {
                if let Some(codec) = decode_ebml_text(payload, false) {
                    track.codec_id = Some(codec);
                }
            }
            ID_VIDEO | ID_AUDIO => {
                walk_track_entry(
                    buf,
                    payload_start,
                    elem_end,
                    depth.saturating_add(1),
                    state,
                    track,
                )?;
            }
            ID_PIXEL_WIDTH => {
                track.pixel_width = read_uint_be(payload).and_then(|val| u32::try_from(val).ok());
            }
            ID_PIXEL_HEIGHT => {
                track.pixel_height = read_uint_be(payload).and_then(|val| u32::try_from(val).ok());
            }
            ID_SAMPLING_FREQ => {
                track.sampling_freq = read_float_be(payload).and_then(|freq| {
                    if freq.is_finite() && freq > 0.0 && freq <= f64::from(u32::MAX) {
                        format!("{:.0}", freq.round()).parse::<u32>().ok()
                    } else {
                        None
                    }
                });
            }
            ID_CHANNELS => {
                track.channels = read_uint_be(payload).and_then(|val| u16::try_from(val).ok());
            }
            ID_BIT_DEPTH => {
                track.bit_depth = read_uint_be(payload).and_then(|val| u16::try_from(val).ok());
            }
            _ => {}
        }

        if elem_end <= pos {
            break;
        }
        pos = elem_end;
    }
    Ok(())
}

fn finalize_ebml_track(track: EbmlTrackAccum, state: &mut EbmlState) {
    match track.track_type {
        Some(1) if state.video_streams.len() < MAX_EBML_STREAMS => {
            state.video_streams.push(VideoStreamInfo {
                codec: track.codec_id,
                width: track.pixel_width,
                height: track.pixel_height,
                fps: None,
                duration_seconds: None,
            });
        }
        Some(2) if state.audio_streams.len() < MAX_EBML_STREAMS => {
            state.audio_streams.push(AudioStreamInfo {
                codec: track.codec_id,
                sample_rate_hz: track.sampling_freq,
                channels: track.channels,
                bits_per_sample: track.bit_depth,
                bitrate_kbps: None,
                duration_seconds: None,
            });
        }
        _ => {}
    }
}

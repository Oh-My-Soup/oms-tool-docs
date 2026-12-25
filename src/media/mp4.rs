//! Pure-Rust bounded ISO-BMFF (MP4/MOV/M4A/M4V) atom/box header parser (`CS-36`, `CS-37`).

use crate::{
    bounds::MediaContainerKind,
    error::DocsError,
    media::{AudioStreamInfo, MediaMetadata, VideoStreamInfo},
};

/// Maximum nested box depth walked in an ISO-BMFF file (`CS-37`).
const MAX_MP4_DEPTH: usize = 16;

/// Maximum total boxes inspected in a single pass (`CS-37`).
const MAX_MP4_BOXES: usize = 4_096;

/// Maximum `stts` entries summed per video track (`CS-37`).
const MAX_STTS_ENTRIES: usize = 4_096;

/// Maximum streams per media kind (`video` or `audio`) retained from an MP4 container (`CS-37`).
const MAX_MP4_STREAMS: usize = 64;

#[derive(Debug, Clone, Copy)]
struct BoxHeader {
    fourcc: [u8; 4],
    payload_start: usize,
    box_end: usize,
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([*slice.first()?, *slice.get(1)?]))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

fn read_u64_be(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
        *slice.get(4)?,
        *slice.get(5)?,
        *slice.get(6)?,
        *slice.get(7)?,
    ]))
}

fn read_box_header(buf: &[u8], start: usize, container_end: usize) -> Option<BoxHeader> {
    let header_end = start.checked_add(8)?;
    if header_end > container_end {
        return None;
    }
    let size32 = read_u32_be(buf, start)?;
    let fourcc_slice = buf.get(start.checked_add(4)?..header_end)?;
    let fourcc = [
        *fourcc_slice.first()?,
        *fourcc_slice.get(1)?,
        *fourcc_slice.get(2)?,
        *fourcc_slice.get(3)?,
    ];

    let (payload_start, box_size) = if size32 == 1 {
        let ext_size = read_u64_be(buf, header_end)?;
        if ext_size < 16 {
            return None;
        }
        let size_usize = usize::try_from(ext_size).ok()?;
        (start.checked_add(16)?, size_usize)
    } else if size32 == 0 {
        (header_end, container_end.checked_sub(start)?)
    } else {
        let size_usize = usize::try_from(size32).ok()?;
        if size_usize < 8 {
            return None;
        }
        (header_end, size_usize)
    };

    let box_end = start.checked_add(box_size)?.min(container_end);
    if box_end < payload_start {
        return None;
    }

    Some(BoxHeader {
        fourcc,
        payload_start,
        box_end,
    })
}

/// Returns `true` if `bytes` looks like an ISO-BMFF (`ftyp`/`moov`/`mdat`) container.
pub(crate) fn looks_like_mp4(bytes: &[u8]) -> bool {
    bytes.get(4..8) == Some(b"ftyp")
        || bytes.get(4..8) == Some(b"moov")
        || bytes.get(4..8) == Some(b"free")
        || bytes.get(4..8) == Some(b"wide")
}

/// If the initial MP4 header slice does not contain the `moov` box (e.g. `moov` sits after a
/// large `mdat` atom), walk top-level box sizes in `head_bytes` to locate the exact byte offset
/// of `moov` (or the end of `mdat`) for a second bounded window read.
pub(crate) fn locate_remote_moov_offset(head_bytes: &[u8], total_file_bytes: u64) -> Option<u64> {
    let mut offset = 0_u64;
    let head_len = u64::try_from(head_bytes.len()).unwrap_or(u64::MAX);

    for _ in 0..64 {
        if offset.saturating_add(8) > head_len {
            return None;
        }
        let pos = usize::try_from(offset).ok()?;
        let size32 = read_u32_be(head_bytes, pos)?;
        let fourcc = head_bytes.get(pos.checked_add(4)?..pos.checked_add(8)?)?;
        if fourcc == b"moov" {
            return None;
        }
        let box_size = if size32 == 1 {
            let ext = read_u64_be(head_bytes, pos.checked_add(8)?)?;
            if ext < 16 {
                return None;
            }
            ext
        } else if size32 == 0 {
            return None;
        } else {
            if size32 < 8 {
                return None;
            }
            u64::from(size32)
        };
        let next_offset = offset.checked_add(box_size)?;
        if next_offset >= total_file_bytes {
            return None;
        }
        if next_offset >= head_len {
            return Some(next_offset);
        }
        offset = next_offset;
    }
    None
}

#[derive(Default)]
struct TrackAccum {
    handler: Option<[u8; 4]>,
    tkhd_width: Option<u32>,
    tkhd_height: Option<u32>,
    sample_width: Option<u32>,
    sample_height: Option<u32>,
    codec: Option<String>,
    mdhd_timescale: Option<u32>,
    mdhd_duration: Option<u64>,
    stts_samples: u64,
    stts_total_delta: u64,
    audio_channels: Option<u16>,
    audio_sample_rate: Option<u32>,
    audio_bits_per_sample: Option<u16>,
}

struct Mp4ParseState {
    boxes_seen: usize,
    major_brand: Option<String>,
    compatible_brands: Vec<String>,
    duration_seconds: Option<f64>,
    has_moov: bool,
    video_streams: Vec<VideoStreamInfo>,
    audio_streams: Vec<AudioStreamInfo>,
}

impl Mp4ParseState {
    const fn new() -> Self {
        Self {
            boxes_seen: 0,
            major_brand: None,
            compatible_brands: Vec::new(),
            duration_seconds: None,
            has_moov: false,
            video_streams: Vec::new(),
            audio_streams: Vec::new(),
        }
    }

    fn visit_box(&mut self) -> Result<(), DocsError> {
        let next = self
            .boxes_seen
            .checked_add(1)
            .ok_or_else(|| DocsError::LimitExceeded("MP4 box counter overflowed".to_owned()))?;
        if next > MAX_MP4_BOXES {
            return Err(DocsError::LimitExceeded(format!(
                "MP4 container exceeded maximum inspected box count ({MAX_MP4_BOXES})"
            )));
        }
        self.boxes_seen = next;
        Ok(())
    }
}

/// Parse ISO-BMFF metadata from `bytes` (which may be a full file or a head/tail slice).
pub(crate) fn parse_mp4_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<(MediaMetadata, bool), DocsError> {
    let mut state = Mp4ParseState::new();
    walk_top_level(bytes, 0, bytes.len(), 0, &mut state)?;

    let mut meta = MediaMetadata {
        container: MediaContainerKind::Mp4,
        file_size_bytes: total_file_bytes,
        duration_seconds: state.duration_seconds,
        major_brand: state.major_brand,
        compatible_brands: state.compatible_brands,
        video_streams: state.video_streams,
        audio_streams: state.audio_streams,
        image: None,
    };

    if meta.duration_seconds.is_none() {
        meta.duration_seconds = meta
            .video_streams
            .first()
            .and_then(|stream| stream.duration_seconds)
            .or_else(|| {
                meta.audio_streams
                    .first()
                    .and_then(|stream| stream.duration_seconds)
            });
    }

    Ok((meta, state.has_moov))
}

fn walk_top_level(
    buf: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    state: &mut Mp4ParseState,
) -> Result<(), DocsError> {
    if depth >= MAX_MP4_DEPTH {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let Some(hdr) = read_box_header(buf, pos, end) else {
            break;
        };
        state.visit_box()?;
        let payload = buf.get(hdr.payload_start..hdr.box_end).unwrap_or(&[]);

        match &hdr.fourcc {
            b"ftyp" => parse_ftyp(payload, state),
            b"moov" => {
                state.has_moov = true;
                walk_moov(
                    buf,
                    hdr.payload_start,
                    hdr.box_end,
                    depth.saturating_add(1),
                    state,
                )?;
            }
            _ => {}
        }

        if hdr.box_end <= pos {
            break;
        }
        pos = hdr.box_end;
    }
    Ok(())
}

fn parse_ftyp(payload: &[u8], state: &mut Mp4ParseState) {
    if let Some(major) = payload.get(0..4).and_then(ascii_fourcc) {
        state.major_brand = Some(major);
    }
    if let Some(rest) = payload.get(8..) {
        for chunk in rest.as_chunks::<4>().0.iter().take(16) {
            if let Some(brand) = ascii_fourcc(chunk) {
                if !state.compatible_brands.contains(&brand) {
                    state.compatible_brands.push(brand);
                }
            }
        }
    }
}

fn walk_moov(
    buf: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    state: &mut Mp4ParseState,
) -> Result<(), DocsError> {
    if depth >= MAX_MP4_DEPTH {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let Some(hdr) = read_box_header(buf, pos, end) else {
            break;
        };
        state.visit_box()?;
        let payload = buf.get(hdr.payload_start..hdr.box_end).unwrap_or(&[]);

        match &hdr.fourcc {
            b"mvhd" => parse_mvhd(payload, state),
            b"trak" => {
                let mut track = TrackAccum::default();
                walk_trak(
                    buf,
                    hdr.payload_start,
                    hdr.box_end,
                    depth.saturating_add(1),
                    state,
                    &mut track,
                )?;
                finalize_track(track, state);
            }
            _ => {}
        }

        if hdr.box_end <= pos {
            break;
        }
        pos = hdr.box_end;
    }
    Ok(())
}

fn parse_mvhd(payload: &[u8], state: &mut Mp4ParseState) {
    let Some(&version) = payload.first() else {
        return;
    };
    let (timescale, duration) = if version == 1 {
        let Some(ts) = read_u32_be(payload, 20) else {
            return;
        };
        let Some(dur) = read_u64_be(payload, 24) else {
            return;
        };
        (ts, dur)
    } else {
        let Some(ts) = read_u32_be(payload, 12) else {
            return;
        };
        let Some(dur) = read_u32_be(payload, 16) else {
            return;
        };
        (ts, u64::from(dur))
    };
    if timescale > 0 && duration > 0 {
        state.duration_seconds = Some(duration_ratio(duration, timescale));
    }
}

fn walk_trak(
    buf: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    state: &mut Mp4ParseState,
    track: &mut TrackAccum,
) -> Result<(), DocsError> {
    if depth >= MAX_MP4_DEPTH {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let Some(hdr) = read_box_header(buf, pos, end) else {
            break;
        };
        state.visit_box()?;
        let payload = buf.get(hdr.payload_start..hdr.box_end).unwrap_or(&[]);

        match &hdr.fourcc {
            b"tkhd" => parse_tkhd(payload, track),
            b"mdia" | b"minf" | b"stbl" => {
                walk_trak(
                    buf,
                    hdr.payload_start,
                    hdr.box_end,
                    depth.saturating_add(1),
                    state,
                    track,
                )?;
            }
            b"mdhd" => parse_mdhd(payload, track),
            b"hdlr" => {
                if let Some(slice) = payload.get(8..12) {
                    if let (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) =
                        (slice.first(), slice.get(1), slice.get(2), slice.get(3))
                    {
                        track.handler = Some([b0, b1, b2, b3]);
                    }
                }
            }
            b"stsd" => parse_stsd(payload, track),
            b"stts" => parse_stts(payload, track),
            _ => {}
        }

        if hdr.box_end <= pos {
            break;
        }
        pos = hdr.box_end;
    }
    Ok(())
}

fn parse_tkhd(payload: &[u8], track: &mut TrackAccum) {
    let Some(&version) = payload.first() else {
        return;
    };
    let width_off = if version == 1 { 88 } else { 76 };
    let height_off = if version == 1 { 92 } else { 80 };
    if let Some(raw_w) = read_u32_be(payload, width_off) {
        let width = raw_w >> 16;
        if width > 0 {
            track.tkhd_width = Some(width);
        }
    }
    if let Some(raw_h) = read_u32_be(payload, height_off) {
        let height = raw_h >> 16;
        if height > 0 {
            track.tkhd_height = Some(height);
        }
    }
}

fn parse_mdhd(payload: &[u8], track: &mut TrackAccum) {
    let Some(&version) = payload.first() else {
        return;
    };
    let (timescale, duration) = if version == 1 {
        let Some(ts) = read_u32_be(payload, 20) else {
            return;
        };
        let Some(dur) = read_u64_be(payload, 24) else {
            return;
        };
        (ts, dur)
    } else {
        let Some(ts) = read_u32_be(payload, 12) else {
            return;
        };
        let Some(dur) = read_u32_be(payload, 16) else {
            return;
        };
        (ts, u64::from(dur))
    };
    if timescale > 0 {
        track.mdhd_timescale = Some(timescale);
        track.mdhd_duration = Some(duration);
    }
}

fn parse_stsd(payload: &[u8], track: &mut TrackAccum) {
    let Some(entry_count) = read_u32_be(payload, 4) else {
        return;
    };
    if entry_count == 0 {
        return;
    }
    let Some(entry_hdr) = read_box_header(payload, 8, payload.len()) else {
        return;
    };
    let codec_name = friendly_mp4_codec(entry_hdr.fourcc);
    track.codec = Some(codec_name);

    let entry_payload = payload
        .get(entry_hdr.payload_start..entry_hdr.box_end)
        .unwrap_or(&[]);

    if track.handler == Some(*b"vide") {
        if let (Some(width), Some(height)) = (
            read_u16_be(entry_payload, 24),
            read_u16_be(entry_payload, 26),
        ) {
            if width > 0 && height > 0 {
                track.sample_width = Some(u32::from(width));
                track.sample_height = Some(u32::from(height));
            }
        }
    } else if track.handler == Some(*b"soun") {
        if let Some(channels) = read_u16_be(entry_payload, 16) {
            if channels > 0 {
                track.audio_channels = Some(channels);
            }
        }
        if let Some(bits) = read_u16_be(entry_payload, 18) {
            if bits > 0 {
                track.audio_bits_per_sample = Some(bits);
            }
        }
        if let Some(sr_hi) = read_u16_be(entry_payload, 24) {
            if sr_hi > 0 {
                track.audio_sample_rate = Some(u32::from(sr_hi));
            }
        }
    }
}

fn parse_stts(payload: &[u8], track: &mut TrackAccum) {
    let Some(count) = read_u32_be(payload, 4) else {
        return;
    };
    let entries = usize::try_from(count).unwrap_or(0).min(MAX_STTS_ENTRIES);
    for idx in 0..entries {
        let base = 8_usize.saturating_add(idx.saturating_mul(8));
        let (Some(sample_count), Some(sample_delta)) = (
            read_u32_be(payload, base),
            read_u32_be(payload, base.saturating_add(4)),
        ) else {
            break;
        };
        track.stts_samples = track.stts_samples.saturating_add(u64::from(sample_count));
        track.stts_total_delta = track
            .stts_total_delta
            .saturating_add(u64::from(sample_count).saturating_mul(u64::from(sample_delta)));
    }
}

fn finalize_track(track: TrackAccum, state: &mut Mp4ParseState) {
    let track_duration = match (track.mdhd_duration, track.mdhd_timescale) {
        (Some(dur), Some(ts)) if ts > 0 && dur > 0 => Some(duration_ratio(dur, ts)),
        _ => None,
    };

    match track.handler {
        Some(handler) if &handler == b"vide" && state.video_streams.len() < MAX_MP4_STREAMS => {
            let fps = match (
                track.mdhd_timescale,
                track.stts_samples,
                track.stts_total_delta,
            ) {
                (Some(ts), samples, total_delta) if ts > 0 && samples > 0 && total_delta > 0 => {
                    let num = u64_to_f64(samples) * f64::from(ts);
                    let den = u64_to_f64(total_delta);
                    Some((num / den * 100.0).round() / 100.0)
                }
                _ => None,
            };
            state.video_streams.push(VideoStreamInfo {
                codec: track.codec,
                width: track.sample_width.or(track.tkhd_width),
                height: track.sample_height.or(track.tkhd_height),
                fps,
                duration_seconds: track_duration,
            });
        }
        Some(handler) if &handler == b"soun" && state.audio_streams.len() < MAX_MP4_STREAMS => {
            state.audio_streams.push(AudioStreamInfo {
                codec: track.codec,
                sample_rate_hz: track.audio_sample_rate.or(track.mdhd_timescale),
                channels: track.audio_channels,
                bits_per_sample: track.audio_bits_per_sample,
                bitrate_kbps: None,
                duration_seconds: track_duration,
            });
        }
        _ => {}
    }
}

fn friendly_mp4_codec(fourcc: [u8; 4]) -> String {
    match &fourcc {
        b"avc1" | b"avc3" => "h264 (avc1)".to_owned(),
        b"hvc1" | b"hev1" => "hevc (hvc1)".to_owned(),
        b"vp09" => "vp9 (vp09)".to_owned(),
        b"av01" => "av1 (av01)".to_owned(),
        b"mp4a" => "aac (mp4a)".to_owned(),
        b"Opus" => "opus".to_owned(),
        b"fLaC" => "flac".to_owned(),
        b"ac-3" => "ac3".to_owned(),
        b"ec-3" => "eac3".to_owned(),
        other => ascii_fourcc(other).unwrap_or_else(|| "unknown".to_owned()),
    }
}

fn ascii_fourcc(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 4
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).trim().to_owned())
}

fn duration_ratio(duration: u64, timescale: u32) -> f64 {
    let raw = u64_to_f64(duration) / f64::from(timescale);
    (raw * 1000.0).round() / 1000.0
}

fn u64_to_f64(val: u64) -> f64 {
    let high = u32::try_from(val >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(val & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high).mul_add(4_294_967_296.0, f64::from(low))
}

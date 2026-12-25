//! Pure-Rust bounded header parsers for PNG, JPEG, WebP, GIF, WAV, MP3, and FLAC.

use crate::{
    bounds::MediaContainerKind,
    error::DocsError,
    media::{AudioStreamInfo, ImageStreamInfo, MediaMetadata},
};

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Maximum JPEG markers scanned before stopping (`CS-37`).
const MAX_JPEG_MARKERS: usize = 4_096;

/// Maximum WAV chunks scanned before stopping (`CS-37`).
const MAX_WAV_CHUNKS: usize = 512;

/// Maximum bytes scanned past `ID3v2` looking for an MPEG audio sync word (`CS-37`).
const MAX_MP3_SYNC_SCAN: usize = 16 * 1024;

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([*slice.first()?, *slice.get(1)?]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*slice.first()?, *slice.get(1)?]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

fn u64_to_f64(val: u64) -> f64 {
    let high = u32::try_from(val >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(val & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high).mul_add(4_294_967_296.0, f64::from(low))
}

/// Parse PNG `IHDR` dimensions, bit depth, and color type.
pub(crate) fn parse_png_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if !bytes.starts_with(&PNG_MAGIC) || bytes.get(12..16) != Some(b"IHDR") {
        return Err(DocsError::MediaFormat(
            "invalid PNG header or missing IHDR chunk".to_owned(),
        ));
    }
    let width = read_u32_be(bytes, 16)
        .ok_or_else(|| DocsError::MediaFormat("truncated PNG IHDR width".to_owned()))?;
    let height = read_u32_be(bytes, 20)
        .ok_or_else(|| DocsError::MediaFormat("truncated PNG IHDR height".to_owned()))?;
    let bit_depth = bytes.get(24).copied();
    let color_type = bytes.get(25).copied().map(|code| match code {
        0 => "grayscale".to_owned(),
        2 => "rgb".to_owned(),
        3 => "indexed".to_owned(),
        4 => "grayscale+alpha".to_owned(),
        6 => "rgba".to_owned(),
        other => format!("unknown({other})"),
    });

    Ok(MediaMetadata {
        container: MediaContainerKind::Png,
        file_size_bytes: total_file_bytes,
        duration_seconds: None,
        major_brand: None,
        compatible_brands: Vec::new(),
        video_streams: Vec::new(),
        audio_streams: Vec::new(),
        image: Some(ImageStreamInfo {
            width,
            height,
            bit_depth,
            color_space: color_type,
        }),
    })
}

/// Parse JPEG `SOFn` dimensions, bit precision, and color component count.
pub(crate) fn parse_jpeg_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if bytes.get(0..2) != Some(&[0xff, 0xd8]) {
        return Err(DocsError::MediaFormat("invalid JPEG SOI marker".to_owned()));
    }
    let mut pos = 2_usize;
    for _ in 0..MAX_JPEG_MARKERS {
        while bytes.get(pos) == Some(&0xff) {
            pos = pos.saturating_add(1);
        }
        let Some(&marker) = bytes.get(pos) else {
            break;
        };
        pos = pos.saturating_add(1);

        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
            continue;
        }

        let Some(seg_len) = read_u16_be(bytes, pos) else {
            break;
        };
        if seg_len < 2 {
            return Err(DocsError::MediaFormat(
                "invalid JPEG segment length".to_owned(),
            ));
        }

        let is_sof = matches!(
            marker,
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf
        );
        if is_sof {
            let precision = bytes.get(pos.saturating_add(2)).copied();
            let height = read_u16_be(bytes, pos.saturating_add(3))
                .ok_or_else(|| DocsError::MediaFormat("truncated JPEG SOF height".to_owned()))?;
            let width = read_u16_be(bytes, pos.saturating_add(5))
                .ok_or_else(|| DocsError::MediaFormat("truncated JPEG SOF width".to_owned()))?;
            let components = bytes.get(pos.saturating_add(7)).copied();
            let color_space = components.map(|cnt| match cnt {
                1 => "grayscale".to_owned(),
                3 => "ycbcr".to_owned(),
                4 => "cmyk".to_owned(),
                other => format!("{other}-channel"),
            });

            return Ok(MediaMetadata {
                container: MediaContainerKind::Jpeg,
                file_size_bytes: total_file_bytes,
                duration_seconds: None,
                major_brand: None,
                compatible_brands: Vec::new(),
                video_streams: Vec::new(),
                audio_streams: Vec::new(),
                image: Some(ImageStreamInfo {
                    width: u32::from(width),
                    height: u32::from(height),
                    bit_depth: precision,
                    color_space,
                }),
            });
        }

        pos = pos.saturating_add(usize::from(seg_len));
    }

    Err(DocsError::MediaFormat(
        "JPEG header did not contain a Start-Of-Frame (SOF) marker within bounded read".to_owned(),
    ))
}

/// Parse WebP (`VP8 `, `VP8L`, `VP8X`) dimensions.
pub(crate) fn parse_webp_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if bytes.get(0..4) != Some(b"RIFF") || bytes.get(8..12) != Some(b"WEBP") {
        return Err(DocsError::MediaFormat(
            "invalid WebP RIFF header".to_owned(),
        ));
    }
    let chunk = bytes.get(12..16).unwrap_or(&[]);
    let (width, height, color_space) =
        if chunk == b"VP8X" {
            let w_lo =
                u32::from(*bytes.get(24).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8X width".to_owned())
                })?);
            let w_mid =
                u32::from(*bytes.get(25).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8X width".to_owned())
                })?);
            let w_hi =
                u32::from(*bytes.get(26).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8X width".to_owned())
                })?);
            let h_lo =
                u32::from(*bytes.get(27).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8X height".to_owned())
                })?);
            let h_mid =
                u32::from(*bytes.get(28).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8X height".to_owned())
                })?);
            let h_hi =
                u32::from(*bytes.get(29).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8X height".to_owned())
                })?);
            let flags = bytes.get(20).copied().unwrap_or(0);
            let space = if (flags & 0x10) != 0 {
                Some("rgba".to_owned())
            } else {
                Some("rgb".to_owned())
            };
            (
                (w_lo | (w_mid << 8) | (w_hi << 16)).saturating_add(1),
                (h_lo | (h_mid << 8) | (h_hi << 16)).saturating_add(1),
                space,
            )
        } else if chunk == b"VP8L" {
            let bits = read_u32_le(bytes, 21)
                .ok_or_else(|| DocsError::MediaFormat("truncated WebP VP8L header".to_owned()))?;
            let width = (bits & 0x3fff).saturating_add(1);
            let height = ((bits >> 14) & 0x3fff).saturating_add(1);
            (width, height, Some("rgba".to_owned()))
        } else if chunk == b"VP8 " {
            let width = u32::from(
                read_u16_le(bytes, 26)
                    .ok_or_else(|| DocsError::MediaFormat("truncated WebP VP8 width".to_owned()))?
                    & 0x3fff,
            );
            let height = u32::from(
                read_u16_le(bytes, 28).ok_or_else(|| {
                    DocsError::MediaFormat("truncated WebP VP8 height".to_owned())
                })? & 0x3fff,
            );
            (width, height, Some("yuv".to_owned()))
        } else {
            return Err(DocsError::MediaFormat(
                "unrecognized WebP bitstream chunk".to_owned(),
            ));
        };

    Ok(MediaMetadata {
        container: MediaContainerKind::Webp,
        file_size_bytes: total_file_bytes,
        duration_seconds: None,
        major_brand: None,
        compatible_brands: Vec::new(),
        video_streams: Vec::new(),
        audio_streams: Vec::new(),
        image: Some(ImageStreamInfo {
            width,
            height,
            bit_depth: Some(8),
            color_space,
        }),
    })
}

/// Parse GIF87a/GIF89a logical screen dimensions.
pub(crate) fn parse_gif_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if !(bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Err(DocsError::MediaFormat("invalid GIF header".to_owned()));
    }
    let width = read_u16_le(bytes, 6)
        .ok_or_else(|| DocsError::MediaFormat("truncated GIF width".to_owned()))?;
    let height = read_u16_le(bytes, 8)
        .ok_or_else(|| DocsError::MediaFormat("truncated GIF height".to_owned()))?;

    Ok(MediaMetadata {
        container: MediaContainerKind::Gif,
        file_size_bytes: total_file_bytes,
        duration_seconds: None,
        major_brand: None,
        compatible_brands: Vec::new(),
        video_streams: Vec::new(),
        audio_streams: Vec::new(),
        image: Some(ImageStreamInfo {
            width: u32::from(width),
            height: u32::from(height),
            bit_depth: Some(8),
            color_space: Some("indexed".to_owned()),
        }),
    })
}

/// Parse WAV (`RIFF....WAVE`) `fmt ` and `data` chunk metadata and duration.
pub(crate) fn parse_wav_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if bytes.get(0..4) != Some(b"RIFF") || bytes.get(8..12) != Some(b"WAVE") {
        return Err(DocsError::MediaFormat(
            "invalid WAV RIFF/WAVE header".to_owned(),
        ));
    }

    let mut codec: Option<String> = None;
    let mut channels: Option<u16> = None;
    let mut sample_rate: Option<u32> = None;
    let mut byte_rate: Option<u32> = None;
    let mut bits_per_sample: Option<u16> = None;
    let mut data_size: Option<u32> = None;

    let mut pos = 12_usize;
    for _ in 0..MAX_WAV_CHUNKS {
        let Some(chunk_id) = bytes.get(pos..pos.saturating_add(4)) else {
            break;
        };
        let Some(chunk_size) = read_u32_le(bytes, pos.saturating_add(4)) else {
            break;
        };
        let payload_start = pos.saturating_add(8);

        if chunk_id == b"fmt " {
            let fmt_tag = read_u16_le(bytes, payload_start);
            codec = fmt_tag.map(|tag| match tag {
                1 => "pcm".to_owned(),
                3 => "ieee_float".to_owned(),
                6 => "alaw".to_owned(),
                7 => "mulaw".to_owned(),
                0xfffe => "pcm_extensible".to_owned(),
                other => format!("wav_fmt_{other:#06x}"),
            });
            channels = read_u16_le(bytes, payload_start.saturating_add(2));
            sample_rate = read_u32_le(bytes, payload_start.saturating_add(4));
            byte_rate = read_u32_le(bytes, payload_start.saturating_add(8));
            bits_per_sample = read_u16_le(bytes, payload_start.saturating_add(14));
        } else if chunk_id == b"data" {
            data_size = Some(chunk_size);
        }

        if codec.is_some() && data_size.is_some() {
            break;
        }

        let pad = usize::from((chunk_size & 1) != 0);
        let padded_size = usize::try_from(chunk_size)
            .unwrap_or(usize::MAX)
            .saturating_add(pad);
        let Some(next_pos) = payload_start.checked_add(padded_size) else {
            break;
        };
        if next_pos <= pos || next_pos > bytes.len() {
            break;
        }
        pos = next_pos;
    }

    let duration_seconds = match (data_size, byte_rate) {
        (Some(data_len), Some(rate)) if rate > 0 => {
            let secs = f64::from(data_len) / f64::from(rate);
            Some((secs * 1000.0).round() / 1000.0)
        }
        _ => None,
    };
    let bitrate_kbps = byte_rate.map(|rate| rate.saturating_mul(8) / 1_000);

    Ok(MediaMetadata {
        container: MediaContainerKind::Wav,
        file_size_bytes: total_file_bytes,
        duration_seconds,
        major_brand: None,
        compatible_brands: Vec::new(),
        video_streams: Vec::new(),
        audio_streams: vec![AudioStreamInfo {
            codec,
            sample_rate_hz: sample_rate,
            channels,
            bits_per_sample,
            bitrate_kbps,
            duration_seconds,
        }],
        image: None,
    })
}

/// Parse FLAC `fLaC` + `STREAMINFO` block metadata and duration.
pub(crate) fn parse_flac_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    if !bytes.starts_with(b"fLaC") || bytes.len() < 42 {
        return Err(DocsError::MediaFormat(
            "invalid or truncated FLAC STREAMINFO header".to_owned(),
        ));
    }
    let block_type = bytes.get(4).copied().unwrap_or(0) & 0x7f;
    if block_type != 0 {
        return Err(DocsError::MediaFormat(
            "FLAC file missing leading STREAMINFO block".to_owned(),
        ));
    }
    // STREAMINFO payload begins at offset 8; offsets 10..18 within payload hold sample_rate (20b),
    // channels (3b), bits_per_sample (5b), and total_samples (36b).
    let info = bytes
        .get(18..26)
        .ok_or_else(|| DocsError::MediaFormat("truncated FLAC STREAMINFO fields".to_owned()))?;
    let raw64 = u64::from_be_bytes([
        *info
            .first()
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(1)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(2)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(3)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(4)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(5)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(6)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
        *info
            .get(7)
            .ok_or_else(|| DocsError::MediaFormat("truncated FLAC".to_owned()))?,
    ]);
    let sample_rate = u32::try_from((raw64 >> 44) & 0xf_ffff).unwrap_or(0);
    let channels = u16::try_from(((raw64 >> 41) & 0x7).saturating_add(1)).unwrap_or(0);
    let bits_per_sample = u16::try_from(((raw64 >> 36) & 0x1f).saturating_add(1)).unwrap_or(0);
    let total_samples = raw64 & 0x0f_ffff_ffff;

    let duration_seconds = if sample_rate > 0 && total_samples > 0 {
        let secs = u64_to_f64(total_samples) / f64::from(sample_rate);
        Some((secs * 1000.0).round() / 1000.0)
    } else {
        None
    };

    Ok(MediaMetadata {
        container: MediaContainerKind::Flac,
        file_size_bytes: total_file_bytes,
        duration_seconds,
        major_brand: None,
        compatible_brands: Vec::new(),
        video_streams: Vec::new(),
        audio_streams: vec![AudioStreamInfo {
            codec: Some("flac".to_owned()),
            sample_rate_hz: (sample_rate > 0).then_some(sample_rate),
            channels: (channels > 0).then_some(channels),
            bits_per_sample: (bits_per_sample > 0).then_some(bits_per_sample),
            bitrate_kbps: None,
            duration_seconds,
        }],
        image: None,
    })
}

const MPEG1_L3_BITRATES: [u32; 16] = [
    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
];

const MPEG2_L3_BITRATES: [u32; 16] = [
    0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
];

const MPEG1_SAMPLE_RATES: [u32; 4] = [44_100, 48_000, 32_000, 0];
const MPEG2_SAMPLE_RATES: [u32; 4] = [22_050, 24_000, 16_000, 0];
const MPEG25_SAMPLE_RATES: [u32; 4] = [11_025, 12_000, 8_000, 0];

/// Returns `true` if `bytes` begins with an `ID3v2` tag or an MPEG-1/2 Layer III frame sync header.
pub(crate) fn looks_like_mp3(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"ID3") {
        return true;
    }
    parse_mp3_frame_header(bytes, 0).is_some()
}

struct Mp3FrameHeader {
    mpeg_version: u8,
    bitrate_kbps: u32,
    sample_rate_hz: u32,
    channels: u16,
    samples_per_frame: u32,
}

fn parse_mp3_frame_header(bytes: &[u8], off: usize) -> Option<Mp3FrameHeader> {
    let b0 = *bytes.get(off)?;
    let b1 = *bytes.get(off.checked_add(1)?)?;
    let b2 = *bytes.get(off.checked_add(2)?)?;
    let b3 = *bytes.get(off.checked_add(3)?)?;

    if b0 != 0xff || (b1 & 0xe0) != 0xe0 {
        return None;
    }
    let version_bits = (b1 >> 3) & 0x03;
    let layer_bits = (b1 >> 1) & 0x03;
    // Require valid MPEG version (!= 1) and Layer III (== 1)
    if version_bits == 1 || layer_bits != 1 {
        return None;
    }
    let bitrate_idx = usize::from((b2 >> 4) & 0x0f);
    let sr_idx = usize::from((b2 >> 2) & 0x03);
    if bitrate_idx == 0 || bitrate_idx == 15 || sr_idx == 3 {
        return None;
    }

    let (mpeg_version, bitrate_kbps, sample_rate_hz, samples_per_frame) = match version_bits {
        3 => (
            1,
            *MPEG1_L3_BITRATES.get(bitrate_idx)?,
            *MPEG1_SAMPLE_RATES.get(sr_idx)?,
            1_152,
        ),
        2 => (
            2,
            *MPEG2_L3_BITRATES.get(bitrate_idx)?,
            *MPEG2_SAMPLE_RATES.get(sr_idx)?,
            576,
        ),
        0 => (
            25,
            *MPEG2_L3_BITRATES.get(bitrate_idx)?,
            *MPEG25_SAMPLE_RATES.get(sr_idx)?,
            576,
        ),
        _ => return None,
    };

    if bitrate_kbps == 0 || sample_rate_hz == 0 {
        return None;
    }
    let channel_mode = (b3 >> 6) & 0x03;
    let channels = if channel_mode == 3 { 1 } else { 2 };

    Some(Mp3FrameHeader {
        mpeg_version,
        bitrate_kbps,
        sample_rate_hz,
        channels,
        samples_per_frame,
    })
}

/// Parse MP3 (optional `ID3v2` + MPEG Layer III frame header + optional Xing/Info frame count).
pub(crate) fn parse_mp3_metadata(
    bytes: &[u8],
    total_file_bytes: u64,
) -> Result<MediaMetadata, DocsError> {
    let mut start = 0_usize;
    if bytes.starts_with(b"ID3") && bytes.len() >= 10 {
        let s0 = usize::from(bytes.get(6).copied().unwrap_or(0) & 0x7f);
        let s1 = usize::from(bytes.get(7).copied().unwrap_or(0) & 0x7f);
        let s2 = usize::from(bytes.get(8).copied().unwrap_or(0) & 0x7f);
        let s3 = usize::from(bytes.get(9).copied().unwrap_or(0) & 0x7f);
        let tag_size = (s0 << 21) | (s1 << 14) | (s2 << 7) | s3;
        start = 10_usize.saturating_add(tag_size);
    }

    let scan_end = start.saturating_add(MAX_MP3_SYNC_SCAN).min(bytes.len());
    let mut found: Option<(usize, Mp3FrameHeader)> = None;
    let mut pos = start;
    while pos.saturating_add(4) <= scan_end {
        if let Some(hdr) = parse_mp3_frame_header(bytes, pos) {
            found = Some((pos, hdr));
            break;
        }
        pos = pos.saturating_add(1);
    }

    let (frame_pos, hdr) = found.ok_or_else(|| {
        DocsError::MediaFormat(
            "could not locate a valid MPEG Layer III frame header in MP3 file".to_owned(),
        )
    })?;

    // Check Xing/Info VBR header for exact frame count.
    let side_info_len = match (hdr.mpeg_version, hdr.channels) {
        (1, 1) => 17_usize,
        (1, _) => 32_usize,
        (_, 1) => 9_usize,
        _ => 17_usize,
    };
    let xing_off = frame_pos.saturating_add(4).saturating_add(side_info_len);
    let xing_frames = if matches!(
        bytes.get(xing_off..xing_off.saturating_add(4)),
        Some(b"Xing" | b"Info")
    ) {
        let flags = read_u32_be(bytes, xing_off.saturating_add(4)).unwrap_or(0);
        if (flags & 0x01) != 0 {
            read_u32_be(bytes, xing_off.saturating_add(8))
        } else {
            None
        }
    } else {
        None
    };

    let duration_seconds = if let Some(frames) = xing_frames {
        let total_samples = u64::from(frames).saturating_mul(u64::from(hdr.samples_per_frame));
        let secs = u64_to_f64(total_samples) / f64::from(hdr.sample_rate_hz);
        Some((secs * 1000.0).round() / 1000.0)
    } else {
        let audio_bytes = total_file_bytes.saturating_sub(u64::try_from(frame_pos).unwrap_or(0));
        let bytes_per_sec = u64::from(hdr.bitrate_kbps).saturating_mul(125);
        if bytes_per_sec > 0 && audio_bytes > 0 {
            let secs = u64_to_f64(audio_bytes) / u64_to_f64(bytes_per_sec);
            Some((secs * 1000.0).round() / 1000.0)
        } else {
            None
        }
    };

    Ok(MediaMetadata {
        container: MediaContainerKind::Mp3,
        file_size_bytes: total_file_bytes,
        duration_seconds,
        major_brand: None,
        compatible_brands: Vec::new(),
        video_streams: Vec::new(),
        audio_streams: vec![AudioStreamInfo {
            codec: Some("mp3".to_owned()),
            sample_rate_hz: Some(hdr.sample_rate_hz),
            channels: Some(hdr.channels),
            bits_per_sample: None,
            bitrate_kbps: Some(hdr.bitrate_kbps),
            duration_seconds,
        }],
        image: None,
    })
}

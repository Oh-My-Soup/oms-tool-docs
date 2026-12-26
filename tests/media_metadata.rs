//! Behavior-named integration tests for `MediaMetaInspector` and `ReadMediaMetaTool`
//! (MP4/ISO-BMFF, trailing-`moov` bounded seek, WebM/EBML, PNG, JPEG, WebP, GIF, WAV, MP3, FLAC).

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, LogicalCallId, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_docs::{
    DEFAULT_MAX_OUTPUT_BYTES, HARD_MAX_MEDIA_READ_BYTES, MediaContainerKind, MediaMetaInspector,
    MediaMetadata, ReadMediaMetaTool, VideoStreamInfo,
};

struct CountingWindowProxy {
    files: BTreeMap<String, Vec<u8>>,
}

impl CountingWindowProxy {
    fn from_entries(entries: Vec<(&str, Vec<u8>)>) -> Self {
        let mut files = BTreeMap::new();
        for (path, bytes) in entries {
            files.insert(path.to_owned(), bytes);
        }
        Self { files }
    }
}

#[async_trait]
impl HostCapProxy for CountingWindowProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        let Some(bytes) = self.files.get(req.relative_path.as_str()) else {
            return Err(SdkError::NotFound(req.relative_path.as_str().to_owned()));
        };
        let total_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let start = usize::try_from(req.offset)
            .unwrap_or(bytes.len())
            .min(bytes.len());
        let max_len = usize::try_from(req.max_bytes).unwrap_or(0);
        let end = start.saturating_add(max_len).min(bytes.len());
        Ok(HostFsReadResponse {
            content: bytes[start..end].to_vec(),
            eof: end >= bytes.len(),
            total_size,
        })
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Ok(HostFsListResponse {
            entries: Vec::new(),
            truncated: false,
        })
    }
}

fn make_invocation(args: serde_json::Value) -> ToolInvocation {
    let root_handle =
        ResourceHandleId::new(args["root_handle"].as_str().unwrap_or("workspace")).unwrap();
    let relative_path = RelativeResourcePath::parse(args["path"].as_str().unwrap()).unwrap();
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_media_meta".to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: vec![CapabilitySpec::FsRead {
            root_handle,
            subpath: Some(relative_path),
            constraints: FsConstraints::default(),
        }],
    }
}

fn make_ctx(proxy: Arc<dyn HostCapProxy>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: proxy,
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn mp4_box(fourcc: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = u32::try_from(8 + payload.len()).unwrap();
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&fourcc);
    out.extend_from_slice(payload);
    out
}

fn build_synthetic_mp4(mdat_len: usize) -> Vec<u8> {
    let mut ftyp_payload = Vec::new();
    ftyp_payload.extend_from_slice(b"isom");
    ftyp_payload.extend_from_slice(&512_u32.to_be_bytes());
    ftyp_payload.extend_from_slice(b"iso2avc1mp41");
    let ftyp = mp4_box(*b"ftyp", &ftyp_payload);

    // mvhd v0: timescale = 1000, duration = 5000 (5.0s)
    let mut mvhd_payload = vec![0_u8; 100];
    mvhd_payload[12..16].copy_from_slice(&1000_u32.to_be_bytes());
    mvhd_payload[16..20].copy_from_slice(&5000_u32.to_be_bytes());
    let mvhd = mp4_box(*b"mvhd", &mvhd_payload);

    // Video track: 1920x1080, avc1, 30 fps (timescale 30000, 150 samples * delta 1000)
    let mut tkhd_v = vec![0_u8; 84];
    tkhd_v[76..80].copy_from_slice(&(1920_u32 << 16).to_be_bytes());
    tkhd_v[80..84].copy_from_slice(&(1080_u32 << 16).to_be_bytes());

    let mut mdhd_v = vec![0_u8; 24];
    mdhd_v[12..16].copy_from_slice(&30_000_u32.to_be_bytes());
    mdhd_v[16..20].copy_from_slice(&150_000_u32.to_be_bytes());

    let mut hdlr_v = vec![0_u8; 24];
    hdlr_v[8..12].copy_from_slice(b"vide");

    let mut avc1_payload = vec![0_u8; 70];
    avc1_payload[24..26].copy_from_slice(&1920_u16.to_be_bytes());
    avc1_payload[26..28].copy_from_slice(&1080_u16.to_be_bytes());
    let avc1_box = mp4_box(*b"avc1", &avc1_payload);
    let mut video_stsd_payload = vec![0_u8; 8];
    video_stsd_payload[4..8].copy_from_slice(&1_u32.to_be_bytes());
    video_stsd_payload.extend_from_slice(&avc1_box);

    let mut stts_v_payload = vec![0_u8; 16];
    stts_v_payload[4..8].copy_from_slice(&1_u32.to_be_bytes());
    stts_v_payload[8..12].copy_from_slice(&150_u32.to_be_bytes());
    stts_v_payload[12..16].copy_from_slice(&1_000_u32.to_be_bytes());

    let stbl_v = mp4_box(
        *b"stbl",
        &[
            mp4_box(*b"stsd", &video_stsd_payload),
            mp4_box(*b"stts", &stts_v_payload),
        ]
        .concat(),
    );
    let minf_v = mp4_box(*b"minf", &stbl_v);
    let mdia_v = mp4_box(
        *b"mdia",
        &[
            mp4_box(*b"mdhd", &mdhd_v),
            mp4_box(*b"hdlr", &hdlr_v),
            minf_v,
        ]
        .concat(),
    );
    let trak_v = mp4_box(*b"trak", &[mp4_box(*b"tkhd", &tkhd_v), mdia_v].concat());

    // Audio track: mp4a, 48000 Hz, 2 channels, 16-bit
    let mut mdhd_a = vec![0_u8; 24];
    mdhd_a[12..16].copy_from_slice(&48_000_u32.to_be_bytes());
    mdhd_a[16..20].copy_from_slice(&240_000_u32.to_be_bytes());

    let mut hdlr_a = vec![0_u8; 24];
    hdlr_a[8..12].copy_from_slice(b"soun");

    let mut mp4a_payload = vec![0_u8; 28];
    mp4a_payload[16..18].copy_from_slice(&2_u16.to_be_bytes());
    mp4a_payload[18..20].copy_from_slice(&16_u16.to_be_bytes());
    mp4a_payload[24..26].copy_from_slice(&48_000_u16.to_be_bytes());
    let mp4a_box = mp4_box(*b"mp4a", &mp4a_payload);
    let mut audio_stsd_payload = vec![0_u8; 8];
    audio_stsd_payload[4..8].copy_from_slice(&1_u32.to_be_bytes());
    audio_stsd_payload.extend_from_slice(&mp4a_box);

    let stbl_a = mp4_box(*b"stbl", &mp4_box(*b"stsd", &audio_stsd_payload));
    let minf_a = mp4_box(*b"minf", &stbl_a);
    let mdia_a = mp4_box(
        *b"mdia",
        &[
            mp4_box(*b"mdhd", &mdhd_a),
            mp4_box(*b"hdlr", &hdlr_a),
            minf_a,
        ]
        .concat(),
    );
    let trak_a = mp4_box(*b"trak", &mdia_a);

    let moov = mp4_box(*b"moov", &[mvhd, trak_v, trak_a].concat());

    if mdat_len > 0 {
        let mdat = mp4_box(*b"mdat", &vec![0_u8; mdat_len]);
        [ftyp, mdat, moov].concat()
    } else {
        [ftyp, moov].concat()
    }
}

fn ebml_vint_size(len: usize) -> Vec<u8> {
    if len < 0x7f {
        vec![0x80 | u8::try_from(len).unwrap()]
    } else if len < 0x3fff {
        let val = u16::try_from(len).unwrap() | 0x4000;
        val.to_be_bytes().to_vec()
    } else {
        let val = u32::try_from(len).unwrap() | 0x1000_0000;
        val.to_be_bytes().to_vec()
    }
}

fn ebml_elem(id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(id);
    out.extend_from_slice(&ebml_vint_size(payload.len()));
    out.extend_from_slice(payload);
    out
}

fn build_synthetic_webm() -> Vec<u8> {
    let doctype = ebml_elem(&[0x42, 0x82], b"webm");
    let ebml_hdr = ebml_elem(&[0x1a, 0x45, 0xdf, 0xa3], &doctype);

    let ts_scale = ebml_elem(&[0x2a, 0xd7, 0xb1], &1_000_000_u32.to_be_bytes());
    let duration = ebml_elem(&[0x44, 0x89], &12_500.0_f64.to_be_bytes());
    let info = ebml_elem(&[0x15, 0x49, 0xa9, 0x66], &[ts_scale, duration].concat());

    let video_dims = [
        ebml_elem(&[0xb0], &1280_u16.to_be_bytes()),
        ebml_elem(&[0xba], &720_u16.to_be_bytes()),
    ]
    .concat();
    let v_track = ebml_elem(
        &[0xae],
        &[
            ebml_elem(&[0x83], &[1]),
            ebml_elem(&[0x86], b"V_VP9"),
            ebml_elem(&[0xe0], &video_dims),
        ]
        .concat(),
    );

    let audio_props = [
        ebml_elem(&[0xb5], &48_000.0_f32.to_be_bytes()),
        ebml_elem(&[0x9f], &[2]),
    ]
    .concat();
    let a_track = ebml_elem(
        &[0xae],
        &[
            ebml_elem(&[0x83], &[2]),
            ebml_elem(&[0x86], b"A_OPUS"),
            ebml_elem(&[0xe1], &audio_props),
        ]
        .concat(),
    );

    let tracks = ebml_elem(&[0x16, 0x54, 0xae, 0x6b], &[v_track, a_track].concat());
    let segment = ebml_elem(&[0x18, 0x53, 0x80, 0x67], &[info, tracks].concat());
    [ebml_hdr, segment].concat()
}

fn build_synthetic_webm_with_segment_vint(segment_size_vint: &[u8], trailer: &[u8]) -> Vec<u8> {
    let doctype = ebml_elem(&[0x42, 0x82], b"webm");
    let ebml_hdr = ebml_elem(&[0x1a, 0x45, 0xdf, 0xa3], &doctype);

    let ts_scale = ebml_elem(&[0x2a, 0xd7, 0xb1], &1_000_000_u32.to_be_bytes());
    let duration = ebml_elem(&[0x44, 0x89], &12_500.0_f64.to_be_bytes());
    let info = ebml_elem(&[0x15, 0x49, 0xa9, 0x66], &[ts_scale, duration].concat());

    let video_dims = [
        ebml_elem(&[0xb0], &1280_u16.to_be_bytes()),
        ebml_elem(&[0xba], &720_u16.to_be_bytes()),
    ]
    .concat();
    let v_track = ebml_elem(
        &[0xae],
        &[
            ebml_elem(&[0x83], &[1]),
            ebml_elem(&[0x86], b"V_VP9"),
            ebml_elem(&[0xe0], &video_dims),
        ]
        .concat(),
    );
    let tracks = ebml_elem(&[0x16, 0x54, 0xae, 0x6b], &v_track);
    let cluster = ebml_elem(&[0x1f, 0x43, 0xb6, 0x75], &[0x00]);
    let segment_body = [info, tracks, cluster].concat();

    let mut out = ebml_hdr;
    out.extend_from_slice(&[0x18, 0x53, 0x80, 0x67]);
    out.extend_from_slice(segment_size_vint);
    out.extend_from_slice(&segment_body);
    out.extend_from_slice(trailer);
    out
}

#[test]
fn mp4_header_extracts_brand_duration_video_dimensions_fps_and_audio_codec() {
    let mp4_bytes = build_synthetic_mp4(0);
    let meta = MediaMetaInspector::inspect_bytes(&mp4_bytes, None).unwrap();

    assert_eq!(meta.container, MediaContainerKind::Mp4);
    assert_eq!(meta.major_brand.as_deref(), Some("isom"));
    assert_eq!(meta.duration_seconds, Some(5.0));
    assert_eq!(meta.video_streams.len(), 1);
    assert_eq!(meta.video_streams[0].codec.as_deref(), Some("h264 (avc1)"));
    assert_eq!(meta.video_streams[0].width, Some(1920));
    assert_eq!(meta.video_streams[0].height, Some(1080));
    assert_eq!(meta.video_streams[0].fps, Some(30.0));

    assert_eq!(meta.audio_streams.len(), 1);
    assert_eq!(meta.audio_streams[0].codec.as_deref(), Some("aac (mp4a)"));
    assert_eq!(meta.audio_streams[0].sample_rate_hz, Some(48_000));
    assert_eq!(meta.audio_streams[0].channels, Some(2));
}

#[tokio::test]
async fn mp4_with_trailing_moov_after_mdat_extracts_metadata_via_bounded_window_seek() {
    let mp4_bytes = build_synthetic_mp4(4_096);
    let proxy: Arc<dyn HostCapProxy> = Arc::new(CountingWindowProxy::from_entries(vec![(
        "clips/demo.mp4",
        mp4_bytes,
    )]));
    let tool = ReadMediaMetaTool::new();

    // Window is far smaller than the 4 KiB mdat, forcing a bounded seek to the trailing `moov`.
    let out = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "clips/demo.mp4",
                "max_read_bytes": 1024
            })),
            make_ctx(proxy),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text } = &out.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(text.contains("container: mp4"));
    assert!(text.contains("1920x1080"));
    assert!(text.contains("duration: 5.000s"));
    assert_eq!(
        out.details_json["metadata"]["video_streams"][0]["width"],
        1920
    );
}

#[test]
fn webm_ebml_header_extracts_doctype_duration_video_and_audio_tracks() {
    let webm_bytes = build_synthetic_webm();
    let meta = MediaMetaInspector::inspect_bytes(&webm_bytes, None).unwrap();

    assert_eq!(meta.container, MediaContainerKind::Webm);
    assert_eq!(meta.duration_seconds, Some(12.5));
    assert_eq!(meta.video_streams[0].codec.as_deref(), Some("V_VP9"));
    assert_eq!(meta.video_streams[0].width, Some(1280));
    assert_eq!(meta.video_streams[0].height, Some(720));
    assert_eq!(meta.audio_streams[0].codec.as_deref(), Some("A_OPUS"));
    assert_eq!(meta.audio_streams[0].sample_rate_hz, Some(48_000));
    assert_eq!(meta.audio_streams[0].channels, Some(2));
}

#[test]
fn webm_ebml_unknown_size_eight_byte_segment_parses_without_shift_overflow() {
    // Standard Matroska/WebM unknown-size 8-byte Segment VINT: `0x01 0xFF*7`.
    let unknown_vint = [0x01_u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let webm_bytes = build_synthetic_webm_with_segment_vint(&unknown_vint, &[]);

    let meta = MediaMetaInspector::inspect_bytes(&webm_bytes, None).unwrap();
    assert_eq!(meta.container, MediaContainerKind::Webm);
    assert_eq!(meta.duration_seconds, Some(12.5));
    assert_eq!(meta.video_streams.len(), 1);
    assert_eq!(meta.video_streams[0].codec.as_deref(), Some("V_VP9"));
    assert_eq!(meta.video_streams[0].width, Some(1280));
    assert_eq!(meta.video_streams[0].height, Some(720));
}

#[test]
fn webm_ebml_explicit_eight_byte_vint_segment_size_decodes_exact_length() {
    // Build once with placeholder size to compute exact segment body length, then encode as
    // explicit 8-byte VINT (`0x01 ...`) followed by trailing bytes outside the Segment.
    let probe = build_synthetic_webm_with_segment_vint(&[0x01, 0, 0, 0, 0, 0, 0, 0], &[]);
    let segment_header_pos = probe
        .windows(4)
        .position(|window| window == [0x18, 0x53, 0x80, 0x67])
        .unwrap();
    let body_len = u64::try_from(probe.len() - (segment_header_pos + 12)).unwrap();
    let mut exact_vint = body_len.to_be_bytes();
    exact_vint[0] = 0x01;

    let webm_bytes = build_synthetic_webm_with_segment_vint(&exact_vint, b"TRAILING_AFTER_SEG");
    let meta = MediaMetaInspector::inspect_bytes(&webm_bytes, None).unwrap();
    assert_eq!(meta.container, MediaContainerKind::Webm);
    assert_eq!(meta.duration_seconds, Some(12.5));
    assert_eq!(meta.video_streams.len(), 1);
    assert_eq!(meta.video_streams[0].width, Some(1280));
    assert_eq!(meta.video_streams[0].height, Some(720));
}

#[test]
fn webm_ebml_overflowing_duration_product_omits_non_finite_duration() {
    for (scale_ns, raw_duration) in [
        (u64::MAX, f64::MAX),
        (1_000_000_000_u64, f64::MAX),
        (1_000_000_u64, f64::INFINITY),
        (1_000_000_u64, f64::NAN),
    ] {
        let doctype = ebml_elem(&[0x42, 0x82], b"webm");
        let ebml_hdr = ebml_elem(&[0x1a, 0x45, 0xdf, 0xa3], &doctype);
        let ts_scale = ebml_elem(&[0x2a, 0xd7, 0xb1], &scale_ns.to_be_bytes());
        let duration = ebml_elem(&[0x44, 0x89], &raw_duration.to_be_bytes());
        let info = ebml_elem(&[0x15, 0x49, 0xa9, 0x66], &[ts_scale, duration].concat());
        let segment = ebml_elem(&[0x18, 0x53, 0x80, 0x67], &info);
        let webm = [ebml_hdr, segment].concat();

        let meta = MediaMetaInspector::inspect_bytes(&webm, None).unwrap();
        assert_eq!(meta.container, MediaContainerKind::Webm);
        assert_eq!(
            meta.duration_seconds, None,
            "expected None for non-finite duration (scale={scale_ns}, raw={raw_duration})"
        );
    }
}

#[test]
fn png_jpeg_webp_and_gif_headers_extract_dimensions_and_color_space() {
    // PNG 640x480 8-bit RGBA
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    png.extend_from_slice(&13_u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&640_u32.to_be_bytes());
    png.extend_from_slice(&480_u32.to_be_bytes());
    png.push(8); // bit depth
    png.push(6); // RGBA
    png.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
    let png_meta = MediaMetaInspector::inspect_bytes(&png, None).unwrap();
    assert_eq!(png_meta.container, MediaContainerKind::Png);
    let png_img = png_meta.image.unwrap();
    assert_eq!((png_img.width, png_img.height), (640, 480));
    assert_eq!(png_img.color_space.as_deref(), Some("rgba"));

    // JPEG 800x600 8-bit YCbCr (SOF0)
    let jpeg: Vec<u8> = vec![
        0xff, 0xd8, // SOI
        0xff, 0xc0, // SOF0
        0x00, 0x11, // length 17
        0x08, // precision 8
        0x02, 0x58, // height 600
        0x03, 0x20, // width 800
        0x03, // 3 components (YCbCr)
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xd9, // EOI
    ];
    let jpg_meta = MediaMetaInspector::inspect_bytes(&jpeg, None).unwrap();
    assert_eq!(jpg_meta.container, MediaContainerKind::Jpeg);
    let jpg_img = jpg_meta.image.unwrap();
    assert_eq!((jpg_img.width, jpg_img.height), (800, 600));
    assert_eq!(jpg_img.color_space.as_deref(), Some("ycbcr"));

    // WebP VP8X 320x240 with alpha
    let mut webp = Vec::new();
    webp.extend_from_slice(b"RIFF");
    webp.extend_from_slice(&22_u32.to_le_bytes());
    webp.extend_from_slice(b"WEBPVP8X");
    webp.extend_from_slice(&10_u32.to_le_bytes());
    webp.extend_from_slice(&[0x10, 0, 0, 0]); // alpha flag
    webp.extend_from_slice(&[0x3f, 0x01, 0x00]); // 320 - 1 = 319 = 0x013f
    webp.extend_from_slice(&[0xef, 0x00, 0x00]); // 240 - 1 = 239 = 0x00ef
    let webp_meta = MediaMetaInspector::inspect_bytes(&webp, None).unwrap();
    assert_eq!(webp_meta.container, MediaContainerKind::Webp);
    assert_eq!(
        (
            webp_meta.image.as_ref().unwrap().width,
            webp_meta.image.as_ref().unwrap().height
        ),
        (320, 240)
    );

    // GIF89a 128x64
    let mut gif = Vec::new();
    gif.extend_from_slice(b"GIF89a");
    gif.extend_from_slice(&128_u16.to_le_bytes());
    gif.extend_from_slice(&64_u16.to_le_bytes());
    let gif_meta = MediaMetaInspector::inspect_bytes(&gif, None).unwrap();
    assert_eq!(gif_meta.container, MediaContainerKind::Gif);
    assert_eq!(
        (
            gif_meta.image.as_ref().unwrap().width,
            gif_meta.image.as_ref().unwrap().height
        ),
        (128, 64)
    );
}

#[test]
fn wav_mp3_and_flac_headers_extract_codec_sample_rate_channels_and_duration() {
    // WAV: PCM 44100 Hz, 2ch, 16-bit -> byte_rate = 176400; 2.0s data = 352800 bytes
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&36_u32.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes());
    wav.extend_from_slice(&1_u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&2_u16.to_le_bytes()); // Stereo
    wav.extend_from_slice(&44_100_u32.to_le_bytes());
    wav.extend_from_slice(&176_400_u32.to_le_bytes());
    wav.extend_from_slice(&4_u16.to_le_bytes());
    wav.extend_from_slice(&16_u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&352_800_u32.to_le_bytes());

    let wav_meta = MediaMetaInspector::inspect_bytes(&wav, Some(352_844)).unwrap();
    assert_eq!(wav_meta.container, MediaContainerKind::Wav);
    assert_eq!(wav_meta.duration_seconds, Some(2.0));
    assert_eq!(wav_meta.audio_streams[0].codec.as_deref(), Some("pcm"));
    assert_eq!(wav_meta.audio_streams[0].sample_rate_hz, Some(44_100));
    assert_eq!(wav_meta.audio_streams[0].channels, Some(2));
    assert_eq!(wav_meta.audio_streams[0].bits_per_sample, Some(16));

    // MP3: ID3v2 (empty 10-byte header) + MPEG1 Layer III 128kbps 44100Hz Stereo + Xing 100 frames
    // Header bytes: 0xFF, 0xFB (MPEG1=3, Layer3=1, no CRC=1), 0x90 (128kbps=9, 44.1kHz=0), 0x00 (Stereo)
    let mut mp3 = Vec::new();
    mp3.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x00");
    mp3.extend_from_slice(&[0xff, 0xfb, 0x90, 0x00]);
    mp3.extend_from_slice(&[0_u8; 32]); // MPEG1 stereo side info
    mp3.extend_from_slice(b"Xing");
    mp3.extend_from_slice(&1_u32.to_be_bytes()); // frames flag
    mp3.extend_from_slice(&100_u32.to_be_bytes()); // 100 * 1152 / 44100 = 2.612s
    let mp3_meta = MediaMetaInspector::inspect_bytes(&mp3, None).unwrap();
    assert_eq!(mp3_meta.container, MediaContainerKind::Mp3);
    assert_eq!(mp3_meta.audio_streams[0].sample_rate_hz, Some(44_100));
    assert_eq!(mp3_meta.audio_streams[0].bitrate_kbps, Some(128));
    assert_eq!(mp3_meta.audio_streams[0].channels, Some(2));
    assert_eq!(mp3_meta.duration_seconds, Some(2.612));

    // FLAC: 48000 Hz, 2ch, 24-bit, 96000 samples (2.0s)
    let mut flac = Vec::new();
    flac.extend_from_slice(b"fLaC");
    flac.push(0x80); // last block + STREAMINFO (0)
    flac.extend_from_slice(&[0, 0, 34]); // 34 bytes
    flac.extend_from_slice(&[0_u8; 10]); // min/max block & frame sizes
    let sample_rate: u64 = 48_000;
    let channel_bits: u64 = 1;
    let bit_depth_bits: u64 = 23;
    let total_samples: u64 = 96_000;
    let packed: u64 =
        (sample_rate << 44) | (channel_bits << 41) | (bit_depth_bits << 36) | total_samples;
    flac.extend_from_slice(&packed.to_be_bytes());
    flac.extend_from_slice(&[0_u8; 16]); // MD5
    let flac_meta = MediaMetaInspector::inspect_bytes(&flac, None).unwrap();
    assert_eq!(flac_meta.container, MediaContainerKind::Flac);
    assert_eq!(flac_meta.duration_seconds, Some(2.0));
    assert_eq!(flac_meta.audio_streams[0].sample_rate_hz, Some(48_000));
    assert_eq!(flac_meta.audio_streams[0].channels, Some(2));
    assert_eq!(flac_meta.audio_streams[0].bits_per_sample, Some(24));
}

fn build_ebml_with_custom_strings(doctype_bytes: &[u8], codec_id_bytes: &[u8]) -> Vec<u8> {
    let doctype = ebml_elem(&[0x42, 0x82], doctype_bytes);
    let ebml_hdr = ebml_elem(&[0x1a, 0x45, 0xdf, 0xa3], &doctype);

    let video_dims = [
        ebml_elem(&[0xb0], &640_u16.to_be_bytes()),
        ebml_elem(&[0xba], &480_u16.to_be_bytes()),
    ]
    .concat();
    let v_track = ebml_elem(
        &[0xae],
        &[
            ebml_elem(&[0x83], &[1]),
            ebml_elem(&[0x86], codec_id_bytes),
            ebml_elem(&[0xe0], &video_dims),
        ]
        .concat(),
    );
    let tracks = ebml_elem(&[0x16, 0x54, 0xae, 0x6b], &v_track);
    let segment = ebml_elem(&[0x18, 0x53, 0x80, 0x67], &tracks);
    [ebml_hdr, segment].concat()
}

#[test]
fn webm_ebml_oversized_doctype_and_codec_id_are_bounded_and_sanitized() {
    // 1. Oversized payloads with embedded control bytes are capped and stripped cleanly.
    let mut big_doctype = b"custom\x01\x1b[31m\n\r\t".to_vec();
    big_doctype.extend(std::iter::repeat_n(b'A', 256 * 1024));
    let mut big_codec = b"V_TEST\x01\x02\nspoof\x7f".to_vec();
    big_codec.extend(std::iter::repeat_n(b'Z', 512 * 1024));

    let oversized = build_ebml_with_custom_strings(&big_doctype, &big_codec);
    let meta = MediaMetaInspector::inspect_bytes(&oversized, None).unwrap();

    let brand = meta.major_brand.as_deref().unwrap();
    assert!(
        brand.len() <= 128,
        "doc_type exceeded safe cap: {}",
        brand.len()
    );
    assert!(brand.starts_with("custom[31m"));
    assert!(brand.chars().all(|ch| !ch.is_control()));

    assert_eq!(meta.video_streams.len(), 1);
    let codec = meta.video_streams[0].codec.as_deref().unwrap();
    assert!(
        codec.len() <= 128,
        "codec_id exceeded safe cap: {}",
        codec.len()
    );
    assert!(codec.starts_with("V_TESTspoof"));
    assert!(codec.chars().all(|ch| !ch.is_control()));

    // 2. Pure control-byte payloads sanitize to None instead of JSON-escaping megabytes.
    let ctrl_only = vec![0x01_u8; 256 * 1024];
    let ctrl_ebml = build_ebml_with_custom_strings(&ctrl_only, &ctrl_only);
    let ctrl_meta = MediaMetaInspector::inspect_bytes(&ctrl_ebml, None).unwrap();
    assert_eq!(ctrl_meta.major_brand, None);
    assert_eq!(ctrl_meta.video_streams[0].codec, None);

    // 3. Valid "webm" with large trailing NUL padding still identifies WebM cleanly.
    let mut nul_padded_webm = b"webm".to_vec();
    nul_padded_webm.extend(std::iter::repeat_n(0_u8, 64 * 1024));
    let padded_ebml = build_ebml_with_custom_strings(&nul_padded_webm, b"V_VP9\0\0\0");
    let padded_meta = MediaMetaInspector::inspect_bytes(&padded_ebml, None).unwrap();
    assert_eq!(padded_meta.container, MediaContainerKind::Webm);
    assert_eq!(padded_meta.major_brand.as_deref(), Some("webm"));
    assert_eq!(padded_meta.video_streams[0].codec.as_deref(), Some("V_VP9"));

    // 4. Excessive track entry floods are capped cleanly per stream kind.
    let doctype = ebml_elem(&[0x42, 0x82], b"webm");
    let ebml_hdr = ebml_elem(&[0x1a, 0x45, 0xdf, 0xa3], &doctype);
    let mut track_entries = Vec::new();
    for _ in 0..120 {
        track_entries.extend_from_slice(&ebml_elem(
            &[0xae],
            &[ebml_elem(&[0x83], &[1]), ebml_elem(&[0x86], b"V_VP9")].concat(),
        ));
        track_entries.extend_from_slice(&ebml_elem(
            &[0xae],
            &[ebml_elem(&[0x83], &[2]), ebml_elem(&[0x86], b"A_OPUS")].concat(),
        ));
    }
    let tracks = ebml_elem(&[0x16, 0x54, 0xae, 0x6b], &track_entries);
    let segment = ebml_elem(&[0x18, 0x53, 0x80, 0x67], &tracks);
    let many_tracks_ebml = [ebml_hdr, segment].concat();
    let many_meta = MediaMetaInspector::inspect_bytes(&many_tracks_ebml, None).unwrap();
    assert_eq!(many_meta.video_streams.len(), 64);
    assert_eq!(many_meta.audio_streams.len(), 64);
}

#[tokio::test]
async fn read_media_meta_tool_bounds_formatted_summary_and_details_for_oversized_ebml_strings() {
    // 1.5 MiB doc_type + 1.5 MiB codec_id filled with control bytes and ASCII characters.
    let mut huge_doctype = Vec::with_capacity(1_536 * 1024);
    huge_doctype.extend_from_slice(b"huge");
    huge_doctype.extend(std::iter::repeat_n(b'x', 1_024 * 1024));
    huge_doctype.extend(std::iter::repeat_n(0x01_u8, 512 * 1024));

    let mut huge_codec = Vec::with_capacity(1_536 * 1024);
    huge_codec.extend_from_slice(b"V_HUGE\x01");
    huge_codec.extend(std::iter::repeat_n(b'y', 1_024 * 1024));
    huge_codec.extend(std::iter::repeat_n(0x02_u8, 512 * 1024));

    let ebml_bytes = build_ebml_with_custom_strings(&huge_doctype, &huge_codec);
    let proxy: Arc<dyn HostCapProxy> = Arc::new(CountingWindowProxy::from_entries(vec![(
        "clips/oversized.mkv",
        ebml_bytes,
    )]));
    let tool = ReadMediaMetaTool::new();

    let out = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "clips/oversized.mkv",
                "max_read_bytes": HARD_MAX_MEDIA_READ_BYTES
            })),
            make_ctx(proxy),
        )
        .await
        .unwrap();

    let ContentBlock::Text { text } = &out.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(
        text.len() <= DEFAULT_MAX_OUTPUT_BYTES,
        "formatted summary exceeded DEFAULT_MAX_OUTPUT_BYTES: {}",
        text.len()
    );
    assert!(
        text.len() < 4_096,
        "sanitized EBML summary should stay compact, got {} bytes",
        text.len()
    );
    assert!(
        text.chars().all(|ch| ch == '\n' || !ch.is_control()),
        "summary must not contain control characters"
    );

    let serialized_details = serde_json::to_string(&out.details_json).unwrap();
    assert!(
        serialized_details.len() <= DEFAULT_MAX_OUTPUT_BYTES,
        "details_json exceeded DEFAULT_MAX_OUTPUT_BYTES: {}",
        serialized_details.len()
    );
    assert!(
        serialized_details.len() < 4_096,
        "sanitized EBML details_json should stay compact, got {} bytes",
        serialized_details.len()
    );
    assert!(
        out.details_json["metadata"]["major_brand"]
            .as_str()
            .unwrap()
            .len()
            <= 128
    );
    assert!(
        out.details_json["metadata"]["video_streams"][0]["codec"]
            .as_str()
            .unwrap()
            .len()
            <= 128
    );
    assert_eq!(out.details_json["truncated"], false);

    // Direct MediaMetadata::format_summary() also enforces DEFAULT_MAX_OUTPUT_BYTES on oversized structs.
    let synthetic = MediaMetadata {
        container: MediaContainerKind::Matroska,
        file_size_bytes: 1_048_576,
        duration_seconds: Some(1.0),
        major_brand: Some("é".repeat(DEFAULT_MAX_OUTPUT_BYTES)),
        compatible_brands: Vec::new(),
        video_streams: vec![VideoStreamInfo {
            codec: Some("V_TEST".to_owned()),
            width: Some(1920),
            height: Some(1080),
            fps: None,
            duration_seconds: None,
        }],
        audio_streams: Vec::new(),
        image: None,
    };
    let summary = synthetic.format_summary();
    assert!(summary.len() <= DEFAULT_MAX_OUTPUT_BYTES);
    assert!(summary.starts_with("container: matroska (1048576 bytes)\nbrand: "));
}

//! Pure-Rust bounded media container header & metadata inspector (`MediaMetaInspector`) and
//! OMS Slot 3 tool (`ReadMediaMetaTool` / `video_read` metadata reader).
//!
//! Supports MP4/ISO-BMFF, WebM/Matroska (EBML), PNG, JPEG, WebP, GIF, WAV, MP3, and FLAC with
//! strictly bounded reads (including a bounded tail-window seek when an MP4 `moov` atom sits
//! after `mdat`).

pub(crate) mod ebml;
pub(crate) mod image_audio;
pub(crate) mod mp4;

use std::path::PathBuf;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};

use crate::{
    bounds::{
        DEFAULT_MAX_MEDIA_READ_BYTES, DEFAULT_MAX_OUTPUT_BYTES, MediaContainerKind,
        truncate_utf8_bounded,
    },
    error::DocsError,
    io_bridge::{
        default_fs_read_capabilities, default_workspace_read_footprint, invocation_read_footprint,
        parse_non_root_relative_path, read_file_window, resolve_root_handle, run_blocking,
        single_file_fs_read_capabilities,
    },
};

/// Canonical OMS tool identifier for [`ReadMediaMetaTool`].
pub const READ_MEDIA_META_TOOL_ID: &str = "read_media_meta";

/// Optional alias matching upstream `video_read` metadata surface.
pub const VIDEO_READ_TOOL_ALIAS: &str = "video_read";

/// Hard upper bound on bytes read during a single media header inspection pass (4 MiB).
pub const HARD_MAX_MEDIA_READ_BYTES: usize = 4 * 1024 * 1024;

/// Extracted video track stream metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoStreamInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<f64>,
}

/// Extracted audio track stream metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioStreamInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate_hz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits_per_sample: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<f64>,
}

/// Extracted still-image stream metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageStreamInfo {
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_depth: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_space: Option<String>,
}

/// Unified container and stream metadata extracted from a media header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaMetadata {
    pub container: MediaContainerKind,
    pub file_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub major_brand: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatible_brands: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub video_streams: Vec<VideoStreamInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audio_streams: Vec<AudioStreamInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageStreamInfo>,
}

struct BoundedSummary {
    out: String,
    max_output_bytes: usize,
    truncated: bool,
}

impl BoundedSummary {
    const fn new(max_output_bytes: usize) -> Self {
        Self {
            out: String::new(),
            max_output_bytes,
            truncated: false,
        }
    }

    fn push(&mut self, segment: &str) {
        if self.truncated {
            return;
        }
        let remaining = self.max_output_bytes.saturating_sub(self.out.len());
        if segment.len() > remaining {
            let mut cut = remaining;
            while cut > 0 && !segment.is_char_boundary(cut) {
                cut = cut.saturating_sub(1);
            }
            self.out.push_str(segment.get(..cut).unwrap_or(""));
            self.truncated = true;
        } else {
            self.out.push_str(segment);
        }
    }

    fn finish(self) -> (String, bool) {
        let (bounded, cut) = truncate_utf8_bounded(self.out, self.max_output_bytes);
        (bounded, self.truncated || cut)
    }
}

impl MediaMetadata {
    /// Format a compact, UTF-8 byte-bounded human-readable summary of this media container and
    /// its streams (`CS-37`).
    pub fn format_summary(&self) -> String {
        self.format_summary_bounded(DEFAULT_MAX_OUTPUT_BYTES).0
    }

    fn format_summary_bounded(&self, max_output_bytes: usize) -> (String, bool) {
        let mut summary = BoundedSummary::new(max_output_bytes);

        summary.push(&format!(
            "container: {} ({} bytes)",
            self.container.as_str(),
            self.file_size_bytes
        ));
        if let Some(ref brand) = self.major_brand {
            summary.push("\nbrand: ");
            summary.push(brand);
        }
        if let Some(dur) = self.duration_seconds {
            summary.push(&format!("\nduration: {dur:.3}s"));
        }
        if let Some(ref img) = self.image {
            summary.push(&format!("\nimage: {}x{}", img.width, img.height));
            if let Some(bits) = img.bit_depth {
                summary.push(&format!(", {bits}-bit"));
            }
            if let Some(ref space) = img.color_space {
                summary.push(", ");
                summary.push(space);
            }
        }
        for (idx, video) in self.video_streams.iter().enumerate() {
            if summary.truncated {
                break;
            }
            summary.push(&format!("\nvideo[{idx}]: "));
            let mut wrote_field = false;
            if let Some(ref codec) = video.codec {
                summary.push(codec);
                wrote_field = true;
            }
            if let (Some(width), Some(height)) = (video.width, video.height) {
                if wrote_field {
                    summary.push(", ");
                }
                summary.push(&format!("{width}x{height}"));
                wrote_field = true;
            }
            if let Some(fps) = video.fps {
                if wrote_field {
                    summary.push(", ");
                }
                summary.push(&format!("{fps:.2} fps"));
            }
        }
        for (idx, audio) in self.audio_streams.iter().enumerate() {
            if summary.truncated {
                break;
            }
            summary.push(&format!("\naudio[{idx}]: "));
            let mut wrote_field = false;
            if let Some(ref codec) = audio.codec {
                summary.push(codec);
                wrote_field = true;
            }
            if let Some(rate) = audio.sample_rate_hz {
                if wrote_field {
                    summary.push(", ");
                }
                summary.push(&format!("{rate} Hz"));
                wrote_field = true;
            }
            if let Some(ch) = audio.channels {
                if wrote_field {
                    summary.push(", ");
                }
                summary.push(&format!("{ch} ch"));
                wrote_field = true;
            }
            if let Some(bits) = audio.bits_per_sample {
                if wrote_field {
                    summary.push(", ");
                }
                summary.push(&format!("{bits}-bit"));
                wrote_field = true;
            }
            if let Some(kbps) = audio.bitrate_kbps {
                if wrote_field {
                    summary.push(", ");
                }
                summary.push(&format!("{kbps} kbps"));
            }
        }

        summary.finish()
    }
}

/// Pure-Rust media container header metadata inspector.
#[derive(Debug, Clone, Copy, Default)]
pub struct MediaMetaInspector;

impl MediaMetaInspector {
    /// Detect the media container kind from leading magic bytes.
    pub fn detect_container(bytes: &[u8]) -> Option<MediaContainerKind> {
        if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
            Some(MediaContainerKind::Png)
        } else if bytes.starts_with(&[0xff, 0xd8]) {
            Some(MediaContainerKind::Jpeg)
        } else if bytes.get(0..4) == Some(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
            Some(MediaContainerKind::Webp)
        } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            Some(MediaContainerKind::Gif)
        } else if bytes.get(0..4) == Some(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
            Some(MediaContainerKind::Wav)
        } else if bytes.starts_with(b"fLaC") {
            Some(MediaContainerKind::Flac)
        } else if ebml::looks_like_ebml(bytes) {
            Some(MediaContainerKind::Webm)
        } else if mp4::looks_like_mp4(bytes) {
            Some(MediaContainerKind::Mp4)
        } else if image_audio::looks_like_mp3(bytes) {
            Some(MediaContainerKind::Mp3)
        } else {
            None
        }
    }

    /// Inspect container and stream metadata from a bounded byte slice `bytes` and optional
    /// `total_file_bytes` (defaults to `bytes.len()`).
    pub fn inspect_bytes(
        bytes: &[u8],
        total_file_bytes: Option<u64>,
    ) -> Result<MediaMetadata, DocsError> {
        let total_size =
            total_file_bytes.unwrap_or_else(|| u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        let kind = Self::detect_container(bytes).ok_or_else(|| {
            DocsError::UnsupportedFormat(
                "unrecognized media container header (expected MP4, WebM/MKV, PNG, JPEG, WebP, GIF, WAV, MP3, or FLAC)".to_owned(),
            )
        })?;

        match kind {
            MediaContainerKind::Mp4 => {
                let (meta, _) = mp4::parse_mp4_metadata(bytes, total_size)?;
                Ok(meta)
            }
            MediaContainerKind::Webm | MediaContainerKind::Matroska => {
                ebml::parse_ebml_metadata(bytes, total_size)
            }
            MediaContainerKind::Png => image_audio::parse_png_metadata(bytes, total_size),
            MediaContainerKind::Jpeg => image_audio::parse_jpeg_metadata(bytes, total_size),
            MediaContainerKind::Webp => image_audio::parse_webp_metadata(bytes, total_size),
            MediaContainerKind::Gif => image_audio::parse_gif_metadata(bytes, total_size),
            MediaContainerKind::Wav => image_audio::parse_wav_metadata(bytes, total_size),
            MediaContainerKind::Mp3 => image_audio::parse_mp3_metadata(bytes, total_size),
            MediaContainerKind::Flac => image_audio::parse_flac_metadata(bytes, total_size),
        }
    }
}

/// Configuration for [`ReadMediaMetaTool`].
#[derive(Debug, Clone)]
pub struct ReadMediaMetaConfig {
    /// Optional confined workspace directory. When `None`, reads route via `HostCapProxy`.
    pub workspace_root: Option<PathBuf>,
    /// Maximum header bytes read per inspection window.
    pub max_read_bytes: usize,
    /// Optional tool ID override (defaults to [`READ_MEDIA_META_TOOL_ID`]).
    pub tool_id: String,
}

impl Default for ReadMediaMetaConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            max_read_bytes: DEFAULT_MAX_MEDIA_READ_BYTES,
            tool_id: READ_MEDIA_META_TOOL_ID.to_owned(),
        }
    }
}

/// Confined OMS Slot 3 tool (`read_media_meta`) for pure-Rust bounded container header inspection
/// across MP4/ISO-BMFF, WebM/EBML, PNG, JPEG, WebP, GIF, WAV, MP3, and FLAC files.
#[derive(Debug, Clone, Default)]
pub struct ReadMediaMetaTool {
    config: ReadMediaMetaConfig,
}

impl ReadMediaMetaTool {
    /// Create a brokered [`ReadMediaMetaTool`] with default bounded header limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`ReadMediaMetaTool`] with custom configuration.
    pub const fn with_config(config: ReadMediaMetaConfig) -> Self {
        Self { config }
    }

    /// Bind this tool to a handle-confined local workspace root directory.
    pub fn with_workspace_root(mut self, workspace_root: impl Into<PathBuf>) -> Self {
        self.config.workspace_root = Some(workspace_root.into());
        self
    }

    /// Override the advertised tool ID (e.g. [`VIDEO_READ_TOOL_ALIAS`]).
    pub fn with_tool_id(mut self, tool_id: impl Into<String>) -> Self {
        self.config.tool_id = tool_id.into();
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadMediaMetaInput {
    #[serde(default)]
    root_handle: Option<String>,
    path: String,
    #[serde(default)]
    max_read_bytes: Option<usize>,
}

#[async_trait]
impl Tool for ReadMediaMetaTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: self.config.tool_id.clone(),
            description: "Inspect bounded container header metadata (dimensions, duration, codecs, frame rate, sample rate, channels) from MP4/ISO-BMFF, WebM/EBML, PNG, JPEG, WebP, GIF, WAV, MP3, and FLAC files using pure-Rust parsers.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "root_handle": { "type": "string", "minLength": 1, "description": "Optional workspace root handle (defaults to \"workspace\")." },
                    "path": { "type": "string", "minLength": 1, "description": "Workspace-relative path to the media file." },
                    "max_read_bytes": { "type": "integer", "minimum": 64, "maximum": HARD_MAX_MEDIA_READ_BYTES, "description": "Maximum header bytes read per window." }
                }
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: default_workspace_read_footprint(),
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::SnapshotRead,
            mount_mode: MountMode::TopLevel,
            required_capabilities: default_fs_read_capabilities(self.config.max_read_bytes),
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: ReadMediaMetaInput =
            serde_json::from_value(arguments.clone()).map_err(|err| {
                SdkError::InvalidArgument(format!("invalid {} input: {err}", self.config.tool_id))
            })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, &self.config.tool_id)?;
        let window_bytes = input
            .max_read_bytes
            .unwrap_or(self.config.max_read_bytes)
            .clamp(64, HARD_MAX_MEDIA_READ_BYTES);
        Ok(single_file_fs_read_capabilities(
            self.config.workspace_root.as_deref(),
            root_handle,
            relative_path,
            window_bytes,
        )?)
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        invocation_read_footprint(arguments)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let input: ReadMediaMetaInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
            SdkError::InvalidArgument(format!("invalid {} input: {err}", self.config.tool_id))
        })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, &self.config.tool_id)?;
        let window_bytes = input
            .max_read_bytes
            .unwrap_or(self.config.max_read_bytes)
            .clamp(64, HARD_MAX_MEDIA_READ_BYTES);

        let head = read_file_window(
            self.config.workspace_root.as_deref(),
            &invocation,
            &ctx,
            &root_handle,
            &relative_path,
            0,
            window_bytes,
        )
        .await?;

        let metadata = if mp4::looks_like_mp4(&head.bytes) {
            let head_total = head.total_size;
            let head_truncated = head.truncated;
            let head_bytes = head.bytes;
            let (mut meta, has_moov, remote_offset) = run_blocking(&ctx.cancel, move || {
                let (parsed, found_moov) = mp4::parse_mp4_metadata(&head_bytes, head_total)?;
                let remote = if !found_moov && head_truncated {
                    mp4::locate_remote_moov_offset(&head_bytes, head_total)
                } else {
                    None
                };
                Ok((parsed, found_moov, remote))
            })
            .await?;

            if !has_moov && head_truncated {
                let tail_offset = remote_offset.unwrap_or_else(|| {
                    head_total.saturating_sub(u64::try_from(window_bytes).unwrap_or(u64::MAX))
                });
                let tail = read_file_window(
                    self.config.workspace_root.as_deref(),
                    &invocation,
                    &ctx,
                    &root_handle,
                    &relative_path,
                    tail_offset,
                    window_bytes,
                )
                .await?;
                let tail_bytes = tail.bytes;
                let (tail_meta, _) = run_blocking(&ctx.cancel, move || {
                    mp4::parse_mp4_metadata(&tail_bytes, head_total)
                })
                .await?;
                if meta.duration_seconds.is_none() {
                    meta.duration_seconds = tail_meta.duration_seconds;
                }
                if meta.video_streams.is_empty() {
                    meta.video_streams = tail_meta.video_streams;
                }
                if meta.audio_streams.is_empty() {
                    meta.audio_streams = tail_meta.audio_streams;
                }
            }
            meta
        } else {
            let head_bytes = head.bytes;
            let head_total = head.total_size;
            run_blocking(&ctx.cancel, move || {
                MediaMetaInspector::inspect_bytes(&head_bytes, Some(head_total))
            })
            .await?
        };

        let (text, truncated) = metadata.format_summary_bounded(DEFAULT_MAX_OUTPUT_BYTES);
        let details_json = serde_json::json!({
            "path": relative_path.as_str(),
            "metadata": metadata,
            "truncated": truncated,
        });

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

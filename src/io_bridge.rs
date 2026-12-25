//! Brokered (`HostCapProxy`) and handle-confined (`ConfinedRoot`) bounded file reading helpers.
//!
//! Never opens ambient filesystem paths: every read either routes through `oms_sdk::HostCapProxy`
//! with lexically validated [`RelativeResourcePath`] and live fencing epochs, or resolves strictly
//! beneath an explicitly configured [`ConfinedRoot`] / [`WorkspaceBoundary`].

use std::path::{Path, PathBuf};

use oms_contracts::{
    CapabilityEpoch, CapabilitySpec, ConflictFootprint, FsConstraints, LeaseEpoch, PolicyEpoch,
    RelativeResourcePath, ResourceHandleId, ToolInvocation,
};
use oms_platform_fs_safe::{ConfinedRoot, WorkspaceBoundary};
use oms_sdk::{HostFsReadRequest, ToolExecutionContext, fs_grant::authorize_fs_read};

use crate::{
    DEFAULT_ROOT_HANDLE, IMPLICIT_WORKSPACE_ROOT_HANDLE,
    bounds::{BROKER_READ_CHUNK_BYTES, HARD_MAX_INPUT_BYTES},
    error::DocsError,
};

/// Result of a bounded file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedFileBytes {
    /// Bytes read from the file (`bytes.len() <= max_bytes`).
    pub bytes: Vec<u8>,
    /// Total file size reported by the broker or confined filesystem.
    pub total_size: u64,
    /// `true` if the file had additional bytes beyond the requested slice.
    pub truncated: bool,
}

/// Extract `(lease_epoch, policy_epoch, capability_epoch)` from an invocation binding.
pub(crate) fn extract_fencing_epochs(
    invocation: &ToolInvocation,
) -> (LeaseEpoch, PolicyEpoch, CapabilityEpoch) {
    match &invocation.binding {
        Some(binding) => (
            binding.lease_epoch,
            binding.policy_epoch,
            binding.capability_epoch,
        ),
        None => (
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
        ),
    }
}

/// Resolve an optional caller `root_handle`, defaulting to `"workspace"`.
pub(crate) fn resolve_root_handle(raw: Option<String>) -> Result<ResourceHandleId, DocsError> {
    let handle = raw.unwrap_or_else(|| IMPLICIT_WORKSPACE_ROOT_HANDLE.to_owned());
    Ok(ResourceHandleId::new(handle)?)
}

/// Build the static read-only `FsRead` capability spec advertised in tool descriptors.
pub(crate) fn default_fs_read_capabilities(max_read_bytes: usize) -> Vec<CapabilitySpec> {
    let Ok(root_handle) = ResourceHandleId::new(DEFAULT_ROOT_HANDLE) else {
        return Vec::new();
    };
    vec![CapabilitySpec::FsRead {
        root_handle,
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: u64::try_from(max_read_bytes).ok(),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }]
}

/// Build the static read-only conflict footprint for workspace reader tools.
pub(crate) fn default_workspace_read_footprint() -> Option<ConflictFootprint> {
    let root_handle = ResourceHandleId::new(DEFAULT_ROOT_HANDLE).ok()?;
    Some(ConflictFootprint {
        read_resources: vec![root_handle],
        ..ConflictFootprint::default()
    })
}

/// Enforce `granted_capabilities` fail-closed when the runtime attached grants to the invocation.
pub(crate) fn authorize_read_invocation(
    invocation: &ToolInvocation,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    requested_bytes: u64,
) -> Result<(), DocsError> {
    if !invocation.granted_capabilities.is_empty()
        && !authorize_fs_read(
            &invocation.granted_capabilities,
            root_handle,
            relative_path,
            requested_bytes,
        )
    {
        return Err(DocsError::CapabilityDenied(format!(
            "fs_read denied for `{}` under root `{}`",
            relative_path.as_str(),
            root_handle.as_str()
        )));
    }
    Ok(())
}

/// Read an entire file up to `max_bytes` strictly through either a configured `workspace_root`
/// (`ConfinedRoot`) or the brokered `ctx.host_caps` proxy.
///
/// Fails closed with [`DocsError::LimitExceeded`] if `reject_if_larger` is `true` and the file
/// exceeds `max_bytes`.
pub(crate) async fn read_file_bounded(
    workspace_root: Option<&Path>,
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    max_bytes: usize,
    reject_if_larger: bool,
) -> Result<BoundedFileBytes, DocsError> {
    let capped_max = max_bytes.min(HARD_MAX_INPUT_BYTES);
    let max_u64 = u64::try_from(capped_max).unwrap_or(u64::MAX);
    authorize_read_invocation(invocation, root_handle, relative_path, max_u64)?;

    if let Some(root_dir) = workspace_root {
        let confined = ConfinedRoot::open(root_dir)?;
        let read = confined.read_file_bounded(relative_path.as_str(), capped_max)?;
        if reject_if_larger && read.truncated {
            return Err(DocsError::LimitExceeded(format!(
                "file `{}` ({} bytes) exceeds maximum allowed size ({capped_max} bytes)",
                relative_path.as_str(),
                read.total_size_bytes
            )));
        }
        return Ok(BoundedFileBytes {
            bytes: read.bytes,
            total_size: read.total_size_bytes,
            truncated: read.truncated,
        });
    }

    read_file_range_via_broker(
        invocation,
        ctx,
        root_handle,
        relative_path,
        0,
        capped_max,
        reject_if_larger,
    )
    .await
}

/// Read a bounded byte window starting at `start_offset` via either `workspace_root` or broker.
pub(crate) async fn read_file_window(
    workspace_root: Option<&Path>,
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    start_offset: u64,
    max_bytes: usize,
) -> Result<BoundedFileBytes, DocsError> {
    let capped_max = max_bytes.min(HARD_MAX_INPUT_BYTES);
    let max_u64 = u64::try_from(capped_max).unwrap_or(u64::MAX);
    authorize_read_invocation(invocation, root_handle, relative_path, max_u64)?;

    if let Some(root_dir) = workspace_root {
        use std::io::{Read as _, Seek as _, SeekFrom};

        let confined = ConfinedRoot::open(root_dir)?;
        let mut file = confined.open_file_readonly(relative_path.as_str())?;
        let total_size = file
            .metadata()
            .map_err(|err| DocsError::InvalidInput(format!("failed reading file metadata: {err}")))?
            .len();
        let effective_offset = start_offset.min(total_size);
        file.seek(SeekFrom::Start(effective_offset))
            .map_err(|err| DocsError::InvalidInput(format!("failed seeking file: {err}")))?;
        let read_cap = max_u64.saturating_add(1);
        let mut bytes = Vec::with_capacity(capped_max.min(64 * 1024));
        file.take(read_cap)
            .read_to_end(&mut bytes)
            .map_err(|err| DocsError::InvalidInput(format!("failed reading file window: {err}")))?;
        let truncated = bytes.len() > capped_max;
        if truncated {
            bytes.truncate(capped_max);
        }
        return Ok(BoundedFileBytes {
            bytes,
            total_size,
            truncated,
        });
    }

    read_file_range_via_broker(
        invocation,
        ctx,
        root_handle,
        relative_path,
        start_offset,
        capped_max,
        false,
    )
    .await
}

async fn read_file_range_via_broker(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    start_offset: u64,
    max_bytes: usize,
    reject_if_larger: bool,
) -> Result<BoundedFileBytes, DocsError> {
    let (lease_epoch, policy_epoch, capability_epoch) = extract_fencing_epochs(invocation);
    let mut offset = start_offset;
    let mut collected = Vec::with_capacity(max_bytes.min(64 * 1024));
    let mut total_size = 0_u64;
    let mut reached_eof = false;

    while collected.len() < max_bytes {
        if ctx.cancel.is_cancelled() {
            return Err(DocsError::Cancelled("file read cancelled".to_owned()));
        }
        let remaining = max_bytes.saturating_sub(collected.len());
        let chunk_target = u32::try_from(remaining)
            .unwrap_or(BROKER_READ_CHUNK_BYTES)
            .clamp(1, BROKER_READ_CHUNK_BYTES);

        let response = ctx
            .host_caps
            .fs_read(HostFsReadRequest {
                root_handle: root_handle.clone(),
                relative_path: relative_path.clone(),
                offset,
                max_bytes: chunk_target,
                lease_epoch,
                policy_epoch,
                capability_epoch,
            })
            .await?;

        total_size = response.total_size;
        if reject_if_larger
            && start_offset == 0
            && total_size > u64::try_from(max_bytes).unwrap_or(u64::MAX)
        {
            return Err(DocsError::LimitExceeded(format!(
                "file `{}` ({total_size} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                relative_path.as_str()
            )));
        }

        let got = response.content.len();
        if got == 0 {
            reached_eof = true;
            break;
        }
        let take_len = got.min(remaining);
        if let Some(slice) = response.content.get(..take_len) {
            collected.extend_from_slice(slice);
        }
        let got_u64 = u64::try_from(take_len).unwrap_or(0);
        offset = offset.checked_add(got_u64).ok_or_else(|| {
            DocsError::LimitExceeded("file read offset overflowed u64".to_owned())
        })?;
        if response.eof {
            reached_eof = true;
            break;
        }
    }

    let truncated = !reached_eof && offset < total_size;
    if reject_if_larger && truncated {
        return Err(DocsError::LimitExceeded(format!(
            "file `{}` exceeds maximum allowed size ({max_bytes} bytes)",
            relative_path.as_str()
        )));
    }

    Ok(BoundedFileBytes {
        bytes: collected,
        total_size,
        truncated,
    })
}

/// Resolve and confine a workspace-relative path beneath `workspace_root`, rejecting traversal,
/// symlinks escaping the root, and non-regular files.
pub(crate) fn resolve_confined_file_path(
    workspace_root: &Path,
    relative_path: &RelativeResourcePath,
) -> Result<PathBuf, DocsError> {
    let boundary = WorkspaceBoundary::new(workspace_root)?;
    let contained = boundary.resolve(Path::new(relative_path.as_str()))?;
    // Also verify via ConfinedRoot handle that no symlink component or FIFO/device is opened.
    let confined = ConfinedRoot::open(workspace_root)?;
    let _verified_handle = confined.open_file_readonly(relative_path.as_str())?;
    Ok(contained.absolute)
}

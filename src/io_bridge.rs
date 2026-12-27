//! Brokered (`HostCapProxy`) and handle-confined (`ConfinedRoot`) bounded file reading helpers.
//!
//! Never opens ambient filesystem paths: every read either routes through `oms_sdk::HostCapProxy`
//! with lexically validated [`RelativeResourcePath`] and live fencing epochs, or resolves strictly
//! beneath an explicitly configured [`ConfinedRoot`].

use std::path::Path;

use oms_contracts::{
    CapabilityEpoch, CapabilitySpec, ConflictFootprint, FsConstraints, LeaseEpoch, PolicyEpoch,
    RelativeResourcePath, ResourceHandleId, ToolInvocation,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_sdk::{
    CancelSignal, HostFsReadRequest, SdkError, ToolExecutionContext, fs_grant::authorize_fs_read,
};

use crate::{
    DEFAULT_ROOT_HANDLE, IMPLICIT_WORKSPACE_ROOT_HANDLE,
    bounds::{BROKER_READ_CHUNK_BYTES, HARD_MAX_INPUT_BYTES},
    error::DocsError,
};

/// Legacy manifest placeholder name accepted as an alias for the bound local workspace root.
const LEGACY_WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Effective read byte budget after intersecting tool limits with any granted `FsRead`
/// capabilities (`R13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthorizedReadBudget {
    pub(crate) effective_max_bytes: usize,
    pub(crate) grant_limit_bytes: Option<u64>,
}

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

/// Parse a non-empty workspace-relative file path, rejecting empty/root paths upfront (`R13`).
pub(crate) fn parse_non_root_relative_path(
    raw: &str,
    tool_id: &str,
) -> Result<RelativeResourcePath, DocsError> {
    let relative_path = RelativeResourcePath::parse(raw)?;
    if relative_path.is_root() {
        return Err(DocsError::InvalidInput(format!(
            "{tool_id} requires a non-empty relative file path"
        )));
    }
    Ok(relative_path)
}

/// Fail closed when `workspace_root` mode is invoked with an unbound `root_handle` (`R13`).
pub(crate) fn validate_workspace_root_handle(
    root_handle: &ResourceHandleId,
) -> Result<(), DocsError> {
    if root_handle.as_str() == IMPLICIT_WORKSPACE_ROOT_HANDLE
        || root_handle.as_str() == DEFAULT_ROOT_HANDLE
        || root_handle.as_str() == LEGACY_WORKSPACE_ROOT_HANDLE
    {
        Ok(())
    } else {
        Err(DocsError::CapabilityDenied(format!(
            "root_handle `{}` is not bound to the configured local workspace root",
            root_handle.as_str()
        )))
    }
}

/// Run a synchronous CPU or local-filesystem task on Tokio's blocking pool after checking
/// cooperative cancellation.
pub(crate) async fn run_blocking<F, T>(cancel: &CancelSignal, task: F) -> Result<T, DocsError>
where
    F: FnOnce() -> Result<T, DocsError> + Send + 'static,
    T: Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(DocsError::Cancelled("operation cancelled".to_owned()));
    }
    tokio::task::spawn_blocking(task).await.map_err(|err| {
        if err.is_cancelled() {
            DocsError::Cancelled("blocking task cancelled".to_owned())
        } else {
            DocsError::Sdk(SdkError::Internal(format!(
                "blocking worker task failed: {err}"
            )))
        }
    })?
}

/// Build the static read-only `FsRead` capability spec advertised in tool descriptors.
pub(crate) fn default_fs_read_capabilities(max_read_bytes: usize) -> Vec<CapabilitySpec> {
    let Ok(root_handle) = ResourceHandleId::new(DEFAULT_ROOT_HANDLE) else {
        return Vec::new();
    };
    let capped = max_read_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
    vec![CapabilitySpec::FsRead {
        root_handle,
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: u64::try_from(capped).ok(),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }]
}

/// Build the per-invocation read-only `FsRead` capability spec scoped to a single validated file
/// path beneath `root_handle` (`R13`/`R16`).
pub(crate) fn single_file_fs_read_capabilities(
    workspace_root: Option<&Path>,
    root_handle: ResourceHandleId,
    relative_path: RelativeResourcePath,
    max_read_bytes: usize,
) -> Result<Vec<CapabilitySpec>, DocsError> {
    if relative_path.is_root() {
        return Err(DocsError::InvalidInput(
            "file reader tool requires a non-empty relative file path".to_owned(),
        ));
    }
    if workspace_root.is_some() {
        validate_workspace_root_handle(&root_handle)?;
    }
    let capped = max_read_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
    Ok(vec![CapabilitySpec::FsRead {
        root_handle,
        subpath: Some(relative_path),
        constraints: FsConstraints {
            max_read_bytes: u64::try_from(capped).ok(),
            allow_list_dir: false,
            allow_subdirectories: false,
            allowed_extensions: Vec::new(),
        },
    }])
}

/// Build the static read-only conflict footprint for workspace reader tools.
pub(crate) fn default_workspace_read_footprint() -> Option<ConflictFootprint> {
    let root_handle = ResourceHandleId::new(DEFAULT_ROOT_HANDLE).ok()?;
    Some(ConflictFootprint {
        read_resources: vec![root_handle],
        ..ConflictFootprint::default()
    })
}

/// Build the per-invocation read-only conflict footprint resolved from caller arguments.
pub(crate) fn invocation_read_footprint(
    arguments: &serde_json::Value,
) -> Option<ConflictFootprint> {
    let raw_handle = match arguments.get("root_handle") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(handle)) => Some(handle.clone()),
        Some(_) => return None,
    };
    let resolved = resolve_root_handle(raw_handle).ok()?;
    Some(ConflictFootprint {
        read_resources: vec![resolved],
        ..ConflictFootprint::default()
    })
}

/// Enforce `granted_capabilities` fail-closed and narrow the effective read byte budget to any
/// matching `FsRead` capability's `max_read_bytes` constraint (`R13`, `CS-34`).
pub(crate) fn resolve_authorized_read_budget(
    invocation: &ToolInvocation,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    requested_max_bytes: usize,
) -> Result<AuthorizedReadBudget, DocsError> {
    if relative_path.is_root() {
        return Err(DocsError::InvalidInput(
            "relative file path must not be empty".to_owned(),
        ));
    }
    let capped_requested = requested_max_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
    if invocation.granted_capabilities.is_empty() {
        return Err(DocsError::CapabilityDenied(format!(
            "fs_read denied for `{}` under root `{}`: no capabilities were granted",
            relative_path.as_str(),
            root_handle.as_str()
        )));
    }

    let mut matched_any = false;
    let mut has_unbounded = false;
    let mut highest_limit: u64 = 0;

    for cap in &invocation.granted_capabilities {
        if !authorize_fs_read(std::slice::from_ref(cap), root_handle, relative_path, 1) {
            continue;
        }
        matched_any = true;
        if let CapabilitySpec::FsRead { constraints, .. } = cap {
            match constraints.max_read_bytes {
                None => has_unbounded = true,
                Some(limit) => highest_limit = highest_limit.max(limit),
            }
        }
    }

    if !matched_any {
        return Err(DocsError::CapabilityDenied(format!(
            "fs_read denied for `{}` under root `{}`",
            relative_path.as_str(),
            root_handle.as_str()
        )));
    }

    if has_unbounded {
        return Ok(AuthorizedReadBudget {
            effective_max_bytes: capped_requested,
            grant_limit_bytes: None,
        });
    }

    let effective_max_bytes = usize::try_from(highest_limit)
        .map_or(capped_requested, |limit_usize| {
            capped_requested.min(limit_usize)
        })
        .max(1);

    Ok(AuthorizedReadBudget {
        effective_max_bytes,
        grant_limit_bytes: Some(highest_limit),
    })
}

fn oversized_read_error(
    relative_path: &RelativeResourcePath,
    total_size: u64,
    capped_max: usize,
    budget: AuthorizedReadBudget,
) -> DocsError {
    let capped_max_u64 = u64::try_from(capped_max).unwrap_or(u64::MAX);
    if let Some(limit) = budget.grant_limit_bytes {
        if limit < capped_max_u64 || total_size > limit {
            return DocsError::CapabilityDenied(format!(
                "file `{}` exceeds granted fs_read max_read_bytes limit ({limit} bytes)",
                relative_path.as_str()
            ));
        }
    }
    DocsError::LimitExceeded(format!(
        "file `{}` exceeds maximum allowed size ({capped_max} bytes)",
        relative_path.as_str()
    ))
}

/// Read an entire file up to `max_bytes` strictly through either a configured `workspace_root`
/// (`ConfinedRoot`) or the brokered `ctx.host_caps` proxy.
///
/// Fails closed with [`DocsError::LimitExceeded`] (or [`DocsError::CapabilityDenied`] when a
/// narrower `FsRead` grant cap is hit) if `reject_if_larger` is `true` and the file exceeds the
/// permitted bound.
pub(crate) async fn read_file_bounded(
    workspace_root: Option<&Path>,
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    max_bytes: usize,
    reject_if_larger: bool,
) -> Result<BoundedFileBytes, DocsError> {
    if ctx.cancel.is_cancelled() {
        return Err(DocsError::Cancelled("file read cancelled".to_owned()));
    }
    let capped_max = max_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
    if workspace_root.is_some() {
        validate_workspace_root_handle(root_handle)?;
    }
    let budget =
        resolve_authorized_read_budget(invocation, root_handle, relative_path, capped_max)?;

    if let Some(root_dir) = workspace_root {
        let root_owned = root_dir.to_path_buf();
        let rel_owned = relative_path.clone();
        let cancel = ctx.cancel.clone();
        return run_blocking(&ctx.cancel, move || {
            if cancel.is_cancelled() {
                return Err(DocsError::Cancelled("file read cancelled".to_owned()));
            }
            let confined = ConfinedRoot::open(&root_owned)?;
            let read =
                confined.read_file_bounded(rel_owned.as_str(), budget.effective_max_bytes)?;
            if reject_if_larger && read.truncated {
                return Err(oversized_read_error(
                    &rel_owned,
                    read.total_size_bytes,
                    capped_max,
                    budget,
                ));
            }
            Ok(BoundedFileBytes {
                bytes: read.bytes,
                total_size: read.total_size_bytes,
                truncated: read.truncated,
            })
        })
        .await;
    }

    read_file_range_via_broker(
        invocation,
        ctx,
        root_handle,
        relative_path,
        BrokerRangeRequest {
            start_offset: 0,
            capped_max,
            budget,
            reject_if_larger,
        },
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
    if ctx.cancel.is_cancelled() {
        return Err(DocsError::Cancelled("file read cancelled".to_owned()));
    }
    let capped_max = max_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
    if workspace_root.is_some() {
        validate_workspace_root_handle(root_handle)?;
    }
    let budget =
        resolve_authorized_read_budget(invocation, root_handle, relative_path, capped_max)?;

    if let Some(root_dir) = workspace_root {
        let root_owned = root_dir.to_path_buf();
        let rel_owned = relative_path.clone();
        let cancel = ctx.cancel.clone();
        let effective_max = budget.effective_max_bytes;
        return run_blocking(&ctx.cancel, move || {
            use std::io::{Read as _, Seek as _, SeekFrom};

            if cancel.is_cancelled() {
                return Err(DocsError::Cancelled("file read cancelled".to_owned()));
            }
            let confined = ConfinedRoot::open(&root_owned)?;
            let mut file = confined.open_file_readonly(rel_owned.as_str())?;
            let total_size = file
                .metadata()
                .map_err(|err| {
                    DocsError::InvalidInput(format!("failed reading file metadata: {err}"))
                })?
                .len();
            let effective_offset = start_offset.min(total_size);
            file.seek(SeekFrom::Start(effective_offset))
                .map_err(|err| DocsError::InvalidInput(format!("failed seeking file: {err}")))?;
            let max_u64 = u64::try_from(effective_max).unwrap_or(u64::MAX);
            let read_cap = max_u64.saturating_add(1);
            let mut bytes = Vec::with_capacity(effective_max.min(64 * 1024));
            file.take(read_cap).read_to_end(&mut bytes).map_err(|err| {
                DocsError::InvalidInput(format!("failed reading file window: {err}"))
            })?;
            let truncated = bytes.len() > effective_max;
            if truncated {
                bytes.truncate(effective_max);
            }
            Ok(BoundedFileBytes {
                bytes,
                total_size,
                truncated,
            })
        })
        .await;
    }

    read_file_range_via_broker(
        invocation,
        ctx,
        root_handle,
        relative_path,
        BrokerRangeRequest {
            start_offset,
            capped_max,
            budget,
            reject_if_larger: false,
        },
    )
    .await
}

#[derive(Debug, Clone, Copy)]
struct BrokerRangeRequest {
    start_offset: u64,
    capped_max: usize,
    budget: AuthorizedReadBudget,
    reject_if_larger: bool,
}

async fn read_file_range_via_broker(
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
    root_handle: &ResourceHandleId,
    relative_path: &RelativeResourcePath,
    range: BrokerRangeRequest,
) -> Result<BoundedFileBytes, DocsError> {
    let BrokerRangeRequest {
        start_offset,
        capped_max,
        budget,
        reject_if_larger,
    } = range;
    let read_limit = budget.effective_max_bytes;
    let read_limit_u64 = u64::try_from(read_limit).unwrap_or(u64::MAX);
    let (lease_epoch, policy_epoch, capability_epoch) = extract_fencing_epochs(invocation);
    let mut offset = start_offset;
    let mut collected = Vec::with_capacity(read_limit.min(64 * 1024));
    let mut total_size = 0_u64;
    let mut reached_eof = false;

    while collected.len() < read_limit {
        if ctx.cancel.is_cancelled() {
            return Err(DocsError::Cancelled("file read cancelled".to_owned()));
        }
        let remaining = read_limit.saturating_sub(collected.len());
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

        total_size = total_size.max(response.total_size);
        if reject_if_larger && start_offset == 0 && response.total_size > read_limit_u64 {
            return Err(oversized_read_error(
                relative_path,
                response.total_size,
                capped_max,
                budget,
            ));
        }

        let got = response.content.len();
        if got == 0 {
            reached_eof = response.eof;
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
        total_size = total_size.max(offset);
        if response.eof && got <= remaining {
            reached_eof = true;
            break;
        }
    }

    let truncated = !reached_eof;
    if reject_if_larger && truncated {
        return Err(oversized_read_error(
            relative_path,
            total_size,
            capped_max,
            budget,
        ));
    }

    Ok(BoundedFileBytes {
        bytes: collected,
        total_size,
        truncated,
    })
}

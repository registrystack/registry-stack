// SPDX-License-Identifier: Apache-2.0

//! Recover a lost publication acknowledgement at owner restart. The native
//! file writer takes the exclusive stream lock, repairs a torn tail and syncs
//! the active file before open returns. Read only that writer's retained
//! journal before admitting traffic. Never append a replacement response.

use super::*;
use registry_platform_audit::{AuditPhase, AuditSegments, StoredAuditEntry};
use registry_platform_config::Posture;
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;

// Neither an entry supplied by the caller nor its request ID is a receipt.
// The second guarded read must reproduce the whole original terminal.
pub(in crate::mutation::action) struct Accepted {
    original: Fact,
    marker: Fact,
}

impl Accepted {
    pub(super) fn marker(&self, current: &Fact) -> Result<&Fact> {
        if current != &self.original {
            return Err(MutationError::Conflict);
        }
        Ok(&self.marker)
    }
}

pub(super) async fn accepted(
    attempt: &Attempt,
    original: Fact,
    audit: &RegistryAudit,
    posture: Posture,
) -> Result<Accepted> {
    let request = match original.event()? {
        Event::Linked { audit, .. } | Event::Stopped { audit, .. } => audit.request,
        _ => return Err(MutationError::Unavailable),
    };
    let writer = audit.writer();
    if writer.durable_writes() != 0 || !writer.ready().await {
        return Err(MutationError::Unavailable);
    }
    // Keep the writer lock even if the task awaiting this read is dropped.
    let owner = writer.clone();
    let response = tokio::task::spawn_blocking(move || {
        let path = owner.path().ok_or(MutationError::Unavailable)?;
        retained_response(&AuditSegments::new(path), &request, posture)
    })
    .await
    .map_err(|_may_quote_journal_context| MutationError::Unavailable)??;
    if !writer.ready().await || writer.durable_writes() != 0 {
        return Err(MutationError::Unavailable);
    }
    let marker = attempt.publication(&original, &response)?;
    Ok(Accepted { original, marker })
}

// The shared line decoder and segment inventory define the writer's format.
// Refuse an incomplete scan, including a line over the writer's 1 MiB limit.
fn retained_response(
    stream: &AuditSegments,
    request: &str,
    posture: Posture,
) -> Result<AuditEntry> {
    let sealed = stream
        .sealed(1023)
        .map_err(|_may_quote_path| MutationError::Unavailable)?;
    let paths = sealed
        .iter()
        .map(|segment| segment.path.as_path())
        .chain(std::iter::once(stream.active()));
    let mut remaining: usize = 256 * 1024 * 1024;
    let mut line = Vec::new();
    let mut first: Option<StoredAuditEntry> = None;
    let mut response = None;
    for path in paths {
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_private_file_error| MutationError::Unavailable)?;
        let file = File::from(fd);
        let metadata = file
            .metadata()
            .map_err(|_private_file_error| MutationError::Unavailable)?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(MutationError::Unavailable);
        }
        let mut reader = BufReader::new(file);
        loop {
            line.clear();
            let n = (&mut reader)
                .take(1024 * 1024 + 1)
                .read_until(b'\n', &mut line)
                .map_err(|_private_file_error| MutationError::Unavailable)?;
            if n == 0 {
                break;
            }
            remaining = remaining.checked_sub(n).ok_or(MutationError::Unavailable)?;
            if n > 1024 * 1024 || line.pop() != Some(b'\n') {
                return Err(MutationError::Unavailable);
            }
            let entry = AuditSegments::parse_line(&line)
                .map_err(|_may_quote_journal_context| MutationError::Unavailable)?;
            if entry.correlation != request && entry.record["requestId"] != request {
                continue;
            }
            if entry.schema != crate::audit::AUDIT_SCHEMA
                || entry.correlation != request
                || entry.record["requestId"] != request
                || entry.posture != Some(posture)
                || uuid(&entry.event_id).is_err()
                || time::OffsetDateTime::parse(
                    &entry.time,
                    &time::format_description::well_known::Rfc3339,
                )
                .is_err()
                || response.is_some()
            {
                return Err(MutationError::Unavailable);
            }
            match (entry.phase, first.take()) {
                (AuditPhase::Request, None) if entry.record["phase"] == "attempt" => {
                    first = Some(entry)
                }
                (AuditPhase::Response, Some(begin)) if same_action(&begin, &entry) => {
                    response = Some(AuditEntry::response(
                        entry.schema,
                        entry.correlation,
                        entry.record,
                    ));
                }
                _ => return Err(MutationError::Unavailable),
            }
        }
    }
    response.ok_or(MutationError::Unavailable)
}

fn same_action(begin: &StoredAuditEntry, end: &StoredAuditEntry) -> bool {
    begin.event_id != end.event_id
        && begin.record["method"] == "POST"
        && begin.record["purposePresent"].is_boolean()
        && [
            "traceId",
            "actionId",
            "activationId",
            "operationId",
            "principalReference",
            "selectedAccessProfile",
        ]
        .iter()
        .all(|key| begin.record[key].as_str().is_some_and(|v| !v.is_empty()))
        && begin.record.as_object().is_some_and(|fields| {
            fields
                .iter()
                .all(|(key, value)| key == "phase" || end.record.get(key) == Some(value))
        })
}

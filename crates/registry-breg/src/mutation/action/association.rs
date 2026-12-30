// SPDX-License-Identifier: Apache-2.0

//! Private, append-only association bookkeeping. No route or authorization.
//! The caller owns the guarded transaction and must discard it on any error.
//! Pass only the original source-checked command, never a peer's assertion.

use super::*;
use crate::idempotency::{sha256_reference, ResolvedIdempotencyBinding};
use serde::{Deserialize, Serialize};

pub(super) mod recovery;
mod schema;
pub(super) mod store;
#[cfg(test)]
mod tests;

const MAX_TIME: i64 = 9_007_199_254_740_991;
type Result<T> = std::result::Result<T, MutationError>;

#[derive(Clone, Copy)]
pub(super) struct Intent {
    pub binding: Uuid,
    pub attempt: Uuid,
    pub scope: Uuid,
    pub generation: Uuid,
    pub selection: Uuid,
    pub target: [u8; 32],
    pub work: [u8; 32],
    pub valid_before: i64,
}

// A configured create and every required conditional patch, including the
// selected case. The revisions are those before the native Action.
pub(super) struct Plan {
    pub link: String,
    pub entity: String,
    pub subject_effect: String,
    pub subject_field: String,
    pub scope_field: String,
    pub changes: BTreeMap<String, (String, Uuid, i64)>,
}

impl Plan {
    // The native receipt exposes exactly the selected results. A partial
    // disclosure cannot establish every affected record and revision.
    fn covered_by(&self, claims: &ActionClaimContext) -> bool {
        let results = claims.result_effects();
        results.len() == self.changes.len() + 1
            && results.contains(&self.link)
            && self.changes.keys().all(|effect| results.contains(effect))
    }
}

pub(super) struct Attempt {
    root: String,
    slot: String,
    original: Value,
    matched: Match,
    valid_before: i64,
    native_binding: String,
    activation: String,
    action: String,
    party: Option<Uuid>,
    plan: Plan,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Reason {
    Cancelled,
    Expired,
    PreconditionRefused,
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Match {
    pub binding: Uuid,
    pub attempt: Uuid,
    pub intent_digest: String,
}

pub(super) struct Observation {
    pub matched: Match,
    pub kind: Resolution,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Resolution {
    Unknown,
    Prepared,
    Pending,
    Stopped(Reason),
    Linked(Uuid),
}

// The terminal is also the outstanding audit obligation. A separate append
// after native audit acceptance binds the whole terminal, including the receipt.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Event {
    Prepared,
    Fenced,
    Stopped {
        reason: Reason,
        audit: Obligation,
    },
    Linked {
        receipt: String,
        link: String,
        results: String,
        audit: Obligation,
    },
    Published {
        terminal: Value,
    },
}

#[derive(Clone, Eq, PartialEq)]
struct Fact {
    key: String,
    binding: String,
    data: Value,
    application: Option<Uuid>,
}

struct Native {
    application: Uuid,
    created: Uuid,
    link: String,
    results: String,
}

enum History {
    Missing,
    Prepared,
    Terminal { fact: Fact, published: bool },
}

fn digest(value: &Value) -> Result<String> {
    let bytes = canonicalize_json(value)
        .map_err(|_may_quote_private_commitment| MutationError::Unavailable)?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Obligation {
    request: String,
    digest: String,
}

fn obligation(entry: &AuditEntry) -> Result<Obligation> {
    if entry.schema() != crate::audit::AUDIT_SCHEMA
        || entry.phase() != registry_platform_audit::AuditPhase::Response
        || entry.record()["phase"] != "terminal"
        || entry.record()["requestId"] != entry.correlation()
    {
        return Err(MutationError::Unavailable);
    }
    Ok(Obligation {
        request: uuid(entry.correlation())?.to_string(),
        digest: digest(&json!([
            entry.schema(),
            entry.correlation(),
            entry.record()
        ]))?,
    })
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn uuid(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == value)
        .ok_or(MutationError::Unavailable)
}

impl Attempt {
    pub(super) fn new(
        intent: Intent,
        owner: Uuid,
        local_slot: Uuid,
        native: &ResolvedIdempotencyBinding,
        claims: &ActionClaimContext,
        activation: &str,
        plan: Plan,
    ) -> Result<Self> {
        let ids = [
            owner,
            local_slot,
            intent.binding,
            intent.attempt,
            intent.scope,
            intent.generation,
            intent.selection,
        ];
        if ids.iter().any(Uuid::is_nil)
            || !(1..=MAX_TIME).contains(&intent.valid_before)
            || activation.is_empty()
            || native.caller.scope != "mutation"
            || native.caller.subject != claims.principal()
            || !plan.covered_by(claims)
            || plan.link.is_empty()
            || plan.entity.is_empty()
            || !plan.changes.contains_key(&plan.subject_effect)
            || plan.subject_field.is_empty()
            || plan.scope_field.is_empty()
            || plan.subject_field == plan.scope_field
            || plan.changes.contains_key(&plan.link)
            || plan.changes.len() >= usize::from(MAX_IMMEDIATE_ACTION_RESULTS)
        {
            return Err(MutationError::InvalidRequest);
        }

        let mut changes = Map::new();
        for (name, (entity, id, before)) in &plan.changes {
            if name.is_empty()
                || entity.is_empty()
                || id.is_nil()
                || !(1..i64::MAX).contains(before)
            {
                return Err(MutationError::InvalidRequest);
            }
            changes.insert(
                name.clone(),
                action_result_json(entity, &id.to_string(), *before),
            );
        }
        let key = json!({
            "binding": intent.binding.to_string(), "attempt": intent.attempt.to_string()
        });
        let root = format!("association-v1/{}", digest(&key)?);
        let slot = sha256_reference(
            "breg-association-slot-v1",
            &[&owner.to_string(), &local_slot.to_string()],
        );
        let wire = json!({
            "version": 1, "operation": "associate", "key": key,
            "scope": intent.scope.to_string(), "generation": intent.generation.to_string(),
            "selection": intent.selection.to_string(), "validBefore": intent.valid_before,
            "target": format!("sha256:{}", hex::encode(intent.target)),
            "work": format!("sha256:{}", hex::encode(intent.work)),
        });
        // The native binding covers caller, party, route, contract, inputs,
        // conditions and disclosure. Keep no raw command or caller in the marker.
        let command = digest(&json!({
            "binding": native.binding_reference, "activation": activation,
            "action": claims.action_id(), "party": claims.acting_for().map(|id| id.to_string()),
            "create": [plan.link, plan.entity], "changes": changes,
            "relationship": [plan.subject_effect, plan.subject_field, plan.scope_field],
        }))?;
        Ok(Self {
            matched: Match {
                binding: intent.binding,
                attempt: intent.attempt,
                intent_digest: digest(&wire)?,
            },
            original: json!({"root": root, "slot": slot, "intent": wire,
                             "nativeKey": native.key_reference, "command": command}),
            root,
            slot,
            valid_before: intent.valid_before,
            native_binding: native.binding_reference.clone(),
            activation: activation.to_owned(),
            action: claims.action_id().to_owned(),
            party: claims.acting_for(),
            plan,
        })
    }

    fn observe(&self, kind: Resolution) -> Observation {
        Observation {
            matched: self.matched.clone(),
            kind,
        }
    }

    fn current(&self, upper: i64, current_limit: i64) -> Result<()> {
        if !(1..=MAX_TIME).contains(&current_limit)
            || !(1..self.valid_before.min(current_limit)).contains(&upper)
        {
            return Err(MutationError::PreconditionFailed);
        }
        Ok(())
    }

    fn fact(&self, event: Event, application: Option<Uuid>) -> Fact {
        let suffix = match event {
            Event::Prepared | Event::Fenced => "start",
            Event::Stopped { .. } | Event::Linked { .. } => "terminal",
            Event::Published { .. } => "published",
        };
        Fact {
            key: format!("{}/{suffix}", self.root),
            binding: self.matched.intent_digest.clone(),
            data: json!({"original": self.original, "event": event}),
            application,
        }
    }

    fn start(&self, stopping: bool) -> Fact {
        self.fact(
            if stopping {
                Event::Fenced
            } else {
                Event::Prepared
            },
            None,
        )
    }

    fn stop_fact(&self, reason: Reason, audit: &AuditEntry) -> Result<Fact> {
        if audit.record()["outcome"] != "returned"
            || audit.record()["method"] != "POST"
            || audit.record()["actionId"] != self.action
            || audit.record()["activationId"] != self.activation
            || audit.record()["resultCount"].as_u64() != Some(0)
            || audit.record().get("applicationReference").is_some()
        {
            return Err(MutationError::Unavailable);
        }
        Ok(self.fact(
            Event::Stopped {
                reason,
                audit: obligation(audit)?,
            },
            None,
        ))
    }

    fn link_fact(
        &self,
        native: &Native,
        receipt: Uuid,
        audit: &AuditEntry,
        profile: &AuditProfile,
    ) -> Result<Fact> {
        let reference =
            action_application_reference(profile, &self.activation, native.application)?;
        if receipt.is_nil()
            || audit.record()["outcome"] != "committed"
            || audit.record()["actionId"] != self.action
            || audit.record()["activationId"] != self.activation
            || audit.record()["applicationReference"] != reference
        {
            return Err(MutationError::Unavailable);
        }
        Ok(self.fact(
            Event::Linked {
                receipt: receipt.to_string(),
                link: native.link.clone(),
                results: native.results.clone(),
                audit: obligation(audit)?,
            },
            Some(native.application),
        ))
    }

    fn publication(&self, terminal: &Fact, audit: &AuditEntry) -> Result<Fact> {
        if terminal.data["event"]["audit"] != json!(obligation(audit)?) {
            return Err(MutationError::Conflict);
        }
        Ok(self.fact(
            Event::Published {
                terminal: terminal.proof(),
            },
            None,
        ))
    }

    fn check_native(
        &self,
        application: Uuid,
        results: &Map<String, Value>,
        held: &HeldResponse,
    ) -> Result<Native> {
        let count =
            u16::try_from(self.plan.changes.len() + 1).map_err(|_| MutationError::Unavailable)?;
        verify_action_receipt(held, &self.action, self.party, application, count, results)?;
        let created = results
            .get(&self.plan.link)
            .ok_or(MutationError::Unavailable)?;
        let id = uuid(
            created["recordId"]
                .as_str()
                .ok_or(MutationError::Unavailable)?,
        )?;
        if *created != action_result_json(&self.plan.entity, &id.to_string(), 1) {
            return Err(MutationError::Unavailable);
        }
        for (name, (entity, record, before)) in &self.plan.changes {
            let after = action_result_json(entity, &record.to_string(), before + 1);
            if results.get(name) != Some(&after) || (entity == &self.plan.entity && *record == id) {
                return Err(MutationError::Unavailable);
            }
        }
        Ok(Native {
            application,
            created: id,
            link: sha256_reference(
                "breg-association-record-v1",
                &[&self.plan.entity, &id.to_string()],
            ),
            results: digest(&json!(results))?,
        })
    }

    // The native write already retains these exact rows for party, timer and
    // refresh checks. Bind the relationship at posting, never by a later read.
    fn check_posting(
        &self,
        native: &Native,
        written: &BTreeMap<(String, Uuid), CurrentRow>,
    ) -> Result<()> {
        let plan = &self.plan;
        let (_, subject, _) = &plan.changes[&plan.subject_effect];
        let created = written
            .get(&(plan.entity.clone(), native.created))
            .ok_or(MutationError::Unavailable)?;
        if created.record_uuid != native.created
            || created.record_revision != 1
            || created.predecessor_revision.is_some()
            || created.record_lifecycle != "active"
            || created.data.get(&plan.subject_field) != Some(&json!(subject.to_string()))
            || created.data.get(&plan.scope_field) != Some(&self.original["intent"]["scope"])
        {
            return Err(MutationError::Unavailable);
        }
        for (entity, id, before) in plan.changes.values() {
            let row = written
                .get(&(entity.clone(), *id))
                .ok_or(MutationError::Unavailable)?;
            if row.record_uuid != *id
                || row.predecessor_revision != Some(*before)
                || row.record_revision != before + 1
                || row.record_lifecycle != "active"
            {
                return Err(MutationError::Unavailable);
            }
        }
        Ok(())
    }

    fn restore(&self, rows: &[Fact]) -> Result<History> {
        let (mut prepared, mut terminal, mut publication) = (None, None, None);
        for row in rows {
            if row.binding != self.matched.intent_digest || row.data["original"] != self.original {
                return Err(MutationError::Conflict);
            }
            let event = row.event()?;
            let canonical = self.fact(event.clone(), row.application);
            if row.data != canonical.data
                || row.key != canonical.key
                || matches!(event, Event::Linked { .. }) != row.application.is_some()
                || row.application.is_some_and(|id| id.is_nil())
            {
                return Err(MutationError::Unavailable);
            }
            if let Event::Linked { audit, .. } | Event::Stopped { audit, .. } = &event {
                uuid(&audit.request)?;
                if !valid_digest(&audit.digest) {
                    return Err(MutationError::Unavailable);
                }
            }
            match event {
                Event::Prepared | Event::Fenced if prepared.is_none() => {
                    prepared = Some(matches!(event, Event::Prepared));
                }
                Event::Stopped { .. } | Event::Linked { .. } if terminal.is_none() => {
                    terminal = Some(row);
                }
                Event::Published { terminal: proof } if publication.is_none() => {
                    publication = Some(proof);
                }
                _ => return Err(MutationError::Unavailable),
            }
        }
        match (prepared, terminal, publication) {
            (None, None, None) => Ok(History::Missing),
            (Some(true), None, None) => Ok(History::Prepared),
            (Some(normal), Some(fact), proof) => {
                if !normal && !matches!(fact.event()?, Event::Stopped { .. }) {
                    return Err(MutationError::Unavailable);
                }
                if let Some(ref expected) = proof {
                    if *expected != fact.proof() {
                        return Err(MutationError::Unavailable);
                    }
                }
                Ok(History::Terminal {
                    fact: fact.clone(),
                    published: proof.is_some(),
                })
            }
            _ => Err(MutationError::Unavailable),
        }
    }
}

impl Fact {
    fn event(&self) -> Result<Event> {
        serde_json::from_value(self.data["event"].clone())
            .map_err(|_may_quote_private_event| MutationError::Unavailable)
    }

    fn proof(&self) -> Value {
        json!({"event": self.data["event"], "application": self.application.map(|id| id.to_string())})
    }
}

impl History {
    fn pending(&self) -> bool {
        matches!(self, Self::Prepared)
    }

    fn visible(&self, native: Option<&Native>) -> Result<Resolution> {
        let fact = match self {
            Self::Prepared => return Ok(Resolution::Pending),
            Self::Missing
            | Self::Terminal {
                published: false, ..
            } => return Ok(Resolution::Unknown),
            Self::Terminal {
                fact,
                published: true,
            } => fact,
        };
        match fact.event()? {
            Event::Stopped { reason, .. } => Ok(Resolution::Stopped(reason)),
            Event::Linked {
                receipt,
                link,
                results,
                ..
            } => match native {
                Some(n)
                    if Some(n.application) == fact.application
                        && n.link == link
                        && n.results == results =>
                {
                    Ok(Resolution::Linked(uuid(&receipt)?))
                }
                Some(_) => Err(MutationError::Unavailable),
                None => Ok(Resolution::Unknown),
            },
            _ => Err(MutationError::Unavailable),
        }
    }
}

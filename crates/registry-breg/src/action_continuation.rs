// SPDX-License-Identifier: Apache-2.0

//! Which earlier register revisions a prepared Action call may continue from.
//!
//! A client prepares an Action call against the register it read. A later
//! activation usually changes nothing that call depends on, or adds optional
//! fields nothing reads. Each activation decides that once, against the
//! package it replaces, and keeps the answer per Action and access profile.
//!
//! A step continues an Action under a profile when the time zone, the
//! profile's permission on the Action, the Action's revision and the rules of
//! every Record type the Action names are the same without the added fields. The
//! revision covers what the Action writes and checks. The rules are the Record
//! contract of the profile, so they cover boundaries, memberships, consent,
//! timers, and the hooks that act under a principal. Such a hook can start a
//! second write, so every Action its principal may use has to stay the same
//! too. A hook without a principal only informs and is left out, as are the
//! relationships other types declare.
//!
//! An immediate Action may also gain optional inputs that only fill fields
//! nothing reads. A call without them writes and checks what it did before.
//!
//! An earlier revision stays on the list while every later step continues the
//! Action too. The fields added since then, and those that added inputs fill,
//! are kept with it, because a field nothing reads today may get a reader in
//! another Record type or Action later.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use tokio_postgres::GenericClient;

use crate::immediate_actions::definition_revision;
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledActionInput, CompiledActionPermission,
    CompiledEntity, CompiledEventDelivery, CompiledEventDeliveryInventory, CompiledPlanMutation,
    CompiledRegistry,
};
use crate::package::VerifiedPredecessorPackage;
use crate::plan::optional_input_index;
use crate::postgres::{ExpectedRegistryIdentity, RuntimeRevoke, SqlIdentifier};
use crate::record_contract::{contract_deliveries, record_contract};
use crate::unread_field::{
    action_reads_field, other_record_type_reads_field, record_type_reads_field, remove_field,
};

pub const ACTION_CONTINUATIONS_TABLE: &str = "registry_internal.registry_action_continuations";

/// Earlier revisions kept per Action and profile. A call prepared before the
/// oldest one is held, as after any other change.
const MAX_CONTINUATIONS: usize = 32;

/// Fields by Record type.
pub(crate) type AddedFields = BTreeMap<String, BTreeSet<String>>;

/// One earlier register revision, for one Action under one access profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ActionContinuation {
    action_id: String,
    profile_id: String,
    registry_revision: String,
    action_revision: String,
    /// The fields every step since that revision added to the Record types
    /// the Action names, and those the inputs it gained since then fill.
    added_fields: AddedFields,
}

/// What a register says about its writes.
pub(crate) struct WriteRules<'a> {
    timezone: Option<&'a str>,
    entities: &'a BTreeMap<String, CompiledEntity>,
    actions: &'a [CompiledAction],
    event_deliveries: Cow<'a, CompiledEventDeliveryInventory>,
}

impl<'a> WriteRules<'a> {
    pub(crate) fn compiled(registry: &'a CompiledRegistry) -> Self {
        Self {
            timezone: registry.timezone(),
            entities: registry.entities(),
            actions: &registry.actions().actions,
            event_deliveries: Cow::Borrowed(registry.event_deliveries()),
        }
    }

    /// The rules of an archived package. `None` when an earlier release
    /// recorded its hook deliveries in a form this release does not read;
    /// nothing continues from such a package.
    pub(crate) fn archived(archive: &'a VerifiedPredecessorPackage) -> Option<Self> {
        let model = archive.governed_model();
        let event_deliveries =
            serde_json::from_value(model.get("eventDeliveryInventory")?.clone()).ok()?;
        let baseline = archive.migration_baseline();
        Some(Self {
            timezone: model.get("timezone").and_then(serde_json::Value::as_str),
            entities: &baseline.entities,
            actions: &baseline.actions.actions,
            event_deliveries: Cow::Owned(event_deliveries),
        })
    }

    pub(crate) fn deliveries(&self) -> &[CompiledEventDelivery] {
        &self.event_deliveries.deliveries
    }

    pub(crate) fn record_type(&self, id: &str) -> Option<&'a CompiledEntity> {
        self.entities.get(id)
    }

    fn action(&self, id: &str) -> Option<&CompiledAction> {
        self.actions.iter().find(|action| action.id == id)
    }
}

/// One activation: the rules it replaces and the ones it makes active.
struct ActivationStep<'a> {
    predecessor: &'a WriteRules<'a>,
    candidate: &'a WriteRules<'a>,
    /// The candidate's Record types without `added`.
    entities: BTreeMap<String, CompiledEntity>,
    /// The fields the candidate adds that change no write.
    added: AddedFields,
    /// The Actions whose revision is the predecessor's without `added`.
    unchanged_actions: BTreeSet<&'a str>,
    /// Those, and the Actions that only gained inputs a call may leave out,
    /// with the fields such inputs fill.
    continued_actions: BTreeMap<&'a str, AddedFields>,
}

impl<'a> ActivationStep<'a> {
    fn new(predecessor: &'a WriteRules<'a>, candidate: &'a WriteRules<'a>) -> Self {
        let mut entities = candidate.entities.clone();
        let mut added = AddedFields::new();
        for (id, before) in predecessor.entities {
            let Some(entity) = entities.get_mut(id) else {
                continue;
            };
            let fields = candidate.entities[id]
                .fields
                .keys()
                .filter(|field| !before.fields.contains_key(*field))
                .filter(|field| changes_no_write(candidate, id, field))
                .cloned()
                .collect::<BTreeSet<_>>();
            for field in &fields {
                remove_field(entity, field);
            }
            if !fields.is_empty() {
                added.insert(id.clone(), fields);
            }
        }
        let mut unchanged_actions = BTreeSet::new();
        let mut continued_actions = BTreeMap::new();
        for action in candidate.actions {
            let Some(before) = predecessor.action(&action.id) else {
                continue;
            };
            if before.definition_revision == definition_revision(action, &entities) {
                unchanged_actions.insert(action.id.as_str());
                continued_actions.insert(action.id.as_str(), AddedFields::new());
            } else if let Some((earlier, filled)) = without_added_inputs(before, action, candidate)
            {
                if before.definition_revision == definition_revision(&earlier, &entities) {
                    continued_actions.insert(action.id.as_str(), filled);
                }
            }
        }
        Self {
            predecessor,
            candidate,
            entities,
            added,
            unchanged_actions,
            continued_actions,
        }
    }

    /// The revisions the candidate's Actions may continue from, newest first
    /// per Action and profile. BReg served `replaced_revision` before the step
    /// and serves `revision` after it. `earlier` is the list of the replaced
    /// activation, in the same order.
    fn continuations(
        &self,
        replaced_revision: &str,
        revision: &str,
        earlier: &[ActionContinuation],
    ) -> Vec<ActionContinuation> {
        // Many rows name the same field, and the search for its readers is
        // slow, so each field is asked once.
        let harmless = earlier
            .iter()
            .flat_map(|entry| fields_of(&entry.added_fields))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|(record_type, field)| changes_no_write(self.candidate, record_type, field))
            .collect::<BTreeSet<_>>();
        let mut continuations = Vec::new();
        for action in self.candidate.actions {
            for permission in &action.permissions {
                let Some((before, added)) = self.continues(action, permission) else {
                    continue;
                };
                let replaced = ActionContinuation {
                    action_id: action.id.clone(),
                    profile_id: permission.profile_id.clone(),
                    registry_revision: replaced_revision.to_owned(),
                    action_revision: before.definition_revision.clone(),
                    added_fields: AddedFields::new(),
                };
                continuations.extend(
                    std::iter::once(&replaced)
                        .chain(earlier.iter().filter(|entry| {
                            entry.action_id == action.id
                                && entry.profile_id == permission.profile_id
                        }))
                        .filter(|entry| entry.registry_revision != revision)
                        .filter(|entry| {
                            fields_of(&entry.added_fields).all(|field| harmless.contains(&field))
                        })
                        .take(MAX_CONTINUATIONS)
                        .map(|entry| {
                            let mut entry = entry.clone();
                            extend_fields(&mut entry.added_fields, &added);
                            entry
                        }),
                );
            }
        }
        continuations
    }

    /// The predecessor's Action, and the fields this step adds to its Record
    /// types or lets an added input fill, when a call prepared for it means the
    /// same now.
    fn continues(
        &self,
        action: &CompiledAction,
        permission: &CompiledActionPermission,
    ) -> Option<(&'a CompiledAction, AddedFields)> {
        let before = self.predecessor.action(&action.id)?;
        let filled = self.continued_actions.get(action.id.as_str())?;
        if !before.permissions.contains(permission)
            || !self.keeps_rules_around(action, &permission.profile_id)
        {
            return None;
        }
        let record_types = record_types_of(action);
        let mut added = self
            .added
            .iter()
            .filter(|(record_type, _)| record_types.contains(record_type))
            .map(|(record_type, fields)| (record_type.clone(), fields.clone()))
            .collect::<AddedFields>();
        extend_fields(&mut added, filled);
        Some((before, added))
    }

    /// Whether the grants on a Proposal Action stay the same, and the rules
    /// around its write for each profile that holds one. The empty profile
    /// stands for the rules that belong to none, so an Action without a grant
    /// is asked too.
    fn keeps_rules_of_submissions(&self, action: &CompiledAction) -> bool {
        let Some(before) = self.predecessor.action(&action.id) else {
            return false;
        };
        let (
            CompiledActionExecution::Proposal { proposal: prior },
            CompiledActionExecution::Proposal { proposal: next },
        ) = (&before.execution, &action.execution)
        else {
            return false;
        };
        let starting = action.permissions.iter().map(|grant| &grant.profile_id);
        let handling = next.permissions.iter().map(|grant| &grant.profile_id);
        before.permissions == action.permissions
            && prior.permissions == next.permissions
            && starting
                .chain(handling)
                .map(String::as_str)
                .chain([""])
                .collect::<BTreeSet<_>>()
                .into_iter()
                .all(|profile_id| self.keeps_rules_around(action, profile_id))
    }

    /// Whether the rules around a write of `action` stay the same for
    /// `profile_id`: the time zone, those of every Record type the Action
    /// names, and what the hooks of these types may do afterwards.
    fn keeps_rules_around(&self, action: &CompiledAction, profile_id: &str) -> bool {
        self.predecessor.timezone == self.candidate.timezone
            && record_types_of(action).into_iter().all(|record_type| {
                let (Some(before), Some(after)) = (
                    self.predecessor.entities.get(record_type),
                    self.entities.get(record_type),
                ) else {
                    return false;
                };
                let candidate = &self.candidate.event_deliveries;
                self.record_rules(before, &self.predecessor.event_deliveries, profile_id)
                    == self.record_rules(after, candidate, profile_id)
                    && contract_deliveries(candidate, after)
                        .iter()
                        .filter_map(|delivery| delivery.principal.as_deref())
                        .all(|principal| self.keeps_authority(principal))
            })
    }

    /// Whether `principal` may use the same Actions with the same grants, and
    /// each of them writes and checks the same without the added fields.
    fn keeps_authority(&self, principal: &str) -> bool {
        let (before, after) = (self.predecessor.actions, self.candidate.actions);
        grants_no_more(principal, before, after, |_, action| {
            self.unchanged_actions.contains(action.id.as_str())
        }) && grants_no_more(principal, after, before, |_, _| true)
    }

    /// The Record contract of `profile_id`, without what other types declare
    /// about this one, without hooks that only inform, and without the
    /// revisions that the added fields alone move: that of the type, which
    /// covers nothing but its own members, and those of a timer's Action.
    fn record_rules(
        &self,
        entity: &CompiledEntity,
        deliveries: &CompiledEventDeliveryInventory,
        profile_id: &str,
    ) -> String {
        let acting = contract_deliveries(deliveries, entity)
            .into_iter()
            .filter(|delivery| delivery.principal.is_some())
            .collect::<Vec<_>>();
        let mut entity = entity.clone();
        entity.definition_revision.clear();
        entity.relationships.clear();
        entity.hooks.clear();
        for timer in entity.timers.values_mut() {
            timer.event_deliveries.clear();
            if self.unchanged_actions.contains(timer.invoke.as_str()) {
                timer.action_revision.clear();
                timer.system_grant.revision.clear();
                timer.system_grant.action_revision.clear();
            }
        }
        record_contract(&entity, &acting, profile_id)
    }
}

/// The Actions of `candidate` that write and check the same as in `active`,
/// while the grant or a rule around that write changes for a profile that may
/// use them in both. A run that prepared no call yet goes on under the change.
pub(crate) fn changed_rules_around_actions(
    active: &WriteRules<'_>,
    candidate: &CompiledRegistry,
) -> Vec<String> {
    let candidate = WriteRules::compiled(candidate);
    let step = ActivationStep::new(active, &candidate);
    candidate
        .actions
        .iter()
        .filter(|action| step.unchanged_actions.contains(action.id.as_str()))
        .filter(|action| {
            let before = active.action(&action.id);
            action.permissions.iter().any(|permission| {
                let profile_id = &permission.profile_id;
                before
                    .into_iter()
                    .flat_map(|before| &before.permissions)
                    .find(|before| before.profile_id == *profile_id)
                    .is_some_and(|before| {
                        before != permission || !step.keeps_rules_around(action, profile_id)
                    })
            })
        })
        .map(|action| action.id.clone())
        .collect()
}

/// The fields `candidate` adds that leave the open submissions on a Proposal
/// Action as they are, by Action. A reviewer approved a Record without them, so
/// the package must leave the rest of what decides about it alone: the grants
/// on the Action, and for each profile that holds one the rules around the
/// Record types the Action names.
pub(crate) fn fields_open_submissions_ignore(
    active: &WriteRules<'_>,
    candidate: &CompiledRegistry,
) -> BTreeMap<String, AddedFields> {
    let candidate = WriteRules::compiled(candidate);
    let step = ActivationStep::new(active, &candidate);
    if step.added.is_empty() {
        return BTreeMap::new();
    }
    candidate
        .actions
        .iter()
        .filter(|action| step.keeps_rules_of_submissions(action))
        .map(|action| (action.id.clone(), step.added.clone()))
        .collect()
}

/// Whether every Action `profile_id` may use in `after` stands in `before`
/// with the same grant, and `unchanged` holds for the two. An Action or grant
/// that `after` takes away is no obstacle.
pub(crate) fn grants_no_more(
    profile_id: &str,
    before: &[CompiledAction],
    after: &[CompiledAction],
    unchanged: impl Fn(&CompiledAction, &CompiledAction) -> bool,
) -> bool {
    let grant = |action: &CompiledAction| {
        action
            .permissions
            .iter()
            .find(|grant| grant.profile_id == profile_id)
            .cloned()
    };
    after.iter().all(|action| {
        let granted = grant(action);
        granted.is_none()
            || before.iter().any(|earlier| {
                earlier.id == action.id && unchanged(earlier, action) && grant(earlier) == granted
            })
    })
}

/// An immediate `action` without the optional inputs that `before` lacks, and
/// without the values they fill in, with the fields those values fill. Whatever
/// else uses such an input stays, so the result differs from `before` then.
/// `None` for a Proposal Action, whose reviewer saw the inputs, for a function,
/// which gets every input, and when a rule reads a field that such an input
/// fills: its answer rests on a question the call never asked, however long the
/// field exists.
fn without_added_inputs(
    before: &CompiledAction,
    action: &CompiledAction,
    rules: &WriteRules<'_>,
) -> Option<(CompiledAction, AddedFields)> {
    if action.execution != CompiledActionExecution::Immediate || action.handler.is_some() {
        return None;
    }
    let added = |input: &CompiledActionInput| {
        !input.required
            && input.required_when.is_none()
            && input.allowed_when.is_none()
            && input.derived_required_when.is_none()
            && input.derived_allowed_when.is_none()
            && !before.inputs.iter().any(|earlier| earlier.id == input.id)
    };
    let mut earlier = action.clone();
    earlier.inputs.retain(|input| !added(input));
    let mut filled = AddedFields::new();
    for effect in &mut earlier.effects {
        let record_type = &effect.target.entity_id;
        let entity = rules.entities.get(record_type)?;
        effect.mutations.retain(|mutation| {
            let fills = optional_input_index(action, entity, mutation)
                .is_some_and(|index| added(&action.inputs[index]));
            if let (true, CompiledPlanMutation::Set { field, .. }) = (fills, mutation) {
                filled
                    .entry(record_type.clone())
                    .or_default()
                    .insert(field.clone());
            }
            !fills
        });
    }
    fields_of(&filled)
        .all(|(record_type, field)| changes_no_write(rules, record_type, field))
        .then_some((earlier, filled))
}

fn extend_fields(fields: &mut AddedFields, more: &AddedFields) {
    for (record_type, ids) in more {
        fields
            .entry(record_type.clone())
            .or_default()
            .extend(ids.iter().cloned());
    }
}

/// The Record types `action` writes or checks. The compiler lists the type of
/// each guard among the target uses.
fn record_types_of(action: &CompiledAction) -> BTreeSet<&String> {
    action
        .target_uses
        .iter()
        .map(|target| &target.entity_id)
        .collect()
}

/// Each field with its Record type.
fn fields_of(fields: &AddedFields) -> impl Iterator<Item = (&str, &str)> {
    fields.iter().flat_map(|(record_type, fields)| {
        fields
            .iter()
            .map(move |field| (record_type.as_str(), field.as_str()))
    })
}

/// Whether a write that leaves `field` of `record_type` empty means the same as
/// one before the field existed: the field is optional without a condition,
/// BReg fills it with nothing, and no rule reads it. A check of another Action
/// is such a rule, because a negated one passes on an empty field.
fn changes_no_write(rules: &WriteRules<'_>, record_type: &str, field: &str) -> bool {
    let entities = rules.entities;
    let Some(entity) = entities.get(record_type) else {
        return false;
    };
    let (Some(declared), Some(stored)) = (
        entity.fields.get(field),
        entity
            .stored_fields
            .iter()
            .find(|stored| stored.logical.id == field),
    ) else {
        return false;
    };
    !declared.required
        && declared.required_when.is_none()
        && declared.allowed_when.is_none()
        && declared.generate.is_none()
        && !record_type_reads_field(entities, entity, stored)
        && !other_record_type_reads_field(entities, entity, stored)
        && !rules
            .actions
            .iter()
            .any(|action| action_reads_field(action, record_type, stored))
}

/// Only an activation writes the table, as the migration role. The runtime
/// role reads it.
pub(crate) async fn install(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> crate::postgres::Result<()> {
    let revoke = RuntimeRevoke::detect(migration, runtime_role)
        .await?
        .with_public();
    migration
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS {ACTION_CONTINUATIONS_TABLE} (
                 activation_id uuid NOT NULL,
                 action_id text NOT NULL CHECK (action_id <> ''),
                 profile_id text NOT NULL CHECK (profile_id <> ''),
                 ordinal smallint NOT NULL
                     CHECK (ordinal >= 0 AND ordinal < {MAX_CONTINUATIONS}),
                 registry_revision text NOT NULL CHECK (registry_revision <> ''),
                 action_revision text NOT NULL CHECK (action_revision <> ''),
                 added_fields jsonb NOT NULL CHECK (jsonb_typeof(added_fields) = 'object'),
                 PRIMARY KEY (activation_id, action_id, profile_id, ordinal),
                 UNIQUE (activation_id, action_id, profile_id, registry_revision)
             );
             REVOKE ALL ON {ACTION_CONTINUATIONS_TABLE} FROM {revoke};
             GRANT SELECT ON {ACTION_CONTINUATIONS_TABLE} TO {role};",
            role = runtime_role.quoted(),
        ))
        .await?;
    Ok(())
}

/// Whether the database has the table, or anything else under its name, which
/// the catalog check then refuses. The answer comes from the catalog, so a
/// role that may not use the schema gets one too.
pub(crate) async fn table_exists(client: &impl GenericClient) -> crate::postgres::Result<bool> {
    Ok(client
        .query_one(
            "SELECT EXISTS (
                 SELECT 1
                   FROM pg_catalog.pg_class c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  WHERE n.nspname || '.' || c.relname = $1
             )",
            &[&ACTION_CONTINUATIONS_TABLE],
        )
        .await?
        .get(0))
}

/// Replaces the list of the `replaced` activation by the one of `target`,
/// inside the transaction that makes `target` active. `predecessor` holds the
/// rules of the package that transaction replaces; without them nothing
/// continues. A database without the table is one an earlier release
/// activated, and only a package such a release sealed leaves it so.
pub(crate) async fn record_activation(
    transaction: &tokio_postgres::Transaction<'_>,
    predecessor: Option<&WriteRules<'_>>,
    candidate: &CompiledRegistry,
    replaced: Option<&ExpectedRegistryIdentity>,
    target: &ExpectedRegistryIdentity,
) -> crate::postgres::Result<()> {
    if !table_exists(transaction).await? {
        return Ok(());
    }
    let continuations = match (predecessor, replaced) {
        (Some(predecessor), Some(replaced)) => {
            let earlier = load(transaction, replaced).await?;
            let replaced_revision = served_revision(transaction, replaced).await?;
            ActivationStep::new(predecessor, &WriteRules::compiled(candidate)).continuations(
                &replaced_revision,
                candidate.revision(),
                &earlier,
            )
        }
        _ => Vec::new(),
    };
    transaction
        .execute(&format!("DELETE FROM {ACTION_CONTINUATIONS_TABLE}"), &[])
        .await?;
    transaction
        .execute(
            &format!(
                "INSERT INTO {ACTION_CONTINUATIONS_TABLE}
                     (activation_id, action_id, profile_id, ordinal,
                      registry_revision, action_revision, added_fields)
                 SELECT $1, action_id, profile_id, ordinal,
                        registry_revision, action_revision, added_fields
                   FROM jsonb_to_recordset($2::jsonb)
                     AS entry(action_id text, profile_id text, ordinal smallint,
                              registry_revision text, action_revision text,
                              added_fields jsonb)"
            ),
            &[&target.activation_uuid()?, &rows(&continuations)],
        )
        .await?;
    Ok(())
}

/// The register revision BReg served under `activation`, which clients saved.
/// The ledger states it. A package states only the digest of its model.
async fn served_revision(
    transaction: &tokio_postgres::Transaction<'_>,
    activation: &ExpectedRegistryIdentity,
) -> crate::postgres::Result<String> {
    Ok(transaction
        .query_one(
            "SELECT registry_revision FROM registry_internal.registry_migrations
              WHERE activation_id = $1",
            &[&activation.activation_uuid()?],
        )
        .await?
        .get(0))
}

/// The stored form of a list, which counts from the newest entry of each
/// Action and profile.
fn rows(continuations: &[ActionContinuation]) -> serde_json::Value {
    let mut next = BTreeMap::<(&str, &str), usize>::new();
    continuations
        .iter()
        .map(|entry| {
            let ordinal = next
                .entry((entry.action_id.as_str(), entry.profile_id.as_str()))
                .and_modify(|ordinal| *ordinal += 1)
                .or_insert(0);
            json!({
                "action_id": entry.action_id,
                "profile_id": entry.profile_id,
                "ordinal": ordinal,
                "registry_revision": entry.registry_revision,
                "action_revision": entry.action_revision,
                "added_fields": entry.added_fields,
            })
        })
        .collect()
}

/// The earlier revisions of `action_id` that `profile_id` may continue from
/// under `active`, newest first. Read in the transaction that found `active`
/// to be the active registry.
pub(crate) async fn earlier_action_revisions(
    transaction: &tokio_postgres::Transaction<'_>,
    active: &ExpectedRegistryIdentity,
    action_id: &str,
    profile_id: &str,
) -> crate::postgres::Result<Vec<String>> {
    if !table_exists(transaction).await? {
        return Ok(Vec::new());
    }
    Ok(transaction
        .query(
            &format!(
                "SELECT action_revision
                   FROM {ACTION_CONTINUATIONS_TABLE}
                  WHERE activation_id = $1 AND action_id = $2 AND profile_id = $3
                  GROUP BY action_revision
                  ORDER BY min(ordinal)"
            ),
            &[&active.activation_uuid()?, &action_id, &profile_id],
        )
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}

/// The lists of `active` as its register publishes them, with the revisions
/// alone. The rows of an activation never change, so a process that serves it
/// reads them once.
#[derive(Clone, Debug, Default)]
pub(crate) struct PublishedContinuations(BTreeMap<(String, String), Vec<serde_json::Value>>);

impl PublishedContinuations {
    /// Reads the lists in the transaction that found `active` to be the active
    /// registry.
    pub(crate) async fn read(
        transaction: &tokio_postgres::Transaction<'_>,
        active: &ExpectedRegistryIdentity,
    ) -> crate::postgres::Result<Self> {
        if !table_exists(transaction).await? {
            return Ok(Self::default());
        }
        Ok(Self::new(load(transaction, active).await?))
    }

    fn new(continuations: Vec<ActionContinuation>) -> Self {
        let mut lists = BTreeMap::<_, Vec<_>>::new();
        for entry in continuations {
            lists
                .entry((entry.action_id, entry.profile_id))
                .or_default()
                .push(json!({
                    "registryRevision": entry.registry_revision,
                    "revision": entry.action_revision,
                }));
        }
        Self(lists)
    }

    /// The list of one Action and profile, from its register and Action
    /// revisions.
    #[cfg(test)]
    pub(crate) fn for_test(action_id: &str, profile_id: &str, earlier: &[(&str, &str)]) -> Self {
        Self::new(
            earlier
                .iter()
                .map(|(registry_revision, action_revision)| ActionContinuation {
                    action_id: action_id.to_owned(),
                    profile_id: profile_id.to_owned(),
                    registry_revision: (*registry_revision).to_owned(),
                    action_revision: (*action_revision).to_owned(),
                    added_fields: AddedFields::new(),
                })
                .collect(),
        )
    }

    /// The earlier revisions `profile_id` may continue `action_id` from,
    /// newest first. `None` when there are none.
    pub(crate) fn of(&self, action_id: &str, profile_id: &str) -> Option<&[serde_json::Value]> {
        self.0
            .get(&(action_id.to_owned(), profile_id.to_owned()))
            .map(Vec::as_slice)
    }
}

async fn load(
    client: &impl GenericClient,
    activation: &ExpectedRegistryIdentity,
) -> crate::postgres::Result<Vec<ActionContinuation>> {
    client
        .query(
            &format!(
                "SELECT action_id, profile_id, registry_revision, action_revision, added_fields
                   FROM {ACTION_CONTINUATIONS_TABLE}
                  WHERE activation_id = $1
                  ORDER BY action_id, profile_id, ordinal"
            ),
            &[&activation.activation_uuid()?],
        )
        .await?
        .into_iter()
        .map(|row| {
            Ok(ActionContinuation {
                action_id: row.get(0),
                profile_id: row.get(1),
                registry_revision: row.get(2),
                action_revision: row.get(3),
                added_fields: serde_json::from_value(row.get(4)).map_err(|_| {
                    crate::postgres::PostgresKernelError::CatalogInvariant(
                        "the fields added since an earlier register revision are unreadable",
                    )
                })?,
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::compiler::{compile_project_with_assets, CompileProfile};
    use crate::contract::{parse_project_json, ModuleAssetSource};

    const REGION_SQL: &str = "SELECT r.id AS id, count(s.note) AS noted \
                              FROM registry_source.region r \
                              LEFT JOIN registry_source.site s ON s.region = r.id \
                              GROUP BY r.id";
    const SITE_DELIVERY: &str = "/eventDeliveryInventory/deliveries/0";

    /// A clerk registers sites with an Action. The auditor only reads them.
    pub(crate) fn project() -> Value {
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "continuation-test", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://continuation.example.test"},
            "datasets": {"main": {}},
            "vocabularies": {"status": {"values": ["open", "closed"]}},
            "recordTypes": {
                "region": {"primaryDataset": "main", "route": "regions", "mutationMode": "mutable",
                    "fields": [{"id": "name", "type": "string", "maximumLength": 40,
                        "required": true, "classification": "public"}]},
                "site": {"primaryDataset": "main", "route": "sites", "mutationMode": "mutable",
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "internal"},
                        {"id": "area", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "internal"},
                        {"id": "region", "type": "reference", "target": "region",
                            "classification": "internal"},
                        {"id": "status", "type": "vocabulary-code", "vocabulary": "status",
                            "classification": "internal"}
                    ],
                    "hooks": [{"id": "created", "phase": "after", "trigger": "created",
                        "projection": ["name"],
                        "handler": {"type": "url", "destinationId": "partner"}}]}
            },
            "actions": {"register-site": {
                "execution": {"mode": "immediate"},
                "inputs": [{"id": "name", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal"}],
                "plan": {"type": "fixed", "effects": [{"id": "site",
                    "target": {"recordType": "site"}, "operation": "create",
                    "set": {"name": {"fromInput": "name"}, "area": {"value": "north"}}}]}
            }},
            "accessProfiles": {
                "clerk": {"default": true, "principalClaim": "sub",
                    "requiredScopes": ["sites:write"],
                    "permissions": {
                        "records": [
                            {"recordType": "site", "operations": ["create", "get"],
                                "readableFields": ["name"],
                                "writableFields": ["name", "area", "region"],
                                "rowBoundaries": [{"field": "area", "claim": "area",
                                    "operator": "equals"}]},
                            {"recordType": "region", "operations": ["get"],
                                "readableFields": ["name"], "rowBoundaries": "unrestricted"}
                        ],
                        "actions": [{"action": "register-site", "operations": ["invoke"],
                            "results": ["site"],
                            "targets": [{"recordType": "site",
                                "rowBoundaries": "unrestricted"}]}]
                    }},
                "auditor": {"principalClaim": "sub", "requiredScopes": ["sites:read"],
                    "permissions": {"records": [
                        {"recordType": "site", "operations": ["get"], "readableFields": ["name"],
                            "rowBoundaries": "unrestricted"}
                    ]}}
            }
        })
    }

    /// Adds the optional field `id` to a site. The clerk may read it.
    pub(crate) fn with_field(mut project: Value, id: &str) -> Value {
        push(
            &mut project["recordTypes"]["site"]["fields"],
            json!({"id": id, "type": "string", "maximumLength": 40,
                "classification": "internal"}),
        );
        push(
            &mut project["accessProfiles"]["clerk"]["permissions"]["records"][0]["readableFields"],
            json!(id),
        );
        project
    }

    pub(crate) fn push(list: &mut Value, item: Value) {
        list.as_array_mut().expect("a list").push(item);
    }

    /// Lets the auditor read only sites whose note a claim names. The Action
    /// and the clerk do not change.
    fn with_boundary_of_the_auditor(mut project: Value) -> Value {
        project["accessProfiles"]["auditor"]["permissions"]["records"][0]["rowBoundaries"] =
            json!([{"field": "note", "claim": "note", "operator": "equals"}]);
        project
    }

    /// Lets derived SQL of the region read the note of its sites.
    fn with_derived_field_of_the_region(mut project: Value) -> Value {
        project["recordTypes"]["region"]["derived"] = json!([{"id": "notes",
            "sql": "region.sql", "key": "id", "fields": [{"id": "noted",
                "type": "int64", "classification": "internal"}]}]);
        project
    }

    pub(crate) fn compile(project: &Value) -> CompiledRegistry {
        let project = parse_project_json(&serde_json::to_vec(project).expect("serializes"))
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()));
        let derives = project
            .entities
            .iter()
            .any(|entity| !entity.derived.is_empty());
        let assets = derives
            .then(|| ModuleAssetSource {
                module: None,
                path: "region.sql".to_owned(),
                bytes: REGION_SQL.as_bytes().to_vec(),
            })
            .into_iter()
            .collect::<Vec<_>>();
        compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()))
    }

    /// Applies `change` to the serialized model and reads it back.
    fn changed_model(
        registry: &CompiledRegistry,
        change: impl FnOnce(&mut Value),
    ) -> CompiledRegistry {
        let mut model = serde_json::to_value(registry).expect("the compiled model serializes");
        change(&mut model);
        serde_json::from_value(model).expect("the changed model is read")
    }

    /// The list after the registers became active in this order.
    fn activate(steps: &[(&str, &CompiledRegistry)]) -> Vec<ActionContinuation> {
        let mut list = Vec::new();
        for pair in steps.windows(2) {
            let [before, after] = pair else {
                unreachable!("a window of two steps");
            };
            list = ActivationStep::new(
                &WriteRules::compiled(before.1),
                &WriteRules::compiled(after.1),
            )
            .continuations(before.0, after.0, &list);
        }
        list
    }

    fn revisions(list: &[ActionContinuation]) -> Vec<&str> {
        list.iter()
            .map(|entry| entry.registry_revision.as_str())
            .collect()
    }

    #[test]
    fn an_action_continues_over_an_optional_field_nothing_reads() {
        let before = compile(&project());
        let after = compile(&with_field(project(), "note"));
        let action =
            |registry: &CompiledRegistry| registry.actions().actions[0].definition_revision.clone();
        assert_ne!(action(&before), action(&after));
        assert_eq!(
            activate(&[("A", &before), ("B", &after)]),
            [ActionContinuation {
                action_id: "register-site".to_owned(),
                profile_id: "clerk".to_owned(),
                registry_revision: "A".to_owned(),
                action_revision: action(&before),
                added_fields: BTreeMap::from([(
                    "site".to_owned(),
                    BTreeSet::from(["note".to_owned()])
                )]),
            }]
        );
    }

    /// Lets the Action take the optional input `id` and fill the field `id`.
    fn with_input(mut project: Value, id: &str) -> Value {
        let action = &mut project["actions"]["register-site"];
        push(
            &mut action["inputs"],
            json!({"id": id, "type": "string", "maximumLength": 40,
                "classification": "internal"}),
        );
        action["plan"]["effects"][0]["set"][id] = json!({"fromInput": id});
        project
    }

    #[test]
    fn an_action_continues_over_an_optional_input_that_only_fills_a_field() {
        let first = compile(&project());
        let both = compile(&with_input(with_field(project(), "note"), "note"));
        let list = activate(&[("A", &first), ("B", &both)]);
        assert_eq!(revisions(&list), ["A"]);
        assert_eq!(
            list[0].action_revision,
            first.actions().actions[0].definition_revision
        );
        // The field may also come first, and a further question may follow.
        let field = compile(&with_field(project(), "note"));
        let further = compile(&with_input(
            with_input(with_field(with_field(project(), "note"), "remark"), "note"),
            "remark",
        ));
        assert_eq!(
            revisions(&activate(&[
                ("A", &first),
                ("B", &field),
                ("C", &both),
                ("D", &further)
            ])),
            ["C", "B", "A"]
        );
    }

    /// A call of the earlier register lacks the input, so none of these means
    /// the same without it.
    #[test]
    fn an_input_that_does_more_than_fill_a_field_holds_the_action() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 6] = [
            ("nothing else", |_| {}),
            ("required", |project| {
                project["actions"]["register-site"]["inputs"][1]["required"] = json!(true);
            }),
            ("required under a condition", |project| {
                project["actions"]["register-site"]["inputs"][1]["requiredWhen"] =
                    json!({"field": "name", "equals": "North"});
            }),
            ("a constant for the added field", |project| {
                project["actions"]["register-site"]["plan"]["effects"][0]["set"]["note"] =
                    json!({"value": "new"});
            }),
            ("another value", |project| {
                project["actions"]["register-site"]["plan"]["effects"][0]["set"]["area"] =
                    json!({"value": "south"});
            }),
            ("an earlier input fills another field", |project| {
                project["actions"]["register-site"]["plan"]["effects"][0]["set"]["note"] =
                    json!({"fromInput": "name"});
            }),
        ];
        let before = compile(&project());
        for (name, change) in changes {
            let mut project = with_input(with_field(project(), "note"), "note");
            change(&mut project);
            assert_eq!(
                revisions(&activate(&[("A", &before), ("B", &compile(&project))])).len(),
                usize::from(name == "nothing else"),
                "{name}"
            );
        }
        // An effect that only the input fills needs it.
        let mut project = with_input(with_field(project(), "note"), "note");
        let effects = &mut project["actions"]["register-site"]["plan"]["effects"];
        push(
            effects,
            json!({"id": "region", "target": {"recordType": "region"},
                "operation": "create", "set": {"name": {"fromInput": "note"}}}),
        );
        project["recordTypes"]["region"]["fields"][0]["required"] = json!(false);
        push(
            &mut project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"],
            json!({"recordType": "region", "rowBoundaries": "unrestricted"}),
        );
        let mut before_region = self::project();
        before_region["recordTypes"]["region"]["fields"][0]["required"] = json!(false);
        assert!(activate(&[("A", &compile(&before_region)), ("B", &compile(&project))]).is_empty());
        // A call that carries an input the Action no longer takes is another one.
        let both = compile(&with_input(with_field(project(), "note"), "note"));
        let field = compile(&with_field(project(), "note"));
        assert!(activate(&[("A", &both), ("B", &field)]).is_empty());
    }

    /// The clerk also corrects a site, with an Action of its own.
    fn with_correction(mut project: Value) -> Value {
        project["actions"]["correct-site"] = json!({
            "execution": {"mode": "immediate"},
            "inputs": [
                {"id": "site", "type": "reference", "target": "site", "required": true,
                    "classification": "internal"},
                {"id": "area", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal"}
            ],
            "plan": {"type": "fixed", "effects": [{"id": "corrected",
                "target": {"fromInput": "site"}, "operation": "patch",
                "set": {"area": {"fromInput": "area"}}}]}});
        push(
            &mut project["accessProfiles"]["clerk"]["permissions"]["actions"],
            json!({"action": "correct-site", "operations": ["invoke"],
                "results": ["corrected"],
                "targets": [{"recordType": "site", "rowBoundaries": "unrestricted"}]}),
        );
        project
    }

    /// Lets the correction refuse a site whose note says so. It passes on an
    /// empty note.
    fn with_check_of_the_correction(mut project: Value) -> Value {
        project["actions"]["correct-site"]["commitGuards"] = json!({"targets": [{"input": "site",
            "when": {"not": {"field": "note", "equals": "conflict"}}}]});
        project
    }

    fn revisions_of(list: &[ActionContinuation], action: &str) -> Vec<String> {
        list.iter()
            .filter(|entry| entry.action_id == action)
            .map(|entry| entry.registry_revision.clone())
            .collect()
    }

    /// The check stands in another Action, and may come in a later step.
    #[test]
    fn a_check_of_another_action_reads_the_added_field() {
        let first = compile(&with_correction(project()));
        let field = with_field(with_correction(project()), "note");
        let asked = with_input(field.clone(), "note");
        for noted in [field, asked] {
            let second = compile(&noted);
            let checking = compile(&with_check_of_the_correction(noted));
            let step = activate(&[("A", &first), ("B", &second)]);
            assert_eq!(revisions_of(&step, "register-site"), ["A"]);
            let step = activate(&[("A", &first), ("B", &checking)]);
            assert!(step.is_empty(), "{step:?}");
            let chain = activate(&[("A", &first), ("B", &second), ("C", &checking)]);
            assert_eq!(revisions_of(&chain, "register-site"), ["B"]);
            assert!(revisions_of(&chain, "correct-site").is_empty());
        }
    }

    /// The field stands in the first register and nothing fills it. A call from
    /// there never got the question, so the check would pass on an empty note.
    #[test]
    fn a_check_reads_a_field_older_than_the_question_that_fills_it() {
        let noted = with_field(with_correction(project()), "note");
        let first = compile(&noted);
        let asked = with_input(noted, "note");
        let second = compile(&asked);
        let checking = compile(&with_check_of_the_correction(asked));
        let step = activate(&[("A", &first), ("B", &second)]);
        assert_eq!(revisions_of(&step, "register-site"), ["A"]);
        let step = activate(&[("A", &first), ("B", &checking)]);
        assert!(revisions_of(&step, "register-site").is_empty(), "{step:?}");
        let chain = activate(&[("A", &first), ("B", &second), ("C", &checking)]);
        assert_eq!(revisions_of(&chain, "register-site"), ["B"]);
    }

    /// The field, the question and the check come in one step each. The last
    /// step moves nothing of the Action itself.
    #[test]
    fn a_check_ends_the_list_of_a_question_from_an_earlier_step() {
        let plain = with_correction(project());
        let noted = with_field(plain.clone(), "note");
        let asked = with_input(noted.clone(), "note");
        let checking = with_check_of_the_correction(asked.clone());
        let steps = [plain, noted, asked, checking].map(|project| compile(&project));
        let named = ["A", "B", "C", "D"]
            .into_iter()
            .zip(&steps)
            .collect::<Vec<_>>();
        assert_eq!(
            revisions_of(&activate(&named[..3]), "register-site"),
            ["B", "A"]
        );
        assert_eq!(revisions_of(&activate(&named), "register-site"), ["C"]);
    }

    #[test]
    fn a_boundary_on_the_target_of_another_action_reads_the_field() {
        let first = compile(&with_correction(project()));
        let asked = with_input(with_field(with_correction(project()), "note"), "note");
        let mut bounded = asked.clone();
        bounded["accessProfiles"]["clerk"]["permissions"]["actions"][1]["targets"][0]
            ["rowBoundaries"] = json!([{"field": "note", "claim": "note", "operator": "equals"}]);
        let (second, bounded) = (compile(&asked), compile(&bounded));
        let step = activate(&[("A", &first), ("B", &second)]);
        assert_eq!(revisions_of(&step, "register-site"), ["A"]);
        let step = activate(&[("A", &first), ("B", &bounded)]);
        assert!(revisions_of(&step, "register-site").is_empty(), "{step:?}");
        let chain = activate(&[("A", &first), ("B", &second), ("C", &bounded)]);
        assert_eq!(revisions_of(&chain, "register-site"), ["B"]);
    }

    /// A Proposal Action beside the clerk's own one. Its officer applies only
    /// the renamings that a boundary on the note leaves.
    #[test]
    fn a_boundary_on_who_handles_a_proposal_reads_the_field() {
        let mut plain = project();
        plain["actions"]["rename-site"] = json!({
            "execution": {"mode": "proposal", "proposal": {"review": {"type": "none"},
                "application": {"mode": "manual"}, "retention": {"mode": "retain"}}},
            "inputs": [
                {"id": "site", "type": "reference", "target": "site", "required": true,
                    "classification": "internal"},
                {"id": "name", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal"}
            ],
            "plan": {"type": "fixed", "effects": [{"id": "renamed",
                "target": {"fromInput": "site"}, "operation": "patch",
                "set": {"name": {"fromInput": "name"}}}]}});
        let targets = json!([{"recordType": "site", "rowBoundaries": "unrestricted"}]);
        let clerk = &mut plain["accessProfiles"]["clerk"]["permissions"];
        push(
            &mut clerk["actions"],
            json!({"action": "rename-site", "operations": ["start"], "targets": targets.clone()}),
        );
        clerk["proposals"] = json!([{"action": "rename-site", "party": "owner",
            "operations": ["get", "edit", "submit", "cancel"],
            "readableInputs": ["site", "name"], "targets": targets.clone()}]);
        plain["accessProfiles"]["officer"] = json!({"principalClaim": "sub",
            "requiredScopes": ["sites:apply"], "permissions": {
                "records": [{"recordType": "site", "operations": ["get"],
                    "readableFields": ["name"], "rowBoundaries": "unrestricted"}],
                "proposals": [{"action": "rename-site", "operations": ["get", "apply"],
                    "targets": targets}]}});
        let asked = with_input(with_field(plain.clone(), "note"), "note");
        let mut bounded = asked.clone();
        bounded["accessProfiles"]["officer"]["permissions"]["proposals"][0]["targets"][0]
            ["rowBoundaries"] = json!([{"field": "note", "claim": "note", "operator": "equals"}]);
        let first = compile(&plain);
        for (project, expected) in [(asked, &["A"][..]), (bounded, &[][..])] {
            let list = activate(&[("A", &first), ("B", &compile(&project))]);
            assert_eq!(revisions_of(&list, "register-site"), expected);
        }
    }

    /// Without the input, the correction would now empty the field, which a
    /// later call may have filled.
    #[test]
    fn an_optional_input_that_clears_its_field_holds_the_action() {
        let before = compile(&with_correction(project()));
        for (value, expected) in [
            (json!({"fromInput": "note"}), &["A"][..]),
            (json!({"fromInput": "note", "onMissing": "clear"}), &[][..]),
        ] {
            let mut project = with_field(with_correction(project()), "note");
            let action = &mut project["actions"]["correct-site"];
            push(
                &mut action["inputs"],
                json!({"id": "note", "type": "string", "maximumLength": 40,
                    "classification": "internal"}),
            );
            action["plan"]["effects"][0]["set"]["note"] = value;
            let list = activate(&[("A", &before), ("B", &compile(&project))]);
            assert_eq!(revisions_of(&list, "correct-site"), expected);
        }
    }

    #[test]
    fn a_field_with_a_rule_of_its_own_may_change_a_write() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 5] = [
            ("optional", |_| {}),
            ("required", |field| field["required"] = json!(true)),
            ("conditionally required", |field| {
                field["requiredWhen"] = json!({"field": "status", "equals": "closed"});
            }),
            ("conditionally allowed", |field| {
                field["allowedWhen"] = json!({"field": "status", "equals": "closed"});
            }),
            ("generated", |field| {
                field["generate"] = json!({"type": "sequence", "minimumDigits": 4});
            }),
        ];
        for (name, change) in changes {
            // Without the Action, which could not create a site that needs a
            // value it does not set.
            let mut project = with_field(project(), "note");
            project
                .as_object_mut()
                .expect("a project")
                .remove("actions");
            project["accessProfiles"]["clerk"]["permissions"]
                .as_object_mut()
                .expect("permissions")
                .remove("actions");
            change(&mut project["recordTypes"]["site"]["fields"][4]);
            assert_eq!(
                changes_no_write(&WriteRules::compiled(&compile(&project)), "site", "note"),
                name == "optional",
                "{name}"
            );
        }
    }

    #[test]
    fn every_harmless_step_keeps_the_earlier_revisions() {
        let first = compile(&project());
        let second = compile(&with_field(project(), "note"));
        let third = compile(&with_field(with_field(project(), "note"), "remark"));
        let list = activate(&[("A", &first), ("B", &second), ("C", &third)]);
        assert_eq!(revisions(&list), ["B", "A"]);
        let added = |entry: &ActionContinuation| {
            entry.added_fields["site"]
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(added(&list[0]), ["remark"]);
        assert_eq!(added(&list[1]), ["note", "remark"]);
    }

    /// The step to C moves neither the Action nor what its clerk may do. Only
    /// the field added in the step before tells that A does not continue.
    #[test]
    fn a_later_reader_of_an_added_field_ends_the_chain() {
        let first = compile(&project());
        let noted = with_field(project(), "note");
        let second = compile(&noted);
        for (name, third, expected) in [
            ("no reader", noted.clone(), &["B", "A"][..]),
            (
                "row boundary of another profile",
                with_boundary_of_the_auditor(noted.clone()),
                &["B"][..],
            ),
            (
                "derived field of another Record type",
                with_derived_field_of_the_region(noted.clone()),
                &["B"][..],
            ),
        ] {
            let third = compile(&third);
            assert_eq!(
                second.actions().actions[0].definition_revision,
                third.actions().actions[0].definition_revision,
                "{name}"
            );
            assert_eq!(
                revisions(&activate(&[("A", &first), ("B", &second), ("C", &third)])),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn a_register_that_returns_lists_no_revision_twice() {
        let first = compile(&project());
        let mut labelled = project();
        labelled["recordTypes"]["site"]["label"] = json!("Site");
        let second = compile(&labelled);
        assert_eq!(
            revisions(&activate(&[
                ("A", &first),
                ("B", &second),
                ("A", &first),
                ("B", &second)
            ])),
            ["A"]
        );
        // Taking a field away is no harmless step, so the chain ends there.
        let noted = compile(&with_field(project(), "note"));
        let there_and_back = [("A", &first), ("B", &noted), ("A", &first)];
        assert_eq!(revisions(&activate(&there_and_back[..2])), ["A"]);
        assert!(activate(&there_and_back).is_empty());
    }

    #[test]
    fn the_list_keeps_the_newest_revisions() {
        let registry = compile(&project());
        let names = (0..=MAX_CONTINUATIONS + 1)
            .map(|step| format!("{step:02}"))
            .collect::<Vec<_>>();
        let steps = names
            .iter()
            .map(|name| (name.as_str(), &registry))
            .collect::<Vec<_>>();
        let list = activate(&steps);
        assert_eq!(list.len(), MAX_CONTINUATIONS);
        assert_eq!(list[0].registry_revision, names[MAX_CONTINUATIONS]);
        assert_eq!(list[MAX_CONTINUATIONS - 1].registry_revision, "01");
        let rows = rows(&list);
        assert_eq!(rows[0]["ordinal"], json!(0));
        assert_eq!(
            rows[MAX_CONTINUATIONS - 1]["ordinal"],
            json!(MAX_CONTINUATIONS - 1)
        );
    }

    #[test]
    fn a_change_that_leaves_the_write_alone_continues_the_action() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 6] = [
            ("label", |project| {
                project["recordTypes"]["site"]["label"] = json!("Site");
            }),
            ("index", |project| {
                project["recordTypes"]["site"]["indexes"] =
                    json!([{"id": "by-area", "fields": ["area"]}]);
            }),
            ("hook that informs", |project| {
                push(
                    &mut project["recordTypes"]["site"]["hooks"],
                    json!({"id": "registered", "phase": "after", "trigger": "created",
                        "projection": ["area"],
                        "handler": {"type": "url", "destinationId": "partner"}}),
                );
            }),
            ("neighbour type", |project| {
                project["recordTypes"]["visit"] = json!({"primaryDataset": "main",
                    "route": "visits", "mutationMode": "mutable",
                    "fields": [{"id": "site", "type": "reference", "target": "site",
                        "required": true, "classification": "internal",
                        "relationship": {"inverseName": "visits"}}]});
            }),
            ("grant of another profile", |project| {
                push(
                    &mut project["accessProfiles"]["auditor"]["permissions"]["records"][0]
                        ["readableFields"],
                    json!("area"),
                );
            }),
            ("another profile", |project| {
                project["accessProfiles"]["inspector"] =
                    project["accessProfiles"]["auditor"].clone();
            }),
        ];
        let before = compile(&project());
        for (name, change) in changes {
            let mut project = project();
            change(&mut project);
            assert_eq!(
                revisions(&activate(&[("A", &before), ("B", &compile(&project))])),
                ["A"],
                "{name}"
            );
        }
    }

    #[test]
    fn a_rule_the_write_meets_holds_the_action() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 5] = [
            ("unique rule", |project| {
                project["recordTypes"]["site"]["constraints"] =
                    json!([{"type": "unique", "fields": ["name"]}]);
            }),
            ("mutation mode", |project| {
                project["recordTypes"]["site"]["mutationMode"] = json!("create-only");
            }),
            ("own row boundary", |project| {
                project["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
                    json!("unrestricted");
            }),
            ("own Action grant", |project| {
                project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"][0]
                    ["rowBoundaries"] = json!([{"field": "area", "claim": "area",
                    "operator": "equals"}]);
            }),
            ("another plan", |project| {
                project["actions"]["register-site"]["plan"]["effects"][0]["set"]["area"] =
                    json!({"value": "south"});
            }),
        ];
        let before = compile(&project());
        for (name, change) in changes {
            let mut project = project();
            change(&mut project);
            assert!(
                activate(&[("A", &before), ("B", &compile(&project))]).is_empty(),
                "{name}"
            );
        }
    }

    /// The Action only names the region of the site: it takes it as input.
    fn with_region_input(mut project: Value) -> Value {
        let action = &mut project["actions"]["register-site"];
        push(
            &mut action["inputs"],
            json!({"id": "region", "type": "reference", "target": "region", "required": true,
                "classification": "internal"}),
        );
        action["plan"]["effects"][0]["set"]["region"] = json!({"fromInput": "region"});
        project["recordTypes"]["site"]["fields"][2]["required"] = json!(true);
        push(
            &mut project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"],
            json!({"recordType": "region", "rowBoundaries": "unrestricted"}),
        );
        project
    }

    /// The Action checks the region but does not write it, so its revision
    /// says nothing about who may read a region.
    #[test]
    fn a_rule_of_a_type_the_action_only_checks_holds_the_action() {
        let mut checking = with_region_input(project());
        checking["actions"]["register-site"]["commitGuards"] =
            json!({"targets": [{"input": "region", "when": {"field": "name", "equals": "North"}}]});
        let mut bounded = checking.clone();
        bounded["accessProfiles"]["clerk"]["permissions"]["records"][1]["rowBoundaries"] =
            json!([{"field": "name", "claim": "region", "operator": "equals"}]);
        let (checking, bounded) = (compile(&checking), compile(&bounded));
        assert_eq!(
            checking.actions().actions[0].definition_revision,
            bounded.actions().actions[0].definition_revision
        );
        assert_eq!(
            revisions(&activate(&[("A", &checking), ("B", &checking)])),
            ["A"]
        );
        assert!(activate(&[("A", &checking), ("B", &bounded)]).is_empty());
    }

    /// None of these belongs to the Action revision. Each decides which sites
    /// the clerk reaches or what the answer shows.
    #[test]
    fn a_changed_reach_of_the_callers_profile_holds_the_action() {
        type Change = fn(&mut Value);
        let mut base = with_region_input(project());
        let region = &mut base["recordTypes"]["region"];
        region["hierarchy"] = json!({"parent": "parent"});
        for id in ["parent", "former-parent"] {
            push(
                &mut region["fields"],
                json!({"id": id, "type": "reference", "target": "region",
                    "classification": "public"}),
            );
        }
        base["recordTypes"]["assignment"] = json!({
            "primaryDataset": "main", "route": "assignments", "mutationMode": "mutable",
            "membership": {"key": "region", "principal": "subject", "active": "active",
                "profiles": ["clerk"]},
            "fields": [
                {"id": "region", "type": "reference", "target": "region", "required": true,
                    "classification": "internal"},
                {"id": "subject", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal"},
                {"id": "active", "type": "boolean", "required": true,
                    "classification": "internal"}
            ]
        });
        base["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
            json!([{"within": "region", "fields": ["region"], "membership": "assignment"}]);
        let changes: [(&str, Change, bool); 4] = [
            ("nothing", |_| {}, true),
            (
                "tree behind the membership",
                |project| {
                    project["recordTypes"]["region"]["hierarchy"]["parent"] =
                        json!("former-parent");
                },
                false,
            ),
            (
                "lookup",
                |project| {
                    project["recordTypes"]["site"]["lookups"] =
                        json!([{"id": "by-name", "fields": ["name"]}]);
                    let grant =
                        &mut project["accessProfiles"]["clerk"]["permissions"]["records"][0];
                    push(&mut grant["operations"], json!("lookup"));
                    grant["lookups"] = json!([{"selector": "by-name", "valueOrigin": "request"}]);
                },
                false,
            ),
            (
                "read path",
                |project| {
                    project["recordTypes"]["site"]["readPaths"] = json!([{"id": "regions",
                        "through": "coverage", "to": "region", "route": "regions"}]);
                    project["recordTypes"]["coverage"] = json!({
                        "primaryDataset": "main", "route": "coverages", "mutationMode": "mutable",
                        "fields": [
                            {"id": "site", "type": "reference", "target": "site",
                                "classification": "internal"},
                            {"id": "region", "type": "reference", "target": "region",
                                "classification": "internal"}
                        ]
                    });
                    project["accessProfiles"]["clerk"]["permissions"]["records"][0]["readPaths"] =
                        json!([{"path": "regions", "readableFields": ["name"]}]);
                },
                false,
            ),
        ];
        let before = compile(&base);
        let revision =
            |registry: &CompiledRegistry| registry.actions().actions[0].definition_revision.clone();
        for (name, change, continues) in changes {
            let mut project = base.clone();
            change(&mut project);
            let after = compile(&project);
            assert_eq!(revision(&before), revision(&after), "{name}");
            let list = activate(&[("A", &before), ("B", &after)]);
            assert_eq!(!list.is_empty(), continues, "{name}");
        }
        // The compiler asks for a whole consent model, so the requirement
        // goes straight into the compiled one.
        for (profile, continues) in [("clerk", false), ("auditor", true)] {
            let after = changed_model(&before, |model| {
                let site = model.pointer_mut("/entities/site").expect("the site type");
                site["consentRequirements"][profile] =
                    json!([{"record": "consent-decision", "on": "id"}]);
            });
            let list = activate(&[("A", &before), ("B", &after)]);
            assert_eq!(!list.is_empty(), continues, "consent of {profile}");
        }
    }

    #[test]
    fn a_hook_that_acts_under_a_principal_holds_the_action() {
        let registry = compile(&project());
        let acting = |principal: &str| {
            changed_model(&registry, |model| {
                model.pointer_mut(SITE_DELIVERY).expect("the site hook")["principal"] =
                    json!(principal);
            })
        };
        let clerk = acting("clerk");
        assert!(activate(&[("A", &registry), ("B", &clerk)]).is_empty());
        assert!(activate(&[("A", &clerk), ("B", &acting("auditor"))]).is_empty());
        assert_eq!(revisions(&activate(&[("A", &clerk), ("B", &clerk)])), ["A"]);
    }

    /// A robot answers the hook of a site, and may open a region with a second
    /// Action. Another profile keeps that Action in use without the robot.
    fn with_answering_robot(mut project: Value) -> Value {
        project["actions"]["open-region"] = json!({
            "execution": {"mode": "immediate"},
            "inputs": [{"id": "name", "type": "string", "maximumLength": 40, "required": true,
                "classification": "public"}],
            "plan": {"type": "fixed", "effects": [{"id": "region",
                "target": {"recordType": "region"}, "operation": "create",
                "set": {"name": {"fromInput": "name"}}}]}
        });
        let opener = json!({"principalClaim": "sub", "requiredScopes": ["regions:write"],
        "permissions": {
            "records": [{"recordType": "region", "operations": ["create", "get"],
                "readableFields": ["name"], "writableFields": ["name"],
                "rowBoundaries": "unrestricted"}],
            "actions": [{"action": "open-region", "operations": ["invoke"],
                "results": ["region"],
                "targets": [{"recordType": "region", "rowBoundaries": "unrestricted"}]}]
        }});
        project["accessProfiles"]["opener"] = opener.clone();
        project["accessProfiles"]["robot"] = opener;
        project
    }

    #[test]
    fn a_second_write_of_a_hook_that_changes_holds_the_action() {
        type Change = fn(&mut Value);
        let answering = |change: Change| {
            let mut project = with_answering_robot(project());
            change(&mut project);
            changed_model(&compile(&project), |model| {
                let delivery = model.pointer_mut(SITE_DELIVERY).expect("the site hook");
                delivery["principal"] = json!("robot");
            })
        };
        let same: Change = |_| {};
        let without_grant: Change = |project| {
            project["accessProfiles"]["robot"]["permissions"]
                .as_object_mut()
                .expect("permissions")
                .remove("actions");
        };
        let another_plan: Change = |project| {
            project["actions"]["open-region"]["plan"]["effects"][0]["set"]["name"] =
                json!({"value": "north"});
        };
        let unread_field: Change = |project| {
            push(
                &mut project["recordTypes"]["region"]["fields"],
                json!({"id": "note", "type": "string", "maximumLength": 40,
                    "classification": "internal"}),
            );
        };
        // The check goes one step deep. `plan` names the second Action.
        let another_boundary: Change = |project| {
            project["accessProfiles"]["robot"]["permissions"]["records"][0]["rowBoundaries"] =
                json!([{"field": "name", "claim": "region", "operator": "equals"}]);
        };
        assert_eq!(
            changed_rules_around_actions(
                &WriteRules::compiled(&answering(same)),
                &answering(another_boundary)
            ),
            ["open-region"]
        );
        for (name, before, after, continues) in [
            ("nothing", same, same, true),
            ("a field nothing reads", same, unread_field, true),
            (
                "a rule around the second type",
                same,
                another_boundary,
                true,
            ),
            ("the plan", same, another_plan, false),
            ("a new grant", without_grant, same, false),
            ("a grant taken away", same, without_grant, false),
        ] {
            let (before, after) = (answering(before), answering(after));
            let registered = |registry: &CompiledRegistry| {
                registry
                    .actions()
                    .actions
                    .iter()
                    .find(|action| action.id == "register-site")
                    .expect("the first Action")
                    .definition_revision
                    .clone()
            };
            assert_eq!(registered(&before), registered(&after), "{name}");
            let list = activate(&[("A", &before), ("B", &after)]);
            assert_eq!(
                list.iter().any(|entry| entry.action_id == "register-site"),
                continues,
                "{name}"
            );
        }
    }

    /// The plan names an Action exactly when its own definition stays and the
    /// rules around it do not.
    #[test]
    fn an_action_is_named_when_only_the_rules_around_it_change() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change, bool); 8] = [
            ("nothing", |_| {}, false),
            (
                "own Action grant",
                |project| {
                    project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"][0]
                        ["rowBoundaries"] = json!([{"field": "area", "claim": "area",
                        "operator": "equals"}]);
                },
                true,
            ),
            (
                "a profile that may use it now",
                |project| {
                    let permissions = &mut project["accessProfiles"];
                    let granted = permissions["clerk"]["permissions"]["actions"].clone();
                    permissions["auditor"]["permissions"]["actions"] = granted;
                },
                false,
            ),
            (
                "unread field",
                |project| *project = with_field(project.clone(), "note"),
                false,
            ),
            (
                "hook that informs",
                |project| {
                    push(
                        &mut project["recordTypes"]["site"]["hooks"],
                        json!({"id": "registered", "phase": "after", "trigger": "created",
                            "projection": ["area"],
                            "handler": {"type": "url", "destinationId": "partner"}}),
                    );
                },
                false,
            ),
            (
                "time zone",
                |project| project["project"]["timezone"] = json!("Asia/Colombo"),
                true,
            ),
            (
                "own row boundary",
                |project| {
                    project["accessProfiles"]["clerk"]["permissions"]["records"][0]
                        ["rowBoundaries"] = json!("unrestricted");
                },
                true,
            ),
            (
                "another plan",
                |project| {
                    project["actions"]["register-site"]["plan"]["effects"][0]["set"]["area"] =
                        json!({"value": "south"});
                },
                false,
            ),
        ];
        let before = compile(&project());
        for (name, change, named) in changes {
            let mut project = project();
            change(&mut project);
            assert_eq!(
                changed_rules_around_actions(&WriteRules::compiled(&before), &compile(&project)),
                if named { &["register-site"][..] } else { &[] },
                "{name}"
            );
        }
    }

    /// A clerk submits a site and an officer applies it. A timer opens the
    /// site with an Action on the same type, so an added field moves the
    /// revision that the timer states.
    fn submitted_project() -> Value {
        let mut project = project();
        let site = &mut project["recordTypes"]["site"];
        for (id, kind) in [
            ("opens-at", "timestamp"),
            ("opens-until", "timestamp"),
            ("opens-key", "uuid"),
        ] {
            push(
                &mut site["fields"],
                json!({"id": id, "type": kind, "classification": "internal"}),
            );
        }
        site["timers"] = json!([{"id": "open", "at": "opens-at", "notAfter": "opens-until",
            "rearmOn": "opens-key", "invoke": "open-site", "input": {"site": {"fromRecordId": true}}}]);
        project["timerGrants"] = json!([{"recordType": "site", "timer": "open"}]);
        project["actions"]["open-site"] = json!({
            "execution": {"mode": "immediate"},
            "inputs": [{"id": "site", "type": "reference", "target": "site", "required": true,
                "classification": "internal"}],
            "plan": {"type": "fixed", "effects": [{"id": "opened",
                "target": {"fromInput": "site"}, "operation": "patch",
                "set": {"area": {"value": "opened"}}}]}});
        project["actions"]["register-site"]["execution"] = json!({"mode": "proposal",
            "proposal": {"review": {"type": "none"}, "application": {"mode": "manual"},
                "retention": {"mode": "retain"}}});
        let targets = json!([{"recordType": "site", "rowBoundaries": "unrestricted"}]);
        let clerk = &mut project["accessProfiles"]["clerk"]["permissions"];
        clerk["actions"] = json!([{"action": "register-site", "operations": ["start"],
            "targets": targets.clone()}]);
        clerk["proposals"] = json!([{"action": "register-site", "party": "owner",
            "operations": ["get", "edit", "submit", "cancel"], "readableInputs": ["name"],
            "targets": targets.clone()}]);
        project["accessProfiles"]["officer"] = json!({"principalClaim": "sub",
            "requiredScopes": ["sites:apply"], "permissions": {
                "records": [{"recordType": "site", "operations": ["get"],
                    "readableFields": ["name"], "rowBoundaries": "unrestricted"}],
                "proposals": [{"action": "register-site", "operations": ["get", "apply"],
                    "targets": targets}]}});
        project
    }

    #[test]
    fn an_open_submission_ignores_an_unread_field_and_no_other_change_beside_it() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change, bool); 10] = [
            ("nothing else", |_| {}, true),
            (
                "label",
                |project| project["recordTypes"]["site"]["label"] = json!("Site"),
                true,
            ),
            (
                "a rule of a profile without a grant on the Action",
                |project| {
                    project["accessProfiles"]["auditor"]["permissions"]["records"][0]
                        ["readableFields"] = json!(["name", "area"]);
                },
                true,
            ),
            (
                "a hook that informs a receiver",
                |project| {
                    push(
                        &mut project["recordTypes"]["site"]["hooks"],
                        json!({"id": "renamed", "phase": "after", "trigger": "patched",
                            "projection": ["name"],
                            "handler": {"type": "url", "destinationId": "partner"}}),
                    );
                },
                true,
            ),
            (
                "a reader of the field",
                |project| *project = with_boundary_of_the_auditor(project.clone()),
                false,
            ),
            (
                "the Records the officer reaches",
                |project| {
                    project["accessProfiles"]["officer"]["permissions"]["records"][0]
                        ["rowBoundaries"] =
                        json!([{"field": "area", "claim": "area", "operator": "equals"}]);
                },
                false,
            ),
            (
                "the grant to apply",
                |project| {
                    project["accessProfiles"]["officer"]["permissions"]["proposals"][0]
                        ["targets"][0]["rowBoundaries"] =
                        json!([{"field": "area", "claim": "area", "operator": "equals"}]);
                },
                false,
            ),
            (
                "the grant to start",
                |project| {
                    project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"][0]
                        ["rowBoundaries"] =
                        json!([{"field": "area", "claim": "area", "operator": "equals"}]);
                },
                false,
            ),
            (
                "time zone",
                |project| project["project"]["timezone"] = json!("Asia/Colombo"),
                false,
            ),
            (
                "the deadline of the timer",
                |project| {
                    project["recordTypes"]["site"]["timers"][0]
                        .as_object_mut()
                        .expect("a timer")
                        .remove("notAfter");
                },
                false,
            ),
        ];
        // No profile holds a grant on the Action any more, but its submissions
        // stay open. Only the rules that belong to no profile are left.
        let mut closed = submitted_project();
        for (profile, grant) in [
            ("clerk", "actions"),
            ("clerk", "proposals"),
            ("officer", "proposals"),
        ] {
            closed["accessProfiles"][profile]["permissions"]
                .as_object_mut()
                .expect("permissions")
                .remove(grant);
        }
        for (state, base) in [("open", submitted_project()), ("closed", closed)] {
            let before = compile(&base);
            for (name, change, ignored) in changes {
                if state == "closed" && (name.contains("grant to") || name.contains("officer")) {
                    continue;
                }
                let mut project = with_field(base.clone(), "note");
                change(&mut project);
                assert_eq!(
                    fields_open_submissions_ignore(
                        &WriteRules::compiled(&before),
                        &compile(&project)
                    ),
                    ignored
                        .then(|| (
                            "register-site".to_owned(),
                            BTreeMap::from([(
                                "site".to_owned(),
                                BTreeSet::from(["note".to_owned()])
                            )])
                        ))
                        .into_iter()
                        .collect(),
                    "{state}, {name}"
                );
            }
            let acting = changed_model(&compile(&with_field(base, "note")), |model| {
                model.pointer_mut(SITE_DELIVERY).expect("the site hook")["principal"] =
                    json!("auditor");
            });
            assert!(
                fields_open_submissions_ignore(&WriteRules::compiled(&before), &acting).is_empty(),
                "{state}, a hook that acts under a principal"
            );
        }
    }

    #[test]
    fn another_time_zone_holds_the_action() {
        let registry = compile(&project());
        let in_zone = |timezone| WriteRules {
            timezone,
            ..WriteRules::compiled(&registry)
        };
        let after = in_zone(Some("Asia/Colombo"));
        for (timezone, expected) in [
            (None, 0),
            (Some("Europe/Paris"), 0),
            (Some("Asia/Colombo"), 1),
        ] {
            let list = ActivationStep::new(&in_zone(timezone), &after).continuations("A", "B", &[]);
            assert_eq!(list.len(), expected, "{timezone:?}");
        }
    }

    /// The timer's own Action writes the anchor, so an added field moves its
    /// revision, which the timer states.
    #[test]
    fn a_timer_whose_action_writes_the_type_tells_a_field_from_a_rule() {
        let example = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(include_bytes!(
                "../../../products/breg/examples/future-activation/registry.yaml"
            ))
            .expect("the example is read")
            .expect("the example is no empty document")
            .to_json_value();
        // The editor may start the Action too. The example leaves it to the
        // timer.
        let compile = |project: &Value| {
            changed_model(&compile(project), |model| {
                model["actionInventory"]["actions"][0]["permissions"] = json!([{
                    "profileId": "service-editor", "default": true,
                    "requiredScopes": [], "requiredPurposes": [],
                    "operations": ["invoke"], "targets": [], "results": []}]);
            })
        };
        let before = compile(&example);
        let mut noted = example.clone();
        push(
            &mut noted["recordTypes"]["service"]["fields"],
            json!({"id": "note", "type": "string", "maximumLength": 40,
                "classification": "internal"}),
        );
        let after = compile(&noted);
        let timer = |registry: &CompiledRegistry| {
            registry.entities()["service"].timers["activate"]
                .action_revision
                .clone()
        };
        assert_ne!(timer(&before), timer(&after));
        assert_eq!(
            revisions(&activate(&[("A", &before), ("B", &after)])),
            ["A"]
        );

        let mut unlimited = example;
        unlimited["recordTypes"]["service"]["timers"][0]
            .as_object_mut()
            .expect("a timer")
            .remove("notAfter");
        // The compiler refuses an Action that nobody may invoke, so the timer
        // is taken from the compiled register.
        let without = changed_model(&before, |model| {
            let timers = &mut model["entities"]["service"]["timers"];
            assert!(timers["activate"].is_object());
            *timers = json!({});
        });
        for (name, after) in [("no deadline", compile(&unlimited)), ("no timer", without)] {
            assert!(
                activate(&[("A", &before), ("B", &after)]).is_empty(),
                "{name}"
            );
        }
    }
}

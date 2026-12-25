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
//! timers, and the hooks that act under a principal. A hook without one only
//! informs and is left out, as are the relationships other types declare.
//!
//! An earlier revision stays on the list while every later step continues the
//! Action too. The fields added since then are kept with it, because a field
//! nothing reads today may get a reader in another Record type later.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use tokio_postgres::GenericClient;

use crate::immediate_actions::definition_revision;
use crate::model::{
    CompiledAction, CompiledActionPermission, CompiledEntity, CompiledEventDeliveryInventory,
    CompiledRegistry,
};
use crate::package::VerifiedPredecessorPackage;
use crate::postgres::{ExpectedRegistryIdentity, RuntimeRevoke, SqlIdentifier};
use crate::record_contract::{contract_deliveries, record_contract};
use crate::unread_field::{other_record_type_reads_field, record_type_reads_field, remove_field};

pub const ACTION_CONTINUATIONS_TABLE: &str = "registry_internal.registry_action_continuations";

/// Earlier revisions kept per Action and profile. A call prepared before the
/// oldest one is held, as after any other change.
const MAX_CONTINUATIONS: usize = 32;

/// Fields by Record type.
type AddedFields = BTreeMap<String, BTreeSet<String>>;

/// One earlier register revision, for one Action under one access profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ActionContinuation {
    action_id: String,
    profile_id: String,
    registry_revision: String,
    action_revision: String,
    /// The fields every step since that revision added to the Record types
    /// the Action names.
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

    fn action(&self, id: &str) -> Option<&CompiledAction> {
        self.actions.iter().find(|action| action.id == id)
    }
}

/// One activation: the rules it replaces and the ones it makes active.
struct ActivationStep<'a> {
    /// The register revision BReg served before the step.
    replaced_revision: &'a str,
    /// The register revision BReg serves after it.
    revision: &'a str,
    predecessor: &'a WriteRules<'a>,
    candidate: &'a WriteRules<'a>,
    /// The candidate's Record types without `added`.
    entities: BTreeMap<String, CompiledEntity>,
    /// The fields the candidate adds that change no write.
    added: AddedFields,
    /// The Actions whose revision is the predecessor's without `added`.
    unchanged_actions: BTreeSet<&'a str>,
}

impl<'a> ActivationStep<'a> {
    fn new(
        (replaced_revision, predecessor): (&'a str, &'a WriteRules<'a>),
        (revision, candidate): (&'a str, &'a WriteRules<'a>),
    ) -> Self {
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
                .filter(|field| changes_no_write(candidate.entities, id, field))
                .cloned()
                .collect::<BTreeSet<_>>();
            for field in &fields {
                remove_field(entity, field);
            }
            if !fields.is_empty() {
                added.insert(id.clone(), fields);
            }
        }
        let unchanged_actions = candidate
            .actions
            .iter()
            .filter(|action| {
                predecessor.action(&action.id).is_some_and(|before| {
                    before.definition_revision == definition_revision(action, &entities)
                })
            })
            .map(|action| action.id.as_str())
            .collect();
        Self {
            replaced_revision,
            revision,
            predecessor,
            candidate,
            entities,
            added,
            unchanged_actions,
        }
    }

    /// The revisions the candidate's Actions may continue from, newest first
    /// per Action and profile. `earlier` is the list of the replaced
    /// activation, in the same order.
    fn continuations(&self, earlier: &[ActionContinuation]) -> Vec<ActionContinuation> {
        // Many rows name the same field, and the search for its readers is
        // slow, so each field is asked once.
        let harmless = earlier
            .iter()
            .flat_map(|entry| fields_of(&entry.added_fields))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|(record_type, field)| {
                changes_no_write(self.candidate.entities, record_type, field)
            })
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
                    registry_revision: self.replaced_revision.to_owned(),
                    action_revision: before.definition_revision.clone(),
                    added_fields: AddedFields::new(),
                };
                continuations.extend(
                    std::iter::once(&replaced)
                        .chain(earlier.iter().filter(|entry| {
                            entry.action_id == action.id
                                && entry.profile_id == permission.profile_id
                        }))
                        .filter(|entry| entry.registry_revision != self.revision)
                        .filter(|entry| {
                            fields_of(&entry.added_fields).all(|field| harmless.contains(&field))
                        })
                        .take(MAX_CONTINUATIONS)
                        .map(|entry| {
                            let mut entry = entry.clone();
                            for (record_type, fields) in &added {
                                entry
                                    .added_fields
                                    .entry(record_type.clone())
                                    .or_default()
                                    .extend(fields.iter().cloned());
                            }
                            entry
                        }),
                );
            }
        }
        continuations
    }

    /// The predecessor's Action and the fields this step adds to its Record
    /// types, when a call prepared for it means the same now.
    fn continues(
        &self,
        action: &CompiledAction,
        permission: &CompiledActionPermission,
    ) -> Option<(&'a CompiledAction, AddedFields)> {
        let before = self.predecessor.action(&action.id)?;
        if self.predecessor.timezone != self.candidate.timezone
            || !before.permissions.contains(permission)
            || !self.unchanged_actions.contains(action.id.as_str())
        {
            return None;
        }
        let record_types = action
            .target_uses
            .iter()
            .map(|target| &target.entity_id)
            .chain(action.requires.iter().map(|guard| &guard.entity_id))
            .collect::<BTreeSet<_>>();
        for record_type in &record_types {
            let rules = |entities: &BTreeMap<String, CompiledEntity>,
                         deliveries: &CompiledEventDeliveryInventory| {
                Some(self.record_rules(
                    entities.get(*record_type)?,
                    deliveries,
                    &permission.profile_id,
                ))
            };
            let before = rules(
                self.predecessor.entities,
                &self.predecessor.event_deliveries,
            )?;
            if rules(&self.entities, &self.candidate.event_deliveries)? != before {
                return None;
            }
        }
        let added = self
            .added
            .iter()
            .filter(|(record_type, _)| record_types.contains(record_type))
            .map(|(record_type, fields)| (record_type.clone(), fields.clone()))
            .collect();
        Some((before, added))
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
/// BReg fills it with nothing, and no rule reads it.
fn changes_no_write(
    entities: &BTreeMap<String, CompiledEntity>,
    record_type: &str,
    field: &str,
) -> bool {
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
            ActivationStep::new(
                (&replaced_revision, predecessor),
                (candidate.revision(), &WriteRules::compiled(candidate)),
            )
            .continuations(&earlier)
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
mod tests {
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
    fn project() -> Value {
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
    fn with_field(mut project: Value, id: &str) -> Value {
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

    fn push(list: &mut Value, item: Value) {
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

    fn compile(project: &Value) -> CompiledRegistry {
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
                (before.0, &WriteRules::compiled(before.1)),
                (after.0, &WriteRules::compiled(after.1)),
            )
            .continuations(&list);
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
                changes_no_write(compile(&project).entities(), "site", "note"),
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
            let list =
                ActivationStep::new(("A", &in_zone(timezone)), ("B", &after)).continuations(&[]);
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

// SPDX-License-Identifier: Apache-2.0
//! Resolves a selection against the model it names into the plan a project is
//! rendered from.
//!
//! Every policy of the derivation lives here: how a concept becomes an entity,
//! how a property's range becomes a field type, which classification a
//! property's sensitivity earns, and when an enumeration is carried as a
//! closed vocabulary rather than a bounded code. The renderer only writes what
//! the plan says, and the wizard only asks about what this module can accept,
//! so the three ways of running the command agree by construction.

use std::collections::{BTreeMap, BTreeSet};

use registry_breg::logical_names::{default_api_name, default_sql_name, reserved_logical_name};
use registry_breg::{Diagnostic, RelatedDiagnostic};
use registry_linkml::publicschema::{self, Sensitivity, LANGUAGES};
use registry_linkml::{ClassDef, EnumDef, Model, Range, SlotDef};
use registry_manifest_core::MAX_CODELIST_CONCEPTS;
use registry_platform_config::identity_facts::{valid_purpose, MAXIMUM_NAME_BYTES};
use registry_platform_yaml::{lookalike_local_id_pairs, DisplayText};
use serde_json::{json, Value};

use super::recording_action_id;
use super::selection::{
    DerivationMode, EntitySelection, PropertySelection, RegistrySelection, ReportingSelection,
    Selection, VocabularyMode, VocabularySelection,
};
use crate::diagnostic;

/// An enumeration with more values than this is carried as a bounded code
/// rather than a closed vocabulary, unless the selection says otherwise: a
/// project that lists every language of the world inline is unreadable and
/// changes with every revision of the list.
pub(crate) const INLINE_VOCABULARY_THRESHOLD: usize = 300;

const STRING_MAX_LENGTH: u32 = 255;
const CODE_MAX_LENGTH: u32 = 64;
/// The longest code a closed vocabulary accepts, which is the compiler's bound.
const VOCABULARY_CODE_MAX_LENGTH: u32 = 128;
pub(super) const URI_MAX_LENGTH: u32 = 2048;
pub(super) const JURISDICTION: &str = "jurisdiction";
// One ordinary fixture journey can hold 128 steps: create, get and list
// for each Record type.
pub(super) const FIXTURE_MAX_STEPS_PER_JOURNEY: usize = 128;
pub(super) const ENTITY_JOURNEY_STEPS: usize = 3;
// The Stack journey allows 32 steps. Reserve two creates per Record type
// and six steps for the confinement and final readback checks.
const ISSUED_PERMISSION_MAX_RECORD_TYPES: usize = (32 - 6) / 2;
pub(super) const IDENTIFIER_MAX_LENGTH: u32 = 64;
const LIST_MAX_ITEMS: u32 = 50;
const LIST_MAX_BYTES: u32 = 4096;
const OBJECT_MAX_BYTES: u32 = 16384;
const GEOMETRY_MAX_BYTES: u32 = 65536;
const TEMPORAL_MAX_LENGTH: u32 = 64;
/// A calendar date, as the compiler's own date type accepts it.
const DATE_PATTERN: &str = r"^\d{4}-\d{2}-\d{2}$";
/// A date and time with an offset, as the compiler's timestamp type accepts
/// it.
const TIMESTAMP_PATTERN: &str =
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$";
/// A time of day, with an optional offset.
const TIME_PATTERN: &str = r"^\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})?$";
const DECIMAL_PRECISION: u8 = 18;
const DECIMAL_SCALE: u8 = 6;

/// Text in one or more of the model's languages, keyed by language.
pub(crate) type Text = BTreeMap<String, String>;

/// A classification the project can assign, ordered from least to most
/// protected.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Classification {
    Public,
    Internal,
    Restricted,
}

struct SourcedId {
    value: String,
    path: String,
}

fn lookalike_id_refusal(code: &str, kind: &str, values: &[SourcedId]) -> Option<Diagnostic> {
    let (first, second) = lookalike_local_id_pairs(values.iter().map(|value| value.value.as_str()))
        .into_iter()
        .next()?;
    let first = &values[first];
    let second = &values[second];
    let mut refusal = diagnostic(
        code,
        &second.path,
        &format!(
            "{kind} identifiers `{}` and `{}` differ only by `-` versus `_`; rename one of them",
            first.value, second.value
        ),
    );
    refusal.related.push(RelatedDiagnostic {
        path: first.path.clone(),
        message: "the first identifier is defined here".to_owned(),
    });
    Some(refusal)
}

impl Classification {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "public" => Some(Self::Public),
            "internal" => Some(Self::Internal),
            "restricted" => Some(Self::Restricted),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Restricted => "restricted",
        }
    }
}

/// Facts about the model a project is derived from, carried into the
/// project's attribution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ModelFacts {
    pub display_name: &'static str,
    pub version: String,
    /// The embedded snapshot's commit or the SHA-256 of the exact local input.
    pub revision: String,
    /// Only the embedded snapshot carries a reviewed upstream attribution.
    /// Local files use their digest and retain their own licence separately.
    pub attribution: Option<Attribution>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Attribution {
    pub repository: String,
    pub license: String,
    pub license_url: String,
}

/// Everything the renderer writes, resolved and validated.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Plan {
    pub registry_id: String,
    pub registry_title: String,
    pub model: ModelFacts,
    pub entities: Vec<PlannedEntity>,
    pub reporting: Option<PlannedReporting>,
    pub issued_permissions: bool,
    /// The closed vocabularies at least one field draws from, in identifier
    /// order.
    pub vocabularies: Vec<PlannedVocabulary>,
    /// The highest classification any entity or field carries, which is what
    /// the Registry Manifest projection must be allowed to describe.
    pub classification_ceiling: Classification,
    /// The concepts of the model that were not selected and would connect
    /// the selected ones, for the README to name beside an entity nothing
    /// links.
    pub connectors: Vec<Connector>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannedReporting {
    pub purpose: String,
    pub records: Vec<PlannedReportingRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannedReportingRecord {
    pub record_type: String,
    pub route: String,
    pub readable_fields: Vec<String>,
    pub filterable_identifier: Option<String>,
}

impl Plan {
    pub(super) fn creation_order(&self) -> Vec<&PlannedEntity> {
        creation_order(&self.entities).expect("the resolved plan can seed every required reference")
    }

    /// The entities no reference field connects to another entity, in plan
    /// order. Empty when the plan has one entity, since there is nothing to
    /// link it to.
    pub(crate) fn unlinked_entities(&self) -> Vec<&str> {
        if self.entities.len() < 2 {
            return Vec::new();
        }
        let targeted: BTreeSet<&str> = self
            .entities
            .iter()
            .flat_map(|entity| {
                entity
                    .fields
                    .iter()
                    .filter_map(move |field| outward_target(entity, field))
            })
            .collect();
        self.entities
            .iter()
            .filter(|entity| {
                !targeted.contains(entity.id.as_str())
                    && !entity
                        .fields
                        .iter()
                        .any(|field| outward_target(entity, field).is_some())
            })
            .map(|entity| entity.id.as_str())
            .collect()
    }
}

/// The entity a reference field points at, unless it points back at the
/// entity carrying it. A self-reference joins two records of one entity, so
/// it neither links that entity to another nor makes another reachable.
fn outward_target<'a>(entity: &'a PlannedEntity, field: &'a PlannedField) -> Option<&'a str> {
    match &field.kind {
        FieldKind::Reference { target } if target != &entity.id => Some(target.as_str()),
        _ => None,
    }
}

/// A concept that was not selected and refers, through single-valued
/// properties, to two of the selected concepts, so that selecting it too
/// would connect them: a membership between a person and a group, say. When
/// one concept is selected, two references to it connect two of its records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Connector {
    pub concept: String,
    /// The referring properties, in name order.
    pub links: Vec<ConnectorLink>,
}

impl Connector {
    /// True when every reference fits exactly one selected concept, so the
    /// links need no further answer.
    pub(crate) fn settled(&self) -> bool {
        self.links.iter().all(|link| link.fits.len() == 1)
    }
}

/// One reference a connector carries, and the selected concepts it fits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectorLink {
    pub property: String,
    /// In selection order, each concept once.
    pub fits: Vec<String>,
}

/// The connectors of `concepts` among the concepts not in it: the settled
/// ones first, then by name.
pub(crate) fn connectors(model: &Model, concepts: &[String]) -> Result<Vec<Connector>, Diagnostic> {
    let selected: BTreeSet<&str> = concepts.iter().map(String::as_str).collect();
    let mut found = Vec::new();
    for class in model.classes.values() {
        if class.is_abstract || concepts.contains(&class.name) {
            continue;
        }
        let slots = model
            .induced_slots(&class.name)
            .map_err(|error| model_error("model", &error))?;
        let mut links = Vec::new();
        for slot in slots {
            let Range::Class(range) = &slot.range else {
                continue;
            };
            if slot.multivalued {
                continue;
            }
            let mut fits: Vec<String> = Vec::new();
            for concept in concepts {
                if fits_range(model, concept, range) && !fits.contains(concept) {
                    fits.push(concept.clone());
                }
            }
            if !fits.is_empty() {
                links.push(ConnectorLink {
                    property: slot.name.clone(),
                    fits,
                });
            }
        }
        // Counting references is not enough: two references that fit the
        // same one concept leave the others as far apart as before.
        let reached: BTreeSet<&str> = links
            .iter()
            .flat_map(|link| link.fits.iter().map(String::as_str))
            .collect();
        if links.len() < 2 || reached.len() < selected.len().min(2) {
            continue;
        }
        links.sort_by(|left, right| left.property.cmp(&right.property));
        found.push(Connector {
            concept: class.name.clone(),
            links,
        });
    }
    found.sort_by(|left, right| {
        (!left.settled(), &left.concept).cmp(&(!right.settled(), &right.concept))
    });
    Ok(found)
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PlannedEntity {
    pub id: String,
    pub route: String,
    pub concept: String,
    pub concept_uri: String,
    pub title: Text,
    pub description: Text,
    pub classification: Classification,
    /// The required, unique identifying field added by the derivation. The
    /// caller supplies its value.
    pub identifier: PlannedField,
    pub fields: Vec<PlannedField>,
}

impl PlannedEntity {
    /// The identifier first, then the selected properties in selection order.
    pub(crate) fn all_fields(&self) -> impl Iterator<Item = &PlannedField> {
        std::iter::once(&self.identifier).chain(self.fields.iter())
    }

    pub(super) fn reporting_fields(&self) -> impl Iterator<Item = &PlannedField> {
        self.all_fields().filter(|field| {
            self.classification != Classification::Restricted
                && field.classification != Classification::Restricted
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PlannedField {
    pub id: String,
    /// The property's name in the model, or the identifier's own name.
    pub property: String,
    pub concept_uri: Option<String>,
    pub title: Text,
    pub description: Text,
    pub classification: Classification,
    pub required: bool,
    pub kind: FieldKind,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum FieldKind {
    Boolean,
    String { min_length: u32, max_length: u32 },
    Uri,
    Int64,
    Decimal { precision: u8, scale: u8 },
    Date,
    Timestamp,
    VocabularyCode { vocabulary: String },
    Reference { target: String },
    Structured { max_bytes: u32, schema: Value },
}

impl FieldKind {
    /// True for the field types a listing may be filtered by in the generated
    /// grants.
    pub(crate) fn filterable(&self) -> bool {
        matches!(
            self,
            Self::VocabularyCode { .. } | Self::Reference { .. } | Self::String { .. }
        )
    }

    /// True for the field types the Registry Manifest describes with concept
    /// metadata; a reference carries relationship metadata instead, and a
    /// structured value is not representable there at all.
    pub(crate) fn manifest_scalar(&self) -> bool {
        !matches!(self, Self::Reference { .. } | Self::Structured { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannedVocabulary {
    pub id: String,
    pub r#enum: String,
    pub scheme_iri: String,
    pub values: Vec<PlannedCode>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannedCode {
    pub code: String,
    pub iri: Option<String>,
    pub label: Text,
}

/// Resolves `selection` against `model`.
///
/// Every refusal names the JSON pointer into the selection file it concerns,
/// so a reader editing the file finds the line, and the wizard can turn the
/// same sentence into a prompt. No refusal repeats a value the selection
/// wrote unless it is an identifier the grammar already accepted; names the
/// embedded model defines may appear.
pub(crate) fn resolve(selection: &Selection, model: &Model) -> Result<Plan, Diagnostic> {
    let facts = model_facts(model)?;
    if let Some(version) = &selection.model_version {
        if version != &facts.version {
            return Err(diagnostic(
                "init.selection.model-version",
                "/modelVersion",
                &format!(
                    "the selection was written against another {} version, and this bregctl embeds {} {}",
                    facts.display_name, facts.display_name, facts.version
                ),
            ));
        }
    }
    if let Some(revision) = &selection.model_revision {
        if revision != &facts.revision {
            return Err(diagnostic(
                "init.selection.model-revision",
                "/modelRevision",
                &format!(
                    "the selection was written against another {} revision, and this bregctl embeds revision {}",
                    facts.display_name, facts.revision
                ),
            ));
        }
    }
    derive(
        model,
        facts,
        &selection.registry,
        &selection.entities,
        &selection.vocabularies,
        selection.reporting.as_ref(),
        selection.mode == Some(DerivationMode::IssuedPermission),
    )
}

pub(super) fn derive(
    model: &Model,
    facts: ModelFacts,
    registry: &RegistrySelection,
    records: &[EntitySelection],
    vocabularies: &[VocabularySelection],
    reporting: Option<&ReportingSelection>,
    issued_permissions: bool,
) -> Result<Plan, Diagnostic> {
    if let Some(message) = registry_identifier_refusal(&registry.id) {
        return Err(diagnostic(
            "init.selection.identifier",
            "/registry/id",
            &message,
        ));
    }
    if registry.title.trim().is_empty() || DisplayText::new(registry.title.as_str()).is_err() {
        return Err(diagnostic(
            "init.selection.registry-title",
            "/registry/title",
            "the registry title must be non-empty display text",
        ));
    }
    if records.is_empty() {
        return Err(diagnostic(
            "init.selection.record-types",
            "/recordTypes",
            "a selection names at least one concept",
        ));
    }
    if issued_permissions {
        if reporting.is_some() {
            return Err(diagnostic(
                "init.selection.issued-permission-reporting",
                "/reporting",
                "issued-permission projects use a jurisdiction-bound reader. Omit whole-collection reporting.",
            ));
        }
        if records.len() > ISSUED_PERMISSION_MAX_RECORD_TYPES {
            return Err(diagnostic(
                "init.selection.issued-permission-size",
                "/recordTypes",
                "select at most 13 Record types so the generated proof fits one Stack journey",
            ));
        }
    }

    let mut index = Vec::new();
    let mut ids = BTreeSet::new();
    let mut sourced_ids = Vec::new();
    let mut routes = BTreeSet::new();
    for (position, entity) in records.iter().enumerate() {
        let path = entity_pointer(position);
        let class = model.classes.get(&entity.concept).ok_or_else(|| {
            diagnostic(
                "init.selection.concept-unknown",
                &format!("{path}/concept"),
                &format!(
                    "the concept is not one of {} {}; list valid concepts offline with bregctl project concepts --from publicschema, then name one the model defines",
                    facts.display_name, facts.version
                ),
            )
        })?;
        if class.is_abstract {
            let concrete = model
                .concrete_descendants(&class.name)
                .map_err(|error| model_error(&path, &error))?;
            return Err(diagnostic(
                "init.selection.concept-abstract",
                &format!("{path}/concept"),
                &format!(
                    "the concept is abstract; select one of its concrete concepts instead: {}",
                    names(concrete.iter().map(|class| class.name.as_str()))
                ),
            ));
        }
        let id = entity.id.clone().unwrap_or_else(|| kebab_case(&class.name));
        validate_identifier(&id, &format!("{path}/id"), "an entity identifier")?;
        if !ids.insert(id.clone()) {
            return Err(diagnostic(
                "init.selection.record-type-duplicate",
                &format!("{path}/id"),
                &format!(
                    "an earlier entity already has the identifier `{id}`; set `id` to tell them apart"
                ),
            ));
        }
        sourced_ids.push(SourcedId {
            value: id.clone(),
            path: entity
                .id
                .as_ref()
                .map_or_else(|| path.clone(), |_| format!("{path}/id")),
        });
        let route = entity.route.clone().unwrap_or_else(|| pluralize(&id));
        validate_identifier(&route, &format!("{path}/route"), "a route")?;
        if !routes.insert(route.clone()) {
            return Err(diagnostic(
                "init.selection.route-duplicate",
                &format!("{path}/route"),
                &format!(
                    "an earlier entity already has the route `{route}`; set `route` to tell them apart"
                ),
            ));
        }
        index.push(EntityIndex {
            id,
            route,
            class: class.name.clone(),
        });
    }
    if let Some(refusal) = lookalike_id_refusal(
        "init.selection.record-type-id-collision",
        "record type",
        &sourced_ids,
    ) {
        return Err(refusal);
    }
    if issued_permissions {
        let mut action_names = BTreeMap::<String, &SourcedId>::new();
        for id in &sourced_ids {
            let name = default_api_name(&recording_action_id(&id.value));
            if reserved_logical_name(&name) {
                return Err(diagnostic(
                    "init.selection.issued-permission-action-name",
                    &id.path,
                    &format!(
                        "this Record type would generate the reserved recording Action API name `{name}`. Choose another Record type ID."
                    ),
                ));
            }
            if let Some(first) = action_names.insert(name.clone(), id) {
                let mut refusal = diagnostic(
                    "init.selection.issued-permission-action-name",
                    &id.path,
                    &format!(
                        "both Record types would generate the recording Action API name `{name}`; rename one of their IDs"
                    ),
                );
                refusal.related.push(RelatedDiagnostic {
                    path: first.path.clone(),
                    message: "the first Record type is defined here".to_owned(),
                });
                return Err(refusal);
            }
        }
    }

    let mut vocabulary_modes = BTreeMap::new();
    let mut vocabulary_pointers = BTreeMap::new();
    for (position, vocabulary) in vocabularies.iter().enumerate() {
        let path = format!("/vocabularies/{position}");
        if !model.enums.contains_key(&vocabulary.r#enum) {
            return Err(diagnostic(
                "init.selection.vocabulary-unknown",
                &format!("{path}/enum"),
                &format!(
                    "the enumeration is not one of {} {}; name an enumeration the model defines",
                    facts.display_name, facts.version
                ),
            ));
        }
        if vocabulary_modes
            .insert(vocabulary.r#enum.clone(), vocabulary.mode)
            .is_some()
        {
            return Err(diagnostic(
                "init.selection.vocabulary-duplicate",
                &format!("{path}/enum"),
                "an earlier entry already lists this enumeration; remove one of them",
            ));
        }
        vocabulary_pointers.insert(vocabulary.r#enum.clone(), path);
    }

    let mut entities = Vec::new();
    let mut enums = EnumUse::default();
    for (position, (entity, entry)) in records.iter().zip(&index).enumerate() {
        let path = entity_pointer(position);
        let mut planned = resolve_entity(
            &path,
            entity,
            entry,
            model,
            &index,
            &vocabulary_modes,
            &mut enums,
        )?;
        if issued_permissions {
            add_jurisdiction(&mut planned, &path)?;
        }
        entities.push(planned);
    }
    validate_required_reference_journeys(&entities, issued_permissions)?;
    for (name, mode) in &vocabulary_modes {
        let path = &vocabulary_pointers[name];
        if !enums.drawn.contains(name) {
            return Err(diagnostic(
                "init.selection.vocabulary-unused",
                path,
                "no selected property draws from this enumeration; remove the entry",
            ));
        }
        let values = model.enums[name].values.len();
        if *mode == VocabularyMode::Inline && values > MAX_CODELIST_CONCEPTS {
            return Err(diagnostic(
                "init.selection.vocabulary-size",
                path,
                &format!(
                    "the enumeration has {values} values, and a project carries at most \
                     {MAX_CODELIST_CONCEPTS} of them; drop the `inline` override to carry the \
                     code without listing the values"
                ),
            ));
        }
    }

    let mut vocabularies = Vec::new();
    for name in &enums.inline {
        let path = vocabulary_pointers
            .get(name)
            .map_or("/recordTypes", String::as_str);
        vocabularies.push(resolve_vocabulary(path, &model.enums[name])?);
    }
    vocabularies.sort_by(|left, right| left.id.cmp(&right.id));
    let mut seen = BTreeSet::new();
    for vocabulary in &vocabularies {
        if !seen.insert(vocabulary.id.as_str()) {
            return Err(diagnostic(
                "init.selection.vocabulary-collision",
                "/recordTypes",
                &format!(
                    "two enumerations derive the same vocabulary identifier `{}`",
                    vocabulary.id
                ),
            ));
        }
    }

    let classification_ceiling = entities
        .iter()
        .flat_map(|entity| {
            std::iter::once(entity.classification)
                .chain(entity.all_fields().map(|field| field.classification))
        })
        .max()
        .unwrap_or(Classification::Internal);

    let concepts: Vec<String> = records
        .iter()
        .map(|entity| entity.concept.clone())
        .collect();
    let connectors = connectors(model, &concepts)?;
    let reporting = reporting
        .map(|reporting| resolve_reporting(reporting, &entities))
        .transpose()?;

    Ok(Plan {
        registry_id: registry.id.clone(),
        registry_title: registry.title.trim().to_owned(),
        model: facts,
        entities,
        reporting,
        issued_permissions,
        vocabularies,
        classification_ceiling,
        connectors,
    })
}

fn add_jurisdiction(entity: &mut PlannedEntity, path: &str) -> Result<(), Diagnostic> {
    let claims_name = |field: &PlannedField| {
        default_api_name(&field.id) == JURISDICTION || default_sql_name(&field.id) == JURISDICTION
    };
    let conflict = if claims_name(&entity.identifier) {
        Some("identifierField")
    } else if entity.fields.iter().any(claims_name) {
        Some("properties")
    } else {
        None
    };
    if let Some(conflict) = conflict {
        return Err(diagnostic(
            "init.selection.issued-permission-field",
            &format!("{path}/{conflict}"),
            "issued-permission mode adds its own jurisdiction field for the verified claim. Choose a different identifying field or omit the conflicting property.",
        ));
    }
    entity.fields.push(PlannedField {
        id: JURISDICTION.to_owned(),
        property: JURISDICTION.to_owned(),
        concept_uri: None,
        title: Text::new(),
        description: Text::new(),
        classification: entity.classification,
        required: true,
        kind: FieldKind::String {
            min_length: 1,
            max_length: 64,
        },
    });
    Ok(())
}

/// Prefer to place all reference targets first. Optional references can be
/// omitted when breaking a cycle, but every required reference needs a
/// previously captured Record.
fn creation_order(entities: &[PlannedEntity]) -> Option<Vec<&PlannedEntity>> {
    let mut placed = BTreeSet::new();
    let mut waiting: Vec<_> = entities.iter().collect();
    let mut ordered = Vec::new();
    while !waiting.is_empty() {
        let ready = |entity: &&PlannedEntity, required_only| {
            entity.fields.iter().all(|field| match &field.kind {
                FieldKind::Reference { target } => {
                    placed.contains(target.as_str())
                        || (!field.required && (required_only || target == &entity.id))
                }
                _ => true,
            })
        };
        let position = waiting
            .iter()
            .position(|entity| ready(entity, false))
            .or_else(|| waiting.iter().position(|entity| ready(entity, true)))?;
        let entity = waiting.remove(position);
        placed.insert(entity.id.as_str());
        ordered.push(entity);
    }
    Some(ordered)
}

fn validate_required_reference_journeys(
    entities: &[PlannedEntity],
    issued_permissions: bool,
) -> Result<(), Diagnostic> {
    let ordered = creation_order(entities).ok_or_else(|| {
        diagnostic(
            "init.selection.required-reference-cycle",
            "/recordTypes",
            "the generated journeys cannot create the first Record in a required reference cycle. Make one reference optional.",
        )
    })?;
    if !issued_permissions {
        // The ordinary native fixture splits long selections across journeys,
        // and a capture belongs to the journey that created it.
        for chunk in ordered.chunks(FIXTURE_MAX_STEPS_PER_JOURNEY / ENTITY_JOURNEY_STEPS) {
            if chunk.iter().any(|entity| {
                entity.fields.iter().any(|field| {
                    field.required
                        && matches!(&field.kind, FieldKind::Reference { target }
                            if !chunk.iter().any(|candidate| candidate.id == *target))
                })
            }) {
                return Err(diagnostic(
                    "init.selection.required-reference-journey",
                    "/recordTypes",
                    "a required reference crosses generated native journeys. Reduce the selection or author the required dependency in the native project.",
                ));
            }
        }
    }
    Ok(())
}

fn resolve_reporting(
    reporting: &ReportingSelection,
    entities: &[PlannedEntity],
) -> Result<PlannedReporting, Diagnostic> {
    let refusal = |path: &str, message: &str| diagnostic("init.selection.reporting", path, message);
    if !valid_purpose(&reporting.purpose) {
        return Err(refusal(
            "/reporting/purpose",
            &format!("write a reporting purpose of 1 to {MAXIMUM_NAME_BYTES} printable ASCII characters without spaces"),
        ));
    }
    if reporting.records.is_empty() {
        return Err(refusal(
            "/reporting/records",
            "name at least one reporting Record type",
        ));
    }
    let mut record_types = BTreeSet::new();
    let mut records = Vec::new();
    for (index, grant) in reporting.records.iter().enumerate() {
        let path = format!("/reporting/records/{index}");
        let record_type_path = format!("{path}/recordType");
        let entity = entities
            .iter()
            .find(|entity| entity.id == grant.record_type)
            .ok_or_else(|| refusal(&record_type_path, "name a generated Record type by its id"))?;
        if entity.classification == Classification::Restricted {
            return Err(refusal(
                &record_type_path,
                "choose a public or internal Record type for whole-collection reporting",
            ));
        }
        if !record_types.insert(entity.id.as_str()) {
            return Err(refusal(
                &record_type_path,
                "list each reporting Record type once",
            ));
        }
        if grant.readable_fields.is_empty() {
            return Err(refusal(
                &format!("{path}/readableFields"),
                "name at least one readable field",
            ));
        }
        let eligible: BTreeSet<&str> = entity
            .reporting_fields()
            .map(|field| field.id.as_str())
            .collect();
        for (index, field) in grant.readable_fields.iter().enumerate() {
            let field_path = format!("{path}/readableFields/{index}");
            if !eligible.contains(field.as_str()) {
                return Err(refusal(
                    &field_path,
                    "name a generated public or internal field on this Record type",
                ));
            }
        }
        records.push(PlannedReportingRecord {
            record_type: entity.id.clone(),
            route: entity.route.clone(),
            readable_fields: grant.readable_fields.clone().into_vec(),
            filterable_identifier: grant
                .readable_fields
                .contains(&entity.identifier.id)
                .then(|| entity.identifier.id.clone()),
        });
    }
    Ok(PlannedReporting {
        purpose: reporting.purpose.clone(),
        records,
    })
}

/// The enumerations the selected properties draw from, by model name: every
/// one, and the ones carried as a closed vocabulary in the project.
#[derive(Default)]
struct EnumUse {
    drawn: BTreeSet<String>,
    inline: BTreeSet<String>,
}

/// The concept of every selected entity, which is what a reference resolves
/// against.
#[derive(Clone, Debug)]
struct EntityIndex {
    id: String,
    route: String,
    class: String,
}

/// The JSON pointer to the selected entity at `position`.
fn entity_pointer(position: usize) -> String {
    format!("/recordTypes/{position}")
}

fn resolve_entity(
    path: &str,
    entity: &EntitySelection,
    entry: &EntityIndex,
    model: &Model,
    index: &[EntityIndex],
    vocabulary_modes: &BTreeMap<String, VocabularyMode>,
    enums: &mut EnumUse,
) -> Result<PlannedEntity, Diagnostic> {
    let class = &model.classes[&entry.class];
    let classification = match &entity.classification {
        None => Classification::Internal,
        Some(value) => Classification::parse(value).ok_or_else(|| {
            diagnostic(
                "init.selection.classification",
                &format!("{path}/classification"),
                "the classification is not one of public, internal, restricted",
            )
        })?,
    };
    let identifier_id = entity
        .identifier_field
        .clone()
        .unwrap_or_else(|| format!("{}-code", entry.id));
    validate_identifier(
        &identifier_id,
        &format!("{path}/identifierField"),
        "a field identifier",
    )?;
    if reserved_field_id(&identifier_id) {
        return Err(diagnostic(
            "init.selection.field-reserved",
            &format!("{path}/identifierField"),
            &format!(
                "`{identifier_id}` is a name the compiler keeps for a system column of every \
                 record; name the identifying field something else"
            ),
        ));
    }
    let identifier = PlannedField {
        id: identifier_id.clone(),
        property: "identifier".to_owned(),
        concept_uri: model.slots.get("identifier").map(|slot| slot.uri.clone()),
        title: Text::from([("en".to_owned(), "Identifier".to_owned())]),
        description: Text::from([(
            "en".to_owned(),
            "The code that identifies a record in this registry; supplied by the caller when the record is created, unique within the entity.".to_owned(),
        )]),
        classification,
        required: true,
        kind: FieldKind::String {
            min_length: 1,
            max_length: IDENTIFIER_MAX_LENGTH,
        },
    };

    let offered = model
        .induced_slots(&class.name)
        .map_err(|error| model_error(path, &error))?;
    let mut fields = Vec::new();
    let mut field_ids = BTreeSet::from([identifier_id.clone()]);
    let mut sourced_field_ids = vec![SourcedId {
        value: identifier_id.clone(),
        path: entity
            .identifier_field
            .as_ref()
            .map_or_else(|| path.to_owned(), |_| format!("{path}/identifierField")),
    }];
    let mut api_names = BTreeSet::from([default_api_name(&identifier_id)]);
    let mut sql_names = BTreeSet::from([default_sql_name(&identifier_id)]);
    let mut derived_name_collision = None;
    let mut properties = BTreeSet::new();
    for (position, property) in entity.properties.iter().enumerate() {
        let property_path = format!("{path}/properties/{position}");
        if !properties.insert(property.name.as_str()) {
            return Err(diagnostic(
                "init.selection.property-duplicate",
                &property_path,
                "an earlier entry already selects this property; remove one of them",
            ));
        }
        let slot = offered
            .iter()
            .copied()
            .find(|slot| slot.name == property.name)
            .ok_or_else(|| {
                diagnostic(
                    "init.selection.property-unknown",
                    &property_path,
                    &format!(
                        "the property is not one `{}` carries; it carries: {}",
                        class.name,
                        names(offered.iter().map(|slot| slot.name.as_str()))
                    ),
                )
            })?;
        if property.representation.is_some()
            && (property.target.is_some()
                || slot.multivalued
                || !matches!(&slot.range, Range::Class(range)
                    if fits_range(model, range, "Organization") || fits_range(model, range, "Location")))
        {
            return Err(diagnostic(
                "init.selection.property-representation",
                &format!("{property_path}/representation"),
                "write representation: uri only for a single Organization or Location property without a local target",
            ));
        }
        if property.target.is_some()
            && !matches!(&slot.range, Range::Class(_))
            && !matches!(&slot.range, Range::Type(name) if name == "uri" && !slot.multivalued)
        {
            return Err(diagnostic(
                "init.selection.property-target",
                &property_path,
                "target requires a class-valued property or a single URI property",
            ));
        }
        let ResolvedKind {
            kind,
            classification: floor,
        } = field_kind(model, slot, property, index, vocabulary_modes).map_err(|reason| {
            diagnostic(
                "init.selection.property-unsupported",
                &property_path,
                &format!("the property cannot become a field: {reason}"),
            )
        })?;
        if let Range::Enum(name) = &slot.range {
            enums.drawn.insert(name.clone());
            if matches!(kind, FieldKind::VocabularyCode { .. }) {
                enums.inline.insert(name.clone());
            }
        }
        let id = field_id(&slot.name);
        if !field_ids.insert(id.clone()) {
            return Err(diagnostic(
                "init.selection.field-duplicate",
                &property_path,
                &format!("two fields of this entity would share the identifier `{id}`"),
            ));
        }
        sourced_field_ids.push(SourcedId {
            value: id.clone(),
            path: property_path.clone(),
        });
        // The compiler derives an API name and a SQL name from every field
        // identifier and holds each to be unique within the entity, so two
        // identifiers that differ only in their separators collide there.
        let api_name = default_api_name(&id);
        let api_name_is_unique = api_names.insert(api_name.clone());
        let sql_name_is_unique = sql_names.insert(default_sql_name(&id));
        if (!api_name_is_unique || !sql_name_is_unique) && derived_name_collision.is_none() {
            derived_name_collision = Some(diagnostic(
                "init.selection.field-name-collision",
                &property_path,
                &format!(
                    "two fields of this entity would derive the same API name `{api_name}` from \
                     their identifiers"
                ),
            ));
        }
        let classification = slot_classification(model, class, slot)
            .map_err(|error| convention_error(&property_path, &error))?
            .max(floor)
            .max(classification);
        fields.push(PlannedField {
            id,
            property: slot.name.clone(),
            concept_uri: Some(slot.uri.clone()),
            title: labels(slot),
            description: descriptions(slot.description.as_deref(), &slot.annotations),
            classification,
            required: property.required,
            kind,
        });
    }
    if let Some(refusal) = lookalike_id_refusal(
        "init.selection.field-name-collision",
        "field",
        &sourced_field_ids,
    ) {
        return Err(refusal);
    }
    if let Some(refusal) = derived_name_collision {
        return Err(refusal);
    }

    let mut title = labels(class);
    if title.is_empty() {
        title.insert("en".to_owned(), class.name.clone());
    }
    Ok(PlannedEntity {
        id: entry.id.clone(),
        route: entry.route.clone(),
        concept: class.name.clone(),
        concept_uri: class.uri.clone(),
        title,
        description: descriptions(class.description.as_deref(), &class.annotations),
        classification,
        identifier,
        fields,
    })
}

/// The field type a property becomes, or the sentence saying why it cannot.
///
/// The sentence is the whole of the wizard's explanation too, so it says what
/// to do instead rather than only what was refused.
fn field_kind(
    model: &Model,
    slot: &SlotDef,
    property: &PropertySelection,
    index: &[EntityIndex],
    vocabulary_modes: &BTreeMap<String, VocabularyMode>,
) -> Result<ResolvedKind, String> {
    if property.representation.is_some() {
        return Ok(ResolvedKind::with_property_sensitivity(FieldKind::Uri));
    }
    let kind = match &slot.range {
        Range::Type(name) => {
            if let Some(target) = &property.target {
                return index
                    .iter()
                    .find(|entry| &entry.id == target)
                    .map(|entry| {
                        ResolvedKind::with_property_sensitivity(FieldKind::Reference {
                            target: entry.id.clone(),
                        })
                    })
                    .ok_or_else(|| "target must name a selected Record type by its id".to_owned());
            }
            if let Some(bespoke) = publicschema::bespoke_type(slot) {
                return bespoke_kind(bespoke, slot.multivalued)
                    .map(ResolvedKind::with_property_sensitivity);
            }
            let scalar = scalar_kind(name)?;
            if slot.multivalued {
                list_of(scalar_schema(name)?, LIST_MAX_BYTES)
            } else {
                scalar
            }
        }
        Range::Enum(name) => {
            let definition = &model.enums[name];
            let inline = match vocabulary_modes.get(name) {
                Some(VocabularyMode::Inline) => true,
                Some(VocabularyMode::Code) => false,
                None => definition.values.len() <= INLINE_VOCABULARY_THRESHOLD,
            };
            if slot.multivalued {
                list_of(enum_schema(definition, inline), LIST_MAX_BYTES)
            } else if inline {
                FieldKind::VocabularyCode {
                    vocabulary: kebab_case(name),
                }
            } else {
                FieldKind::String {
                    min_length: 0,
                    max_length: code_max_length(definition),
                }
            }
        }
        Range::Class(name) => {
            let candidates: Vec<&EntityIndex> = index
                .iter()
                .filter(|entry| fits_range(model, &entry.class, name))
                .collect();
            if slot.multivalued {
                let class = &model.classes[name];
                if !publicschema::inline_only(class) {
                    return Err(format!(
                        "it holds many `{name}` values; model that relationship as its own entity carrying a reference back to this one"
                    ));
                }
                if property.target.is_some() || !candidates.is_empty() {
                    return Err(format!(
                        "`{name}` is an inline-only value, but this selection names a record target for it; remove `target` and leave its concept unselected to carry the values inline"
                    ));
                }
                let object = value_object_schema(model, class)?;
                return Ok(ResolvedKind {
                    kind: list_of(object.schema, OBJECT_MAX_BYTES),
                    classification: object.classification,
                });
            }
            if let Some(target) = &property.target {
                return candidates
                    .iter()
                    .find(|entry| &entry.id == target)
                    .map(|entry| {
                        ResolvedKind::with_property_sensitivity(FieldKind::Reference {
                            target: entry.id.clone(),
                        })
                    })
                    .ok_or_else(|| {
                        if candidates.is_empty() {
                            format!(
                                "`target` does not name a selected entity whose concept is `{name}` or one of its kinds; select one first"
                            )
                        } else {
                            format!(
                                "`target` does not name a selected entity whose concept is `{name}` or one of its kinds; name one of: {}",
                                names(candidates.iter().map(|entry| entry.id.as_str()))
                            )
                        }
                    });
            }
            match candidates.as_slice() {
                [] => {
                    // The concept is carried inline, so the field holds every
                    // scalar property of it, including the ones the model
                    // protects, and is classified for the most protected.
                    let class = &model.classes[name];
                    return object_schema(model, class)
                        .map(|object| ResolvedKind {
                            kind: FieldKind::Structured {
                                max_bytes: OBJECT_MAX_BYTES,
                                schema: object.schema,
                            },
                            classification: object.classification,
                        })
                        .ok_or_else(|| {
                            format!(
                                "it refers to `{name}`, which is not selected and has no property that can be carried inline; select `{name}` as an entity to make this a reference"
                            )
                        });
                }
                [only] => FieldKind::Reference {
                    target: only.id.clone(),
                },
                several => {
                    return Err(format!(
                        "more than one selected entity fits `{name}`; name one with `target`: {}",
                        names(several.iter().map(|entry| entry.id.as_str()))
                    ));
                }
            }
        }
    };
    Ok(ResolvedKind::with_property_sensitivity(kind))
}

/// A field type together with the lowest classification the field may carry
/// on account of what it holds, which the property's own annotation may only
/// raise.
struct ResolvedKind {
    kind: FieldKind,
    classification: Classification,
}

impl ResolvedKind {
    /// A field whose classification is left to its own annotation.
    fn with_property_sensitivity(kind: FieldKind) -> Self {
        Self {
            kind,
            classification: Classification::Public,
        }
    }
}

/// True when a selected concept fits a property whose range is `range`: the
/// concept itself, or one of its kinds. A concept may refer to itself (a
/// location within a location), so the owning concept is a candidate like any
/// other.
pub(crate) fn fits_range(model: &Model, concept: &str, range: &str) -> bool {
    concept == range || model.is_subclass_of(concept, range).unwrap_or(false)
}

/// Whether a property can become a field of a project that selects
/// `concepts`, or the sentence saying why it cannot.
///
/// This is [`field_kind`] asked one property at a time, so the wizard offers
/// exactly what the resolver accepts. A reference that fits several selected
/// concepts is a question rather than a refusal: the answer becomes the
/// property's `target`.
pub(crate) fn property_support(
    model: &Model,
    slot: &SlotDef,
    concepts: &[String],
) -> Result<(), String> {
    let index: Vec<EntityIndex> = concepts
        .iter()
        .map(|concept| {
            let id = kebab_case(concept);
            EntityIndex {
                route: pluralize(&id),
                id,
                class: concept.clone(),
            }
        })
        .collect();
    if let Range::Class(range) = &slot.range {
        if !slot.multivalued
            && index
                .iter()
                .filter(|entry| fits_range(model, &entry.class, range))
                .count()
                > 1
        {
            return Ok(());
        }
    }
    let property = PropertySelection {
        name: slot.name.clone(),
        target: None,
        required: false,
        representation: None,
    };
    field_kind(model, slot, &property, &index, &BTreeMap::new()).map(|_| ())
}

fn bespoke_kind(bespoke: &str, multivalued: bool) -> Result<FieldKind, String> {
    match bespoke {
        "geojson_geometry" if !multivalued => Ok(FieldKind::Structured {
            max_bytes: GEOMETRY_MAX_BYTES,
            schema: geometry_schema(),
        }),
        other => Err(format!("its value type `{other}` has no field type")),
    }
}

fn scalar_kind(name: &str) -> Result<FieldKind, String> {
    Ok(match name {
        "string" | "ncname" => FieldKind::String {
            min_length: 0,
            max_length: STRING_MAX_LENGTH,
        },
        "uri" | "uriorcurie" | "curie" => FieldKind::String {
            min_length: 0,
            max_length: URI_MAX_LENGTH,
        },
        "integer" => FieldKind::Int64,
        "boolean" => FieldKind::Boolean,
        "float" | "double" | "decimal" => FieldKind::Decimal {
            precision: DECIMAL_PRECISION,
            scale: DECIMAL_SCALE,
        },
        "date" => FieldKind::Date,
        "datetime" | "date_or_datetime" => FieldKind::Timestamp,
        other => return Err(format!("its value type `{other}` has no field type")),
    })
}

/// The JSON Schema of one scalar value inside a structured field.
fn scalar_schema(name: &str) -> Result<Value, String> {
    Ok(match name {
        "string" | "ncname" => json!({"type": "string", "maxLength": STRING_MAX_LENGTH}),
        "uri" | "uriorcurie" | "curie" => json!({"type": "string", "maxLength": URI_MAX_LENGTH}),
        "integer" => json!({"type": "integer"}),
        "boolean" => json!({"type": "boolean"}),
        "float" | "double" | "decimal" => json!({"type": "number"}),
        "date" => temporal_schema(DATE_PATTERN),
        "datetime" => temporal_schema(TIMESTAMP_PATTERN),
        "date_or_datetime" => temporal_schema(&format!("{DATE_PATTERN}|{TIMESTAMP_PATTERN}")),
        "time" => temporal_schema(TIME_PATTERN),
        other => return Err(format!("its value type `{other}` has no field type")),
    })
}

/// The schema of one temporal value inside a structured field. The compiler
/// checks a structured value against its schema without asserting `format`,
/// so the shape a value type carries is written as a pattern instead.
fn temporal_schema(pattern: &str) -> Value {
    json!({"type": "string", "maxLength": TEMPORAL_MAX_LENGTH, "pattern": pattern})
}

/// The schema of one value of `definition`: every code listed, or a bounded
/// code alone.
fn enum_schema(definition: &EnumDef, inline: bool) -> Value {
    if inline {
        let codes: Vec<&str> = definition
            .values
            .iter()
            .map(|value| value.text.as_str())
            .collect();
        json!({"type": "string", "enum": codes})
    } else {
        json!({"type": "string", "maxLength": code_max_length(definition)})
    }
}

/// The bound of a field carrying a code of `definition` alone: at least
/// [`CODE_MAX_LENGTH`], and long enough for the enumeration's longest code,
/// within the bound a closed vocabulary's codes are held to.
fn code_max_length(definition: &EnumDef) -> u32 {
    definition
        .values
        .iter()
        .map(|value| value.text.len() as u32)
        .max()
        .unwrap_or(0)
        .clamp(CODE_MAX_LENGTH, VOCABULARY_CODE_MAX_LENGTH)
}

fn list_of(items: Value, max_bytes: u32) -> FieldKind {
    FieldKind::Structured {
        max_bytes,
        schema: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["values"],
            "properties": {
                "values": {"type": "array", "maxItems": LIST_MAX_ITEMS, "items": items}
            }
        }),
    }
}

/// A concept carried inline: the closed object schema of its scalar and
/// enumerated properties under the model's own names, nested concepts left
/// out, and the classification the most protected of those properties earns.
struct InlineObject {
    schema: Value,
    classification: Classification,
}

/// A complete flat value, explicitly identified as inline-only by the model.
/// Unlike the legacy single-value projection below, a list item must not
/// silently omit identity, nested relationships, or a possible subtype's
/// shape. Refusing class-valued members also refuses cycles without following
/// a recursive graph. Required item members remain required even though the
/// generated record field itself is optional.
fn value_object_schema(model: &Model, class: &ClassDef) -> Result<InlineObject, String> {
    let descendants = model
        .concrete_descendants(&class.name)
        .map_err(|error| error.to_string())?;
    if class.is_abstract || descendants.iter().any(|child| child.name != class.name) {
        return Err(format!(
            "`{}` has no single concrete value shape; author its value schema explicitly in a native project",
            class.name
        ));
    }
    let slots = model
        .induced_slots(&class.name)
        .map_err(|error| error.to_string())?;
    for slot in &slots {
        if slot.identifier {
            return Err(format!(
                "`{}` declares an identifying property; model it as its own entity carrying a reference back to this one",
                class.name
            ));
        }
        if matches!(slot.range, Range::Class(_)) || publicschema::bespoke_type(slot).is_some() {
            return Err(format!(
                "`{}` has a nested or bespoke value in `{}`; only complete scalar and enumerated inline values can be derived as lists; author this shape explicitly in a native project",
                class.name, slot.name
            ));
        }
    }
    let mut object = object_schema(model, class).ok_or_else(|| {
        format!(
            "`{}` has no supported complete value shape; author its value schema explicitly in a native project",
            class.name
        )
    })?;
    let required: Vec<&str> = slots
        .iter()
        .filter(|slot| slot.required)
        .map(|slot| slot.name.as_str())
        .collect();
    if !required.is_empty() {
        object.schema["required"] = json!(required);
    }
    Ok(object)
}

/// `None` when the concept has nothing scalar to carry.
fn object_schema(model: &Model, class: &ClassDef) -> Option<InlineObject> {
    let slots = model.induced_slots(&class.name).ok()?;
    let mut properties = serde_json::Map::new();
    let mut classification = Classification::Public;
    for slot in slots {
        let item = match &slot.range {
            Range::Type(name) => {
                if publicschema::bespoke_type(slot) == Some("geojson_geometry") {
                    geometry_schema()
                } else {
                    scalar_schema(name).ok()?
                }
            }
            Range::Enum(name) => {
                let definition = &model.enums[name];
                enum_schema(
                    definition,
                    definition.values.len() <= INLINE_VOCABULARY_THRESHOLD,
                )
            }
            Range::Class(_) => continue,
        };
        classification = classification.max(slot_classification(model, class, slot).ok()?);
        let schema = if slot.multivalued {
            json!({"type": "array", "maxItems": LIST_MAX_ITEMS, "items": item})
        } else {
            item
        };
        properties.insert(slot.name.clone(), schema);
    }
    if properties.is_empty() {
        return None;
    }
    Some(InlineObject {
        schema: json!({
            "type": "object",
            "additionalProperties": false,
            "properties": properties
        }),
        classification,
    })
}

/// The classification a property earns in the concept that carries it.
fn slot_classification(
    model: &Model,
    class: &ClassDef,
    slot: &SlotDef,
) -> Result<Classification, publicschema::ConventionError> {
    Ok(
        match publicschema::sensitivity_in_class(model, class, slot)? {
            Some(Sensitivity::Sensitive | Sensitivity::Restricted) => Classification::Restricted,
            None => Classification::Public,
        },
    )
}

/// The schema of a GeoJSON geometry: the object shape every geometry shares,
/// and one branch per geometry type carrying the coordinate nesting that type
/// requires, so a well-formed object holding coordinates of the wrong shape is
/// refused with the rest.
fn geometry_schema() -> Value {
    let position = json!({
        "type": "array",
        "minItems": 2,
        "maxItems": 3,
        "items": {"type": "number"}
    });
    let line = json!({"type": "array", "minItems": 2, "items": position.clone()});
    let ring = json!({"type": "array", "minItems": 4, "items": position.clone()});
    let polygon = json!({"type": "array", "minItems": 1, "items": ring});
    let shapes = [
        ("Point", position.clone()),
        ("MultiPoint", json!({"type": "array", "items": position})),
        ("LineString", line.clone()),
        ("MultiLineString", json!({"type": "array", "items": line})),
        ("Polygon", polygon.clone()),
        ("MultiPolygon", json!({"type": "array", "items": polygon})),
    ];
    let types: Vec<&str> = shapes.iter().map(|(name, _)| *name).collect();
    let branches: Vec<Value> = shapes
        .iter()
        .map(|(name, coordinates)| {
            json!({
                "additionalProperties": false,
                "properties": {
                    "type": {"const": name},
                    "coordinates": coordinates
                }
            })
        })
        .collect();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "coordinates"],
        "properties": {
            "type": {"type": "string", "enum": types},
            "coordinates": {"type": "array"}
        },
        "oneOf": branches
    })
}

fn resolve_vocabulary(path: &str, definition: &EnumDef) -> Result<PlannedVocabulary, Diagnostic> {
    let mut values = Vec::new();
    for value in &definition.values {
        if value.text.is_empty()
            || value.text.len() > VOCABULARY_CODE_MAX_LENGTH as usize
            || value.text.chars().any(char::is_control)
        {
            return Err(diagnostic(
                "init.selection.vocabulary-value",
                path,
                &format!(
                    "value `{}` of enumeration `{}` is not a code the compiler accepts",
                    value.text.escape_default(),
                    definition.name
                ),
            ));
        }
        values.push(PlannedCode {
            code: value.text.clone(),
            iri: value.meaning.clone(),
            label: labels(value),
        });
    }
    Ok(PlannedVocabulary {
        id: kebab_case(&definition.name),
        r#enum: definition.name.clone(),
        scheme_iri: definition.uri.clone(),
        values,
    })
}

pub(crate) fn model_facts(model: &Model) -> Result<ModelFacts, Diagnostic> {
    let pin = publicschema::pin().map_err(|error| {
        diagnostic(
            "init.model.pin",
            "model",
            &format!("the embedded model's pin record does not parse: {error}"),
        )
    })?;
    Ok(ModelFacts {
        display_name: "PublicSchema",
        version: model.version.clone().unwrap_or(pin.version),
        revision: pin.commit,
        attribution: Some(Attribution {
            repository: pin.repository,
            license: pin.license,
            license_url: pin.license_url,
        }),
    })
}

/// The labels of `item` in every language the model carries one for.
pub(super) fn labels(item: &impl publicschema::Labeled) -> Text {
    LANGUAGES
        .iter()
        .filter_map(|language| {
            publicschema::label(item, language)
                .map(collapse_whitespace)
                .filter(|text| !text.is_empty())
                .map(|text| ((*language).to_owned(), text))
        })
        .collect()
}

/// The descriptions of a definition: `description` in English, the
/// `description_<lang>` annotations otherwise.
fn descriptions(english: Option<&str>, annotations: &BTreeMap<String, String>) -> Text {
    LANGUAGES
        .iter()
        .filter_map(|language| {
            let text = if *language == "en" {
                english
            } else {
                annotations
                    .get(&format!("description_{language}"))
                    .map(String::as_str)
            };
            text.map(collapse_whitespace)
                .filter(|text| !text.is_empty())
                .map(|text| ((*language).to_owned(), text))
        })
        .collect()
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A property name as a field identifier: the model's snake case in kebab
/// case, prefixed when it would shadow a name the compiler reserves.
pub(crate) fn field_id(property: &str) -> String {
    let id = kebab_case(property);
    if reserved_field_id(&id) {
        format!("declared-{id}")
    } else {
        id
    }
}

/// True when the compiler reserves one of the logical names it derives from
/// `id`, so a field carrying it would shadow a system column.
fn reserved_field_id(id: &str) -> bool {
    reserved_logical_name(&default_api_name(id)) || reserved_logical_name(&default_sql_name(id))
}

/// `ServicePoint` to `service-point`, `given_name` to `given-name`,
/// `IDDocument` to `id-document`.
pub(crate) fn kebab_case(name: &str) -> String {
    let characters: Vec<char> = name.chars().collect();
    let mut result = String::new();
    for (position, character) in characters.iter().enumerate() {
        if *character == '_' || *character == '-' || character.is_whitespace() {
            if !result.ends_with('-') && !result.is_empty() {
                result.push('-');
            }
            continue;
        }
        if character.is_uppercase() && position > 0 {
            let previous = characters[position - 1];
            let next_is_lower = characters
                .get(position + 1)
                .is_some_and(|next| next.is_lowercase());
            let boundary = previous.is_lowercase()
                || previous.is_ascii_digit()
                || (previous.is_uppercase() && next_is_lower);
            if boundary && !result.ends_with('-') {
                result.push('-');
            }
        }
        result.extend(character.to_lowercase());
    }
    result
}

/// A collection route from an entity identifier.
pub(crate) fn pluralize(id: &str) -> String {
    if id.ends_with('s')
        || id.ends_with('x')
        || id.ends_with('z')
        || id.ends_with("ch")
        || id.ends_with("sh")
    {
        format!("{id}es")
    } else if let Some(stem) = id.strip_suffix('y') {
        let vowel_before = stem
            .chars()
            .last()
            .is_some_and(|character| "aeiou".contains(character));
        if vowel_before {
            format!("{id}s")
        } else {
            format!("{stem}ies")
        }
    } else {
        format!("{id}s")
    }
}

/// The identifier grammar the compiler applies to registry, entity, field,
/// and route identifiers alike.
fn validate_identifier(value: &str, path: &str, what: &str) -> Result<(), Diagnostic> {
    match identifier_refusal(value, what) {
        None => Ok(()),
        Some(message) => Err(diagnostic("init.selection.identifier", path, &message)),
    }
}

/// The suffixes the renderer appends to the registry identifier to name the
/// publisher, the data service, the public service, and the two principals,
/// each of which the compiler holds to the same grammar as the identifier
/// itself.
const DERIVED_REGISTRY_SUFFIXES: &[(&str, &str)] = &[
    ("-authority", "the publisher identifier"),
    ("-api", "the data service identifier"),
    ("-service", "the public service identifier"),
    ("-operator", "the operator principal"),
    ("-reader", "the reader principal"),
];

/// The sentence refusing `value` as the registry identifier, or `None` when
/// it and every name derived from it fit the grammar. Checked before anything
/// is written, because the derived names are only otherwise checked by the
/// compiler, after the destination exists.
pub(crate) fn registry_identifier_refusal(value: &str) -> Option<String> {
    if let Some(message) = identifier_refusal(value, "the registry identifier") {
        return Some(message);
    }
    DERIVED_REGISTRY_SUFFIXES.iter().find_map(|(suffix, what)| {
        identifier_refusal(&format!("{value}{suffix}"), what).map(|_| {
            format!(
                "the project derives {what} by appending `{suffix}` to the registry identifier, \
                 and the result is longer than 64 characters; use at most {} characters for the \
                 registry identifier",
                64 - suffix.len()
            )
        })
    })
}

/// The sentence refusing `value` as an identifier, or `None` when the grammar
/// accepts it. The wizard shows the same sentence inline, so a typed answer
/// is corrected at the prompt rather than after the project is derived. The
/// sentence never repeats the refused value.
pub(crate) fn identifier_refusal(value: &str, what: &str) -> Option<String> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        });
    if valid {
        None
    } else {
        Some(format!(
            "this is not valid as {what}: use 1 to 64 characters, starting with a lowercase letter, from a-z, 0-9, `-`, and `_`"
        ))
    }
}

fn names<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = items.collect();
    names.sort_unstable();
    names.join(", ")
}

pub(crate) fn model_error(path: &str, error: &registry_linkml::ModelError) -> Diagnostic {
    diagnostic(
        "init.model.invalid",
        path,
        &format!("the embedded model is not usable: {error}"),
    )
}

pub(crate) fn convention_error(path: &str, error: &publicschema::ConventionError) -> Diagnostic {
    diagnostic(
        "init.model.invalid",
        path,
        &format!("the embedded model is not usable: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;

    fn model() -> &'static Model {
        static MODEL: OnceLock<Model> = OnceLock::new();
        MODEL.get_or_init(|| publicschema::model().expect("the snapshot reads"))
    }

    fn selection(body: &str) -> Selection {
        let document = format!(
            "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
             kind: BRegModelSelection\n\
             model: publicschema\n\
             registry:\n  id: example\n  title: Example\n\
             {body}"
        );
        Selection::parse("test", document.as_bytes()).expect("the selection parses")
    }

    fn resolved(body: &str) -> Plan {
        resolve(&selection(body), model()).expect("the selection resolves")
    }

    fn refused(body: &str) -> Diagnostic {
        resolve(&selection(body), model()).expect_err("the selection is refused")
    }

    /// Whether `schema` accepts `value` under the options the compiler
    /// checks a structured value with, which do not assert `format`.
    fn accepts(schema: &Value, value: Value) -> bool {
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(schema)
            .expect("the schema compiles")
            .is_valid(&value)
    }

    fn field<'a>(plan: &'a Plan, entity: &str, id: &str) -> &'a PlannedField {
        plan.entities
            .iter()
            .find(|candidate| candidate.id == entity)
            .unwrap_or_else(|| panic!("entity {entity}"))
            .all_fields()
            .find(|candidate| candidate.id == id)
            .unwrap_or_else(|| panic!("field {entity}.{id}"))
    }

    #[test]
    fn the_household_starter_resolves_to_three_entities() {
        let starter = publicschema::starters()
            .iter()
            .find(|starter| starter.name == "household")
            .expect("ships");
        let selection = Selection::parse("starter", starter.contents.as_bytes()).expect("parses");
        let plan = resolve(&selection, model()).expect("resolves");
        assert_eq!(plan.registry_id, "household-registry");
        assert_eq!(plan.model.display_name, "PublicSchema");
        assert_eq!(plan.model.version, "0.3.0");
        assert!(!plan.model.revision.is_empty());
        let attribution = plan.model.attribution.as_ref().unwrap();
        assert!(!attribution.repository.is_empty());
        assert!(!attribution.license.is_empty());
        let ids: Vec<&str> = plan
            .entities
            .iter()
            .map(|entity| entity.id.as_str())
            .collect();
        assert_eq!(ids, ["person", "household", "group-membership"]);
        let routes: Vec<&str> = plan
            .entities
            .iter()
            .map(|entity| entity.route.as_str())
            .collect();
        assert_eq!(routes, ["persons", "households", "group-memberships"]);
        assert_eq!(plan.entities[0].identifier.id, "person-code");
        assert_eq!(plan.entities[0].identifier.property, "identifier");
        assert_eq!(
            plan.entities[0].identifier.concept_uri.as_deref(),
            Some("https://publicschema.org/identifier")
        );
        assert_eq!(plan.entities[0].title["fr"], "Personne");
        assert_eq!(
            plan.entities[0].concept_uri,
            "https://publicschema.org/Person"
        );
        assert_eq!(
            field(&plan, "group-membership", "person").kind,
            FieldKind::Reference {
                target: "person".to_owned()
            }
        );
        assert_eq!(
            field(&plan, "group-membership", "group").kind,
            FieldKind::Reference {
                target: "household".to_owned()
            }
        );
        let vocabularies: Vec<&str> = plan
            .vocabularies
            .iter()
            .map(|vocabulary| vocabulary.id.as_str())
            .collect();
        assert_eq!(
            vocabularies,
            [
                "food-security-level",
                "group-role",
                "group-type",
                "marital-status",
                "sex"
            ]
        );
        assert_eq!(plan.classification_ceiling, Classification::Restricted);
    }

    #[test]
    fn a_large_enumeration_becomes_a_bounded_code_unless_the_selection_inlines_it() {
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: preferred_language\n",
        );
        assert_eq!(
            field(&plan, "person", "preferred-language").kind,
            FieldKind::String {
                min_length: 0,
                max_length: CODE_MAX_LENGTH
            }
        );
        assert!(plan.vocabularies.is_empty());
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: occupation\n\
             vocabularies:\n  - enum: Occupation\n    mode: inline\n",
        );
        assert_eq!(
            field(&plan, "person", "occupation").kind,
            FieldKind::VocabularyCode {
                vocabulary: "occupation".to_owned()
            }
        );
        assert!(plan.vocabularies[0].values.len() > INLINE_VOCABULARY_THRESHOLD);
    }

    #[test]
    fn an_inline_override_above_the_code_list_bound_is_refused() {
        let error = refused(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: preferred_language\n\
             vocabularies:\n  - enum: Language\n    mode: inline\n",
        );
        assert_eq!(error.code, "init.selection.vocabulary-size");
        assert_eq!(error.path, "/vocabularies/0");
        assert!(
            error.message.contains(&MAX_CODELIST_CONCEPTS.to_string()),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_small_enumeration_becomes_a_code_when_the_selection_says_so() {
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: sex\n\
             vocabularies:\n  - enum: Sex\n    mode: code\n",
        );
        assert_eq!(
            field(&plan, "person", "sex").kind,
            FieldKind::String {
                min_length: 0,
                max_length: CODE_MAX_LENGTH
            }
        );
        assert!(plan.vocabularies.is_empty());
    }

    #[test]
    fn a_vocabulary_override_no_property_draws_from_is_refused() {
        let error = refused(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: sex\n\
             vocabularies:\n  - enum: Language\n    mode: inline\n",
        );
        assert_eq!(error.code, "init.selection.vocabulary-unused");
        let error = refused(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: sex\n\
             vocabularies:\n  - enum: Colour\n    mode: inline\n",
        );
        assert_eq!(error.code, "init.selection.vocabulary-unknown");
    }

    #[test]
    fn sensitivity_becomes_a_restricted_field_and_the_ceiling_follows() {
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: given_name\n      - name: marital_status\n",
        );
        assert_eq!(
            field(&plan, "person", "given-name").classification,
            Classification::Internal
        );
        assert_eq!(
            field(&plan, "person", "marital-status").classification,
            Classification::Restricted
        );
        assert_eq!(plan.classification_ceiling, Classification::Restricted);
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: given_name\n",
        );
        assert_eq!(plan.classification_ceiling, Classification::Internal);
    }

    #[test]
    fn contextual_subject_sensitivity_is_limited_to_the_two_public_service_contexts() {
        for concept in ["ServiceApplication", "AdministrativeDecision"] {
            let plan = resolved(&format!(
                "recordTypes:\n  - concept: {concept}\n    properties:\n      - name: subject_uri\n"
            ));
            assert_eq!(
                field(&plan, &kebab_case(concept), "subject-uri").classification,
                Classification::Restricted,
                "{concept}.subject_uri"
            );
            assert_eq!(plan.classification_ceiling, Classification::Restricted);
        }

        let unrelated = resolved(
            "recordTypes:\n  - concept: ServiceCapacityObservation\n    properties:\n      - name: subject_uri\n",
        );
        assert_eq!(
            field(&unrelated, "service-capacity-observation", "subject-uri").classification,
            Classification::Internal
        );
        assert_eq!(unrelated.classification_ceiling, Classification::Internal);
    }

    #[test]
    fn reporting_requires_a_purpose_and_distinct_generated_records() {
        let source = "recordTypes:\n  - concept: Person\n    id: residents\n    properties:\n      - name: given_name\n";
        for (entries, location) in [
            (
                "purpose: ' '\n  records: [{recordType: residents, readableFields: [given-name]}]",
                "/reporting/purpose",
            ),
            (
                "purpose: 'staff reporting'\n  records: [{recordType: residents, readableFields: [given-name]}]",
                "/reporting/purpose",
            ),
            ("purpose: directory\n  records: []", "/reporting/records"),
            (
                "purpose: directory\n  records: [{recordType: person, readableFields: [given-name]}]",
                "/reporting/records/0/recordType",
            ),
            (
                "purpose: directory\n  records: [{recordType: residents, readableFields: []}]",
                "/reporting/records/0/readableFields",
            ),
            (
                "purpose: directory\n  records: [{recordType: residents, readableFields: [missing]}]",
                "/reporting/records/0/readableFields/0",
            ),
            (
                "purpose: directory\n  records:\n    - {recordType: residents, readableFields: [given-name]}\n    - {recordType: residents, readableFields: [residents-code]}",
                "/reporting/records/1/recordType",
            ),
        ] {
            let error = refused(&format!("{source}reporting:\n  {entries}\n"));
            assert_eq!(error.code, "init.selection.reporting", "{entries}");
            assert_eq!(error.path, location, "{entries}");
        }
        let too_long = "x".repeat(registry_platform_config::identity_facts::MAXIMUM_NAME_BYTES + 1);
        let error = refused(&format!(
            "{source}reporting:\n  purpose: {too_long}\n  records: [{{recordType: residents, readableFields: [given-name]}}]\n"
        ));
        assert_eq!(error.code, "init.selection.reporting");
        assert_eq!(error.path, "/reporting/purpose");
    }

    #[test]
    fn an_entity_classification_is_taken_from_the_selection_and_checked() {
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    classification: restricted\n    properties:\n      - name: given_name\n",
        );
        assert_eq!(plan.entities[0].classification, Classification::Restricted);
        let error = refused(
            "recordTypes:\n  - concept: Person\n    classification: secret\n    properties:\n      - name: given_name\n",
        );
        assert_eq!(error.code, "init.selection.classification");
    }

    #[test]
    fn an_unselected_value_concept_becomes_a_closed_structured_object() {
        let plan = resolved(
            "recordTypes:\n  - concept: Household\n    properties:\n      - name: address\n",
        );
        let FieldKind::Structured { max_bytes, schema } =
            &field(&plan, "household", "address").kind
        else {
            panic!("address is structured");
        };
        assert_eq!(*max_bytes, OBJECT_MAX_BYTES);
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["city"]["type"], "string");
        assert!(
            schema["properties"]["location"].is_null(),
            "nested concepts are left out"
        );
        assert!(schema["properties"]["country"]["enum"].is_array());
    }

    #[test]
    fn a_structured_field_takes_the_highest_classification_it_carries_inline() {
        // `FunctioningProfile.respondent` refers to `Person`, whose scalar
        // properties include ones the model marks sensitive and restricted;
        // with `Person` unselected they are carried inline, and the field
        // holding them must be classified for the most protected of them.
        let plan = resolved(
            "recordTypes:\n  - concept: FunctioningProfile\n    properties:\n      - name: respondent\n",
        );
        let respondent = field(&plan, "functioning-profile", "respondent");
        let FieldKind::Structured { schema, .. } = &respondent.kind else {
            panic!("respondent is structured");
        };
        assert!(schema["properties"]["religion"].is_object());
        assert_eq!(respondent.classification, Classification::Restricted);
        assert_eq!(plan.classification_ceiling, Classification::Restricted);
        // `Address` carries nothing sensitive, so `household.address` stays
        // where its own annotation puts it.
        let plan = resolved(
            "recordTypes:\n  - concept: Household\n    properties:\n      - name: address\n",
        );
        assert_eq!(
            field(&plan, "household", "address").classification,
            Classification::Internal
        );
        assert_eq!(plan.classification_ceiling, Classification::Internal);
    }

    #[test]
    fn a_vocabulary_override_applies_to_a_property_holding_many_values() {
        fn items<'a>(plan: &'a Plan, entity: &str, id: &str) -> &'a Value {
            let FieldKind::Structured { schema, .. } = &field(plan, entity, id).kind else {
                panic!("{entity}.{id} is a list");
            };
            &schema["properties"]["values"]["items"]
        }
        let body = "recordTypes:\n  - concept: FunctioningProfile\n    properties:\n      - name: mobility_aid_types\n";
        let plan = resolved(body);
        assert!(items(&plan, "functioning-profile", "mobility-aid-types")["enum"].is_array());
        let plan = resolved(&format!(
            "{body}vocabularies:\n  - enum: MobilityAidType\n    mode: code\n"
        ));
        let item = items(&plan, "functioning-profile", "mobility-aid-types");
        assert!(item["enum"].is_null(), "{item}");
        assert_eq!(item["maxLength"], CODE_MAX_LENGTH);
        let body = "recordTypes:\n  - concept: Instrument\n    properties:\n      - name: language_of_administration\n";
        let plan = resolved(body);
        let item = items(&plan, "instrument", "language-of-administration");
        assert!(item["enum"].is_null(), "{item}");
        let error = refused(&format!(
            "{body}vocabularies:\n  - enum: Language\n    mode: inline\n"
        ));
        assert_eq!(error.code, "init.selection.vocabulary-size");
    }

    #[test]
    fn a_bounded_code_is_sized_for_the_longest_code_of_its_enumeration() {
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: occupation\n",
        );
        let longest = model().enums["Occupation"]
            .values
            .iter()
            .map(|value| value.text.len())
            .max()
            .expect("values") as u32;
        assert!(longest > CODE_MAX_LENGTH, "{longest}");
        assert_eq!(
            field(&plan, "person", "occupation").kind,
            FieldKind::String {
                min_length: 0,
                max_length: longest
            }
        );
        let plan = resolved(
            "recordTypes:\n  - concept: Instrument\n    properties:\n      - name: language_of_administration\n",
        );
        let FieldKind::Structured { schema, .. } =
            &field(&plan, "instrument", "language-of-administration").kind
        else {
            panic!("a list");
        };
        assert_eq!(
            schema["properties"]["values"]["items"]["maxLength"],
            CODE_MAX_LENGTH
        );
    }

    #[test]
    fn a_registry_identifier_leaves_room_for_the_names_derived_from_it() {
        let mut selection = selection("recordTypes:\n  - concept: Person\n");
        selection.registry.id = "a".repeat(55);
        let error = resolve(&selection, model()).expect_err("refused");
        assert_eq!(error.code, "init.selection.identifier");
        assert_eq!(error.path, "/registry/id");
        assert!(error.message.contains("-authority"), "{}", error.message);
        selection.registry.id = "a".repeat(54);
        assert!(resolve(&selection, model()).is_ok());
        assert!(registry_identifier_refusal(&"a".repeat(55)).is_some());
        assert!(registry_identifier_refusal("example").is_none());
    }

    #[test]
    fn a_concept_that_refers_to_the_chosen_concepts_twice_connects_them() {
        let chosen = ["Household".to_owned(), "Person".to_owned()];
        let found = connectors(model(), &chosen).expect("computed");
        let membership = found
            .iter()
            .find(|connector| connector.concept == "GroupMembership")
            .expect("the membership concept connects a person to a group");
        assert_eq!(
            membership.links,
            vec![
                ConnectorLink {
                    property: "group".to_owned(),
                    fits: vec!["Household".to_owned()],
                },
                ConnectorLink {
                    property: "person".to_owned(),
                    fits: vec!["Person".to_owned()],
                },
            ]
        );
        // A connector with one reference fitting several chosen concepts
        // says so, and is offered after the ones whose references are
        // settled.
        let profile = found
            .iter()
            .find(|connector| connector.concept == "FunctioningProfile")
            .expect("a profile has a subject and a respondent");
        assert_eq!(
            profile.links[1].fits,
            vec!["Household".to_owned(), "Person".to_owned()]
        );
        let names: Vec<&str> = found
            .iter()
            .map(|connector| connector.concept.as_str())
            .collect();
        // A concept whose references all fit one chosen concept is absent:
        // a relationship between two people leaves the household apart.
        assert_eq!(
            names,
            [
                "GroupMembership",
                "ConsentRecord",
                "FunctioningProfile",
                "SocioEconomicProfile",
                "Voucher",
            ]
        );
        // A chosen concept is never its own connector, and a concept nothing
        // refers to twice has none.
        let with_membership = [
            "Household".to_owned(),
            "Person".to_owned(),
            "GroupMembership".to_owned(),
        ];
        assert!(connectors(model(), &with_membership)
            .expect("computed")
            .iter()
            .all(|connector| connector.concept != "GroupMembership"));
        assert!(connectors(model(), &["School".to_owned()])
            .expect("computed")
            .is_empty());
    }

    #[test]
    fn an_entity_no_field_connects_to_another_is_reported_with_what_would() {
        let plan = resolved(
            "recordTypes:\n  - concept: Household\n    properties:\n      - name: address\n  - concept: Person\n    properties:\n      - name: given_name\n  - concept: School\n    properties:\n      - name: name\n",
        );
        assert_eq!(plan.unlinked_entities(), ["household", "person", "school"]);
        let membership = plan
            .connectors
            .iter()
            .find(|connector| connector.concept == "GroupMembership")
            .expect("suggested");
        assert_eq!(membership.links[0].fits, ["Household"]);

        let linked = resolved(
            "recordTypes:\n  - concept: Household\n    properties:\n      - name: address\n  - concept: Person\n    properties:\n      - name: given_name\n  - concept: GroupMembership\n    properties:\n      - name: person\n      - name: group\n  - concept: School\n    properties:\n      - name: name\n",
        );
        assert_eq!(linked.unlinked_entities(), ["school"]);

        let alone =
            resolved("recordTypes:\n  - concept: School\n    properties:\n      - name: name\n");
        assert!(
            alone.unlinked_entities().is_empty(),
            "one entity has nothing to link to"
        );
    }

    #[test]
    fn a_concept_valued_property_becomes_a_reference_once_the_concept_is_selected() {
        let plan = resolved(
            "recordTypes:\n  - concept: Household\n    properties:\n      - name: address\n  - concept: Address\n    properties:\n      - name: city\n",
        );
        assert_eq!(
            field(&plan, "household", "address").kind,
            FieldKind::Reference {
                target: "address".to_owned()
            }
        );
    }

    #[test]
    fn a_reference_with_several_fitting_entities_needs_a_target() {
        let body = "recordTypes:\n  - concept: Person\n    id: adult\n    properties:\n      - name: given_name\n  - concept: Person\n    id: child\n    properties:\n      - name: given_name\n  - concept: GroupMembership\n    properties:\n      - name: person";
        let error = refused(&format!("{body}\n"));
        assert_eq!(error.code, "init.selection.property-unsupported");
        assert!(error.message.contains("adult, child"), "{}", error.message);
        let plan = resolved(&format!("{body}\n        target: child\n"));
        assert_eq!(
            field(&plan, "group-membership", "person").kind,
            FieldKind::Reference {
                target: "child".to_owned()
            }
        );
        let error = refused(&format!("{body}\n        target: household\n"));
        assert_eq!(error.code, "init.selection.property-unsupported");
    }

    #[test]
    fn a_property_holding_many_concepts_is_refused_with_the_way_out() {
        for body in [
            "recordTypes:\n  - concept: Location\n    properties:\n      - name: geocodes\n",
            "recordTypes:\n  - concept: PracticeRole\n    properties:\n      - name: profession_code\n      - name: practice_sites\n",
            "recordTypes:\n  - concept: PracticeRole\n    properties:\n      - name: practice_sites\n        target: service-point\n  - concept: ServicePoint\n",
        ] {
            let error = refused(body);
            assert_eq!(error.code, "init.selection.property-unsupported");
            assert!(
                error.message.contains("as its own entity"),
                "{}",
                error.message
            );
        }
    }

    const VALUE_LIST_SELECTION: &str = "recordTypes:\n  - concept: ProfessionalLicense\n    properties:\n      - name: profession_code\n  - concept: WaterUseAuthorization\n    properties:\n      - name: authorized_water_quantity\n";

    #[test]
    fn inline_value_lists_keep_required_members_and_bound_each_complete_item() {
        let plan = resolved(VALUE_LIST_SELECTION);
        let FieldKind::Structured { max_bytes, schema } =
            &field(&plan, "professional-license", "profession-code").kind
        else {
            panic!("a value list is structured");
        };
        assert_eq!(*max_bytes, OBJECT_MAX_BYTES);
        assert_eq!(
            schema["properties"]["values"]["items"]["required"],
            json!(["code_value", "code_scheme"])
        );
        let code = json!({"code_value": "2221", "code_scheme": "https://example.test/isco"});
        assert!(accepts(
            schema,
            json!({"values": [code.clone(), {
                "code_value": "NURSE", "code_scheme": "https://example.test/local",
                "code_label": "Nurse", "code_meaning": "https://example.test/nurse"
            }]})
        ));
        assert!(accepts(schema, json!({"values": []})));
        assert!(accepts(schema, json!({"values": vec![code.clone(); 50]})));
        for invalid in [
            json!({"values": vec![code.clone(); 51]}),
            json!({}),
            json!([code]),
            json!({"values": ["2221"]}),
            json!({"values": [{"code_value": "2221"}]}),
            json!({"values": [{"code_scheme": "https://example.test/isco"}]}),
            json!({"values": [{"code_value": 2221, "code_scheme": "scheme"}]}),
            json!({"values": [{"code_value": "2221", "code_scheme": null}]}),
            json!({"values": [{"code_value": "2221", "code_scheme": "scheme", "extra": true}]}),
            json!({"values": [], "extra": true}),
            json!({"values": [{"code_value": "x".repeat(256), "code_scheme": "scheme"}]}),
            json!({"values": [{"code_value": "2221", "code_scheme": "x".repeat(2049)}]}),
        ] {
            assert!(!accepts(schema, invalid));
        }

        let FieldKind::Structured { schema, .. } = &field(
            &plan,
            "water-use-authorization",
            "authorized-water-quantity",
        )
        .kind
        else {
            panic!("a numeric and enumerated value list is structured too");
        };
        assert_eq!(
            schema["properties"]["values"]["items"]["required"],
            json!(["quantity_value", "unit_code", "unit_scheme"])
        );
        assert!(accepts(
            schema,
            json!({"values": [
                {"quantity_value": 12.5, "unit_code": "m3", "unit_scheme": "ucum"},
                {"quantity_value": 24, "unit_code": "MTQ", "unit_scheme": "unece_rec20"}
            ]})
        ));
        for invalid in [
            json!({"quantity_value": "12.5", "unit_code": "m3", "unit_scheme": "ucum"}),
            json!({"quantity_value": 12.5, "unit_code": "m3", "unit_scheme": "unknown"}),
            json!({"quantity_value": 12.5, "unit_code": "m3"}),
        ] {
            assert!(!accepts(schema, json!({"values": [invalid]})));
        }
        for property in ["profession_code", "authorized_water_quantity"] {
            assert!(property_support(model(), &model().slots[property], &[]).is_ok());
        }
    }

    #[test]
    fn value_lists_raise_classification_for_the_property_and_every_item_member() {
        let plan = resolved(
            "recordTypes:\n  - concept: DrivingEntitlement\n    properties:\n      - name: driving_condition_codes\n",
        );
        assert_eq!(
            field(&plan, "driving-entitlement", "driving-condition-codes").classification,
            Classification::Restricted
        );
        assert_eq!(plan.classification_ceiling, Classification::Restricted);
        let selected = selection(VALUE_LIST_SELECTION);
        for protected in ["profession_code", "code_label"] {
            let mut model = model().clone();
            model
                .slots
                .get_mut(protected)
                .unwrap()
                .annotations
                .insert("sensitivity".to_owned(), "sensitive".to_owned());
            let plan = resolve(&selected, &model).expect("a classified value list resolves");
            assert_eq!(
                field(&plan, "professional-license", "profession-code").classification,
                Classification::Restricted,
                "{protected}"
            );
            assert_eq!(plan.classification_ceiling, Classification::Restricted);
        }
        let mut model = model().clone();
        model
            .slots
            .get_mut("code_label")
            .unwrap()
            .annotations
            .insert("sensitivity".to_owned(), "unknown".to_owned());
        assert!(resolve(&selected, &model).is_err());
    }

    #[test]
    fn value_lists_refuse_record_targets_and_do_not_hide_ambiguous_selections() {
        for targets in [
            "      - name: profession_code\n        target: missing\n",
            "      - name: profession_code\n  - concept: CodedValue\n",
            "      - name: profession_code\n  - concept: CodedValue\n    id: first\n  - concept: CodedValue\n    id: second\n",
            "      - name: profession_code\n        target: coded-value\n  - concept: CodedValue\n",
        ] {
            let error = refused(&format!(
                "recordTypes:\n  - concept: ProfessionalLicense\n    properties:\n{targets}"
            ));
            assert_eq!(error.code, "init.selection.property-unsupported");
            assert_eq!(error.path, "/recordTypes/0/properties/0");
            assert!(error.message.contains("inline-only"));
        }
        assert!(property_support(
            model(),
            &model().slots["profession_code"],
            &["CodedValue".to_owned()]
        )
        .is_err());
    }

    #[test]
    fn value_lists_require_explicit_inline_metadata_and_a_complete_flat_shape() {
        let selected = selection(VALUE_LIST_SELECTION);
        let check_refusal = |model: &Model| {
            let error = resolve(&selected, model).expect_err("unsupported value shape is refused");
            assert_eq!(error.code, "init.selection.property-unsupported");
            assert_eq!(error.path, "/recordTypes/0/properties/0");
        };
        for annotation in [None, Some("false"), Some("invalid")] {
            let mut model = model().clone();
            let annotations = &mut model.classes.get_mut("CodedValue").unwrap().annotations;
            annotations.remove("inline_only");
            if let Some(value) = annotation {
                annotations.insert("inline_only".to_owned(), value.to_owned());
            }
            check_refusal(&model);
        }
        // A self-cycle, a record relationship and an unsupported scalar may
        // not disappear from an otherwise usable item schema.
        for range in [
            Range::Class("CodedValue".to_owned()),
            Range::Class("Person".to_owned()),
            Range::Type("unsupported".to_owned()),
        ] {
            let mut model = model().clone();
            model.slots.get_mut("code_label").unwrap().range = range;
            check_refusal(&model);
        }
        let mut identified = model().clone();
        identified.slots.get_mut("code_value").unwrap().identifier = true;
        check_refusal(&identified);
        let mut bespoke = model().clone();
        bespoke
            .slots
            .get_mut("code_label")
            .unwrap()
            .annotations
            .insert("bespoke_type".to_owned(), "unknown".to_owned());
        check_refusal(&bespoke);
        let mut empty = model().clone();
        empty.classes.get_mut("CodedValue").unwrap().slots.clear();
        check_refusal(&empty);
        let mut abstract_value = model().clone();
        abstract_value
            .classes
            .get_mut("CodedValue")
            .unwrap()
            .is_abstract = true;
        check_refusal(&abstract_value);
        let mut polymorphic = model().clone();
        let mut descendant = polymorphic.classes["CodedValue"].clone();
        descendant.name = "SpecializedValue".to_owned();
        descendant.is_a = Some("CodedValue".to_owned());
        polymorphic
            .classes
            .insert(descendant.name.clone(), descendant);
        check_refusal(&polymorphic);
        let mut inheritance_cycle = model().clone();
        inheritance_cycle
            .classes
            .get_mut("CodedValue")
            .unwrap()
            .is_a = Some("CodedValue".to_owned());
        check_refusal(&inheritance_cycle);
    }

    #[test]
    fn a_geometry_becomes_a_structured_field_and_a_coordinate_a_decimal() {
        let plan = resolved(
            "recordTypes:\n  - concept: Location\n    properties:\n      - name: geometry\n      - name: latitude\n      - name: administrative_level\n",
        );
        let FieldKind::Structured { max_bytes, schema } =
            &field(&plan, "location", "geometry").kind
        else {
            panic!("geometry is structured");
        };
        assert_eq!(*max_bytes, GEOMETRY_MAX_BYTES);
        assert_eq!(schema["required"], json!(["type", "coordinates"]));
        assert_eq!(
            field(&plan, "location", "latitude").kind,
            FieldKind::Decimal {
                precision: DECIMAL_PRECISION,
                scale: DECIMAL_SCALE
            }
        );
        assert_eq!(
            field(&plan, "location", "administrative-level").kind,
            FieldKind::Int64
        );
    }

    #[test]
    fn an_unknown_property_names_what_the_concept_carries() {
        let error = refused(
            "recordTypes:\n  - concept: Person\n    properties:\n      - name: shoe_size\n",
        );
        assert_eq!(error.code, "init.selection.property-unknown");
        assert!(error.message.contains("given_name"), "{}", error.message);
    }

    #[test]
    fn an_abstract_concept_is_refused_with_its_concrete_descendants() {
        let error =
            refused("recordTypes:\n  - concept: Group\n    properties:\n      - name: name\n");
        assert_eq!(error.code, "init.selection.concept-abstract");
        assert!(error.message.contains("Household"), "{}", error.message);
        let error = refused("recordTypes:\n  - concept: Widget\n");
        assert_eq!(error.code, "init.selection.concept-unknown");
    }

    #[test]
    fn refusals_never_repeat_what_the_selection_wrote() {
        const MARKER: &str = "Q7ZK2W-Planted";
        let person = "recordTypes:\n  - concept: Person\n";
        for (body, code, path) in [
            (
                format!("modelVersion: {MARKER}\n{person}"),
                "init.selection.model-version",
                "/modelVersion",
            ),
            (
                format!("modelRevision: {MARKER}\n{person}"),
                "init.selection.model-revision",
                "/modelRevision",
            ),
            (
                format!("recordTypes:\n  - concept: {MARKER}\n"),
                "init.selection.concept-unknown",
                "/recordTypes/0/concept",
            ),
            (
                format!("recordTypes:\n  - concept: Person\n    id: {MARKER}\n"),
                "init.selection.identifier",
                "/recordTypes/0/id",
            ),
            (
                format!("recordTypes:\n  - concept: Person\n    classification: {MARKER}\n"),
                "init.selection.classification",
                "/recordTypes/0/classification",
            ),
            (
                format!("{person}    properties:\n      - name: {MARKER}\n"),
                "init.selection.property-unknown",
                "/recordTypes/0/properties/0",
            ),
            (
                format!("{person}vocabularies:\n  - enum: {MARKER}\n    mode: inline\n"),
                "init.selection.vocabulary-unknown",
                "/vocabularies/0/enum",
            ),
            (
                format!(
                    "recordTypes:\n  - concept: Household\n    properties:\n      - name: name\n  \
                     - concept: GroupMembership\n    properties:\n      - name: group\n        \
                     target: {MARKER}\n"
                ),
                "init.selection.property-unsupported",
                "/recordTypes/1/properties/0",
            ),
        ] {
            let error = refused(&body);
            assert_eq!(error.code, code, "{body}");
            assert_eq!(error.path, path, "{body}");
            assert!(!error.message.contains("Q7ZK2W"), "{}", error.message);
        }
    }

    #[test]
    fn identifiers_and_routes_are_validated_and_unique() {
        assert_eq!(
            refused("recordTypes:\n  - concept: Person\n    id: Person\n").code,
            "init.selection.identifier"
        );
        assert_eq!(
            refused("recordTypes:\n  - concept: Person\n  - concept: Person\n").code,
            "init.selection.record-type-duplicate"
        );
        assert_eq!(
            refused("recordTypes:\n  - concept: Person\n    route: people\n  - concept: Household\n    route: people\n").code,
            "init.selection.route-duplicate"
        );
        assert_eq!(
            refused("recordTypes:\n  - concept: Person\n    properties:\n      - name: sex\n      - name: sex\n").code,
            "init.selection.property-duplicate"
        );
        assert_eq!(
            refused("recordTypes: []\n").code,
            "init.selection.record-types"
        );
        let plan = resolved(
            "recordTypes:\n  - concept: Person\n    id: citizen\n    route: citizenry\n    identifierField: national-number\n",
        );
        assert_eq!(plan.entities[0].id, "citizen");
        assert_eq!(plan.entities[0].route, "citizenry");
        assert_eq!(plan.entities[0].identifier.id, "national-number");
    }

    #[test]
    fn a_directly_constructed_registry_title_still_obeys_display_text() {
        let mut selection = selection("recordTypes:\n  - concept: Person\n");
        selection.registry.title = "safe\u{202e}text".to_owned();
        let error = resolve(&selection, model()).expect_err("hidden text direction is refused");
        assert_eq!(error.code, "init.selection.registry-title");
        assert_eq!(error.path, "/registry/title");
    }

    #[test]
    fn effective_entity_identifiers_refuse_separator_collisions_at_both_sources() {
        for (body, path, related_path) in [
            (
                "recordTypes:\n  - concept: GroupMembership\n  - concept: Person\n    id: group_membership\n",
                "/recordTypes/1/id",
                "/recordTypes/0",
            ),
            (
                "recordTypes:\n  - concept: Person\n    id: group_membership\n  - concept: GroupMembership\n",
                "/recordTypes/1",
                "/recordTypes/0/id",
            ),
        ] {
            let error = refused(body);
            assert_eq!(error.code, "init.selection.record-type-id-collision");
            assert_eq!(error.path, path);
            assert_eq!(error.related.len(), 1);
            assert_eq!(error.related[0].path, related_path);
        }
    }

    #[test]
    fn an_identifier_field_the_compiler_keeps_for_itself_is_refused() {
        for name in ["id", "revision", "created_at", "record-id", "deleted-at"] {
            let error = refused(&format!(
                "recordTypes:\n  - concept: Person\n    identifierField: {name}\n"
            ));
            assert_eq!(error.code, "init.selection.field-reserved", "{name}");
            assert_eq!(error.path, "/recordTypes/0/identifierField");
        }
        let plan =
            resolved("recordTypes:\n  - concept: Person\n    identifierField: person-number\n");
        assert_eq!(plan.entities[0].identifier.id, "person-number");
    }

    #[test]
    fn field_identifiers_deriving_one_api_name_are_refused() {
        let error = refused(
            "recordTypes:\n  - concept: Person\n    identifierField: given_name\n    properties:\n      - name: given_name\n",
        );
        assert_eq!(error.code, "init.selection.field-name-collision");
        assert_eq!(error.path, "/recordTypes/0/properties/0");
        assert_eq!(error.related.len(), 1);
        assert_eq!(error.related[0].path, "/recordTypes/0/identifierField");
        assert!(resolve(
            &selection(
                "recordTypes:\n  - concept: Person\n    identifierField: person-number\n    properties:\n      - name: given_name\n",
            ),
            model()
        )
        .is_ok());
    }

    #[test]
    fn a_target_on_a_property_that_holds_no_records_is_refused() {
        let others = "  - concept: Household\n    properties:\n      - name: name\n";
        for property in ["given_name", "sex"] {
            let error = refused(&format!(
                "recordTypes:\n  - concept: Person\n    properties:\n      - name: {property}\n        target: household\n{others}"
            ));
            assert_eq!(error.code, "init.selection.property-target", "{property}");
            assert_eq!(error.path, "/recordTypes/0/properties/0");
        }
    }

    #[test]
    fn an_entity_only_its_own_records_link_is_reported_as_unlinked() {
        let plan = resolved(
            "recordTypes:\n  - concept: Location\n    properties:\n      - name: parent_location\n  - concept: School\n    properties:\n      - name: name\n",
        );
        assert_eq!(
            field(&plan, "location", "parent-location").kind,
            FieldKind::Reference {
                target: "location".to_owned()
            }
        );
        assert_eq!(plan.unlinked_entities(), ["location", "school"]);
    }

    #[test]
    fn a_connector_reaches_two_of_the_selected_concepts() {
        // Both of the references a registered event carries fit the same one
        // selected concept, so selecting it would leave the other apart.
        let chosen = ["Location".to_owned(), "ServicePoint".to_owned()];
        let names: Vec<String> = connectors(model(), &chosen)
            .expect("computed")
            .into_iter()
            .map(|connector| connector.concept)
            .collect();
        assert!(!names.iter().any(|name| name == "Birth"), "{names:?}");
        // With one concept selected, two references to it connect two of its
        // records, which is all there is to connect.
        let alone = ["Location".to_owned()];
        assert!(connectors(model(), &alone)
            .expect("computed")
            .iter()
            .any(|connector| connector.concept == "Birth"));
    }

    #[test]
    fn a_geometry_refuses_coordinates_its_type_does_not_carry() {
        let plan = resolved(
            "recordTypes:\n  - concept: Location\n    properties:\n      - name: geometry\n",
        );
        let FieldKind::Structured { schema, .. } = &field(&plan, "location", "geometry").kind
        else {
            panic!("geometry is structured");
        };
        assert!(accepts(
            schema,
            json!({"type": "Point", "coordinates": [12.5, -1.25]})
        ));
        assert!(accepts(
            schema,
            json!({"type": "Polygon", "coordinates": [[[0, 0], [1, 0], [1, 1], [0, 0]]]})
        ));
        assert!(!accepts(
            schema,
            json!({"type": "Point", "coordinates": []})
        ));
        assert!(!accepts(
            schema,
            json!({"type": "Point", "coordinates": [[12.5, -1.25]]})
        ));
        assert!(!accepts(
            schema,
            json!({"type": "Polygon", "coordinates": [[0, 0], [1, 1]]})
        ));
        assert!(!accepts(
            schema,
            json!({"type": "Circle", "coordinates": [12.5, -1.25]})
        ));
    }

    #[test]
    fn an_inlined_concept_keeps_the_shape_of_its_temporal_values() {
        let plan = resolved(
            "recordTypes:\n  - concept: FunctioningProfile\n    properties:\n      - name: respondent\n",
        );
        let FieldKind::Structured { schema, .. } =
            &field(&plan, "functioning-profile", "respondent").kind
        else {
            panic!("respondent is structured");
        };
        let born = &schema["properties"]["date_of_birth"];
        assert_eq!(born["type"], "string");
        assert_eq!(born["maxLength"], TEMPORAL_MAX_LENGTH);
        assert!(accepts(born, json!("2019-04-01")));
        assert!(!accepts(born, json!("not-a-date")));
        assert!(!accepts(born, json!("2019-04-01T09:30:00Z")));
    }

    #[test]
    fn a_model_version_pin_must_match_the_snapshot() {
        let mut selection = selection("recordTypes:\n  - concept: Person\n");
        selection.model_version = Some("0.0.1".to_owned());
        let error = resolve(&selection, model()).expect_err("refused");
        assert_eq!(error.code, "init.selection.model-version");
        selection.model_version = Some(model().version.clone().expect("the snapshot is versioned"));
        assert!(resolve(&selection, model()).is_ok());
    }

    #[test]
    fn a_model_revision_pin_must_match_the_snapshot() {
        let mut selection = selection("recordTypes:\n  - concept: Person\n");
        assert!(
            resolve(&selection, model()).is_ok(),
            "a selection naming no revision is accepted"
        );
        selection.model_revision = Some("0000000000000000000000000000000000000000".to_owned());
        let error = resolve(&selection, model()).expect_err("refused");
        assert_eq!(error.code, "init.selection.model-revision");
        selection.model_revision =
            Some(publicschema::pin().expect("the snapshot is pinned").commit);
        assert!(resolve(&selection, model()).is_ok());
    }

    #[test]
    fn names_are_derived_in_kebab_case_and_pluralized() {
        assert_eq!(kebab_case("ServicePoint"), "service-point");
        assert_eq!(kebab_case("given_name"), "given-name");
        assert_eq!(kebab_case("IDDocument"), "id-document");
        assert_eq!(kebab_case("CRVSPerson"), "crvs-person");
        assert_eq!(kebab_case("Level 2 Area"), "level-2-area");
        assert_eq!(pluralize("person"), "persons");
        assert_eq!(pluralize("address"), "addresses");
        assert_eq!(pluralize("facility"), "facilities");
        assert_eq!(pluralize("survey"), "surveys");
        assert_eq!(pluralize("match"), "matches");
        assert_eq!(field_id("id"), "declared-id");
        assert_eq!(field_id("created_at"), "declared-created-at");
        assert_eq!(field_id("family_name"), "family-name");
    }
}

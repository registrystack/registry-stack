// SPDX-License-Identifier: Apache-2.0

//! How an authored access member writes "no restriction" (CFG-EMPTY-2).
//!
//! A member that grants reach takes the keyword `unrestricted` or a list of at
//! least one item. A member that only narrows is omitted when it narrows
//! nothing. An empty list is refused in both places, because it reads as both
//! "none" and "any".
//!
//! Everything here is the authored form only. Each member is read into, and
//! written from, the plain collection the compiler holds, where empty means
//! no restriction, so the compiled model and every digest over it keep their
//! shape.

use std::convert::Infallible;
use std::marker::PhantomData;

use registry_platform_yaml::{shape_union, Invalid, LocalId};
use serde::{de::IgnoredAny, Deserialize, Deserializer, Serialize, Serializer};

use super::{
    AccessProfileSource, AccessRequirementsSource, ActionTargetPermissionSource, ActorKindSource,
    BoundaryOperator, CompiledTaskGrantSource, ConsentRequirementSource, EntityPermissionSource,
    LookupPermissionSource, MembershipBoundarySource, MembershipRowBoundarySource, Operation,
    PermissionsSource, ProposalTargetPermissionSource, ProvenanceFieldSource,
    ReadPathPermissionSource, ReadableFields, RequiredFilterSource, RowBoundaryOperand,
    RowBoundarySource, RowBoundaryValue, SpatialQueryPermissionSource, UniqueSet,
};

const UNRESTRICTED: &str = "unrestricted";

/// What one member expects, and how its author fixes a value it refuses.
pub(super) trait Member {
    const EXPECTED: &'static str;
    const ACTION: &'static str;
}

fn refused<M: Member, E: serde::de::Error>() -> E {
    Invalid::expected(M::EXPECTED, M::ACTION).into_error()
}

/// A collection that can hold nothing.
pub(super) trait Items {
    fn holds_nothing(&self) -> bool;
}

impl Items for UniqueSet<String> {
    fn holds_nothing(&self) -> bool {
        self.is_empty()
    }
}

impl Items for Vec<RowBoundarySource> {
    fn holds_nothing(&self) -> bool {
        self.is_empty()
    }
}

impl Items for Vec<RowBoundaryEntry> {
    fn holds_nothing(&self) -> bool {
        self.is_empty()
    }
}

impl Items for Vec<RequiredFilterSource> {
    fn holds_nothing(&self) -> bool {
        self.is_empty()
    }
}

#[cfg(feature = "runtime")]
impl Items for Vec<String> {
    fn holds_nothing(&self) -> bool {
        self.is_empty()
    }
}

/// The keyword `unrestricted`.
pub(crate) struct Unrestricted<M>(PhantomData<M>);

impl<'de, M: Member> Deserialize<'de> for Unrestricted<M> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if String::deserialize(deserializer)? == UNRESTRICTED {
            Ok(Self(PhantomData))
        } else {
            Err(refused::<M, _>())
        }
    }
}

#[cfg(feature = "schema")]
impl<M> schemars::JsonSchema for Unrestricted<M> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Unrestricted".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "const": UNRESTRICTED})
    }
}

/// A shape a member never takes. It is never accepted, and the refusal carries
/// the member's own fix.
pub(super) struct Refused<M>(Infallible, PhantomData<M>);

impl<'de, M: Member> Deserialize<'de> for Refused<M> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Err(refused::<M, _>())
    }
}

/// A list of at least one item.
pub(crate) struct Listed<L, M>(L, PhantomData<M>);

impl<'de, L: Deserialize<'de> + Items, M: Member> Deserialize<'de> for Listed<L, M> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = L::deserialize(deserializer)?;
        if items.holds_nothing() {
            return Err(refused::<M, _>());
        }
        Ok(Self(items, PhantomData))
    }
}

#[cfg(feature = "schema")]
impl<L: schemars::JsonSchema, M> schemars::JsonSchema for Listed<L, M> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("Listed_{}", L::schema_name()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = generator.subschema_for::<L>();
        schema.insert("minItems".to_owned(), 1.into());
        schema
    }
}

/// The scopes a profile requires.
pub(super) enum Scopes {}

impl Member for Scopes {
    const EXPECTED: &'static str = "unrestricted, or a list of at least one scope";
    const ACTION: &'static str =
        "List the scopes a token must carry, or write unrestricted to require none.";
}

/// The rows a permission reaches.
pub(super) enum Rows {}

impl Member for Rows {
    const EXPECTED: &'static str = "unrestricted, or a list of at least one row boundary";
    const ACTION: &'static str = "List the row boundaries that bind rows to the caller's claims, or write unrestricted to reach every row.";
}

/// The scopes a token must carry to select a profile: the keyword
/// `unrestricted`, or a list of at least one scope.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
pub(super) enum RequiredScopes {
    /// Require no scope.
    Unrestricted(Unrestricted<Scopes>),
    /// Require every listed scope.
    Listed(Listed<UniqueSet<String>, Scopes>),
}

shape_union!(RequiredScopes { scalar => Unrestricted, list => Listed });

/// A row is bounded by an operand on a stored field or by a membership Record type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub(super) enum RowBoundaryEntry {
    Direct(RowBoundarySource),
    Membership(MembershipRowBoundarySource),
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RowBoundaryEntry {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RowBoundaryEntry".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        row_boundary_schema(generator, true)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RowBoundarySource {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RowBoundarySource".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        row_boundary_schema(generator, false)
    }
}

/// A hand-written member's schema with the text its readers see.
#[cfg(feature = "schema")]
fn described(schema: schemars::Schema, description: &str) -> serde_json::Value {
    let mut schema = schema.to_value();
    schema["description"] = description.into();
    schema
}

#[cfg(feature = "schema")]
fn row_boundary_schema(
    generator: &mut schemars::SchemaGenerator,
    supports_membership: bool,
) -> schemars::Schema {
    use serde_json::json;

    let mut properties = json!({
        "field": {
            "type": "string",
            "description": "The field of the Record that is compared. With `membership`, the reference field that names the Record the caller must be a member of, or `id` for this Record itself."
        },
        "claim": {
            "type": "string",
            "description": "The claim of the caller's token that `field` must match. A token without it is refused under this profile. Write either `claim` or `value`."
        },
        "operator": described(
            generator.subschema_for::<BoundaryOperator>(),
            "`equals` when the claim is one value, `in` when it is a list, even a list of one. A token whose claim has the other shape is refused completely, whatever the profile.",
        ),
        "value": described(
            generator.subschema_for::<RowBoundaryValue>(),
            "A fixed value `field` must equal, the same for every caller. It must have the field's type and goes only with `operator: equals`.",
        )
    });
    let direct = json!({
        "required": ["field", "operator"],
        "if": {"required": ["value"]},
        "then": {"properties": {"claim": false, "operator": {"const": "equals"}}},
        "else": {"required": ["claim"]}
    });
    let mut shape = if supports_membership {
        let local_id = generator.subschema_for::<LocalId>();
        properties["membership"] = described(
            local_id.clone(),
            "The membership Record type that says who belongs where. The caller reaches a Record only while it holds a current, active membership of the Record that `field` names.",
        );
        properties["within"] = described(
            local_id.clone(),
            "The hierarchy Record type. A member of one unit also reaches the Records of every unit below it. Needs `fields` and `membership`, and takes none of `field`, `claim`, `operator` and `value`.",
        );
        properties["fields"] = json!({
            "description": "With `within`, the reference fields that place a Record in the hierarchy. To read a Record, one of them must be in reach. To change one, every changed field must be in reach before and after.",
            "type": "array",
            "minItems": 1,
            "uniqueItems": true,
            "items": local_id
        });
        json!({
            "if": {"required": ["within"]},
            "then": {
                "required": ["within", "fields", "membership"],
                "properties": {
                    "field": false, "claim": false, "operator": false, "value": false
                }
            },
            "else": {
                "required": ["field"],
                "if": {"required": ["membership"]},
                "then": {"properties": {
                    "field": local_id, "claim": false, "operator": false, "value": false,
                    "within": false, "fields": false
                }},
                "else": direct
            }
        })
    } else {
        direct
    };
    shape["type"] = json!("object");
    shape["additionalProperties"] = json!(false);
    shape["properties"] = properties;
    schemars::Schema::try_from(shape).expect("the row boundary schema is an object")
}

impl<'de> Deserialize<'de> for RowBoundarySource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match RowBoundaryEntry::deserialize(deserializer)? {
            RowBoundaryEntry::Direct(boundary) => Ok(boundary),
            RowBoundaryEntry::Membership(_) => Err(Invalid::expected(
                "a claim or fixed-value entry",
                "Write exactly one of claim and value with the field and operator.",
            )
            .into_error()),
        }
    }
}

impl<'de> Deserialize<'de> for RowBoundaryEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Entry {
            #[serde(default, deserialize_with = "present")]
            field: Option<String>,
            #[serde(default, deserialize_with = "present")]
            claim: Option<String>,
            #[serde(default, deserialize_with = "present")]
            value: Option<RowBoundaryValue>,
            #[serde(default, deserialize_with = "present")]
            operator: Option<BoundaryOperator>,
            #[serde(default, deserialize_with = "present")]
            membership: Option<LocalId>,
            #[serde(default, deserialize_with = "present")]
            within: Option<LocalId>,
            #[serde(default, deserialize_with = "present")]
            fields: Option<Vec<String>>,
        }
        fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<T>, D::Error> {
            T::deserialize(deserializer).map(Some)
        }
        let entry = Entry::deserialize(deserializer)?;
        if let Some(within) = entry.within {
            let fields = entry.fields.unwrap_or_default();
            let invalid_anchor = entry.membership.is_none()
                || entry.claim.is_some()
                || entry.value.is_some()
                || entry.operator.is_some()
                || entry.field.is_some();
            let first_field = fields.first().cloned().unwrap_or_default();
            return Ok(Self::Membership(MembershipRowBoundarySource {
                field: first_field,
                membership: entry
                    .membership
                    .map(LocalId::into_string)
                    .unwrap_or_default(),
                within: Some(within.into_string()),
                fields,
                invalid_anchor,
            }));
        }
        if entry.fields.is_some() {
            return Err(Invalid::expected(
                "a claim, fixed-value, membership, or within row boundary",
                "Use fields only with within and membership.",
            )
            .into_error());
        }
        match (
            entry.field,
            entry.claim,
            entry.value,
            entry.operator,
            entry.membership,
        ) {
            (Some(field), Some(claim), None, Some(operator), None) => {
                Ok(Self::Direct(RowBoundarySource::for_claim(
                    field, claim, operator,
                )))
            }
            (Some(field), None, Some(value), Some(BoundaryOperator::Equals), None) => {
                Ok(Self::Direct(RowBoundarySource {
                    field,
                    operand: RowBoundaryOperand::Fixed { value },
                    operator: BoundaryOperator::Equals,
                }))
            }
            (Some(field), None, None, None, Some(membership)) => {
                Ok(Self::Membership(MembershipRowBoundarySource {
                    field: LocalId::new(field)
                        .map_err(Invalid::into_error)?
                        .into_string(),
                    membership: membership.into_string(),
                    within: None,
                    fields: Vec::new(),
                    invalid_anchor: false,
                }))
            }
            _ => Err(Invalid::expected(
                "a claim, fixed-value, membership, or within row boundary",
                "Write exactly one of claim, value, membership, or within+fields+membership. Use operator: equals for a fixed value.",
            )
            .into_error()),
        }
    }
}

/// A reference to a named list of row boundaries the file declares under
/// `rowBoundarySets`. It means the same as writing the set's boundaries here.
// The reader expands a reference into the set's boundaries before the typed
// model is decoded, so the compiler never holds one.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct RowBoundarySetReference {
    /// The identifier of a set declared under `rowBoundarySets` in the same file.
    #[allow(dead_code)]
    row_boundary_set: LocalId,
}

/// The rows a permission reaches: the keyword `unrestricted`, a list of at
/// least one row boundary, or a reference to a named list of them.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
pub(super) enum RowBoundaries {
    /// Reach every row.
    Unrestricted(Unrestricted<Rows>),
    /// Reach the rows bounded by every listed claim or membership entry.
    Listed(Listed<Vec<RowBoundaryEntry>, Rows>),
    /// Reach the rows bounded by every entry in a named set.
    // The reader expands the reference before decoding, so the typed model
    // only refuses it and never reads the identifier.
    Reference(#[allow(dead_code)] RowBoundarySetReference),
}

shape_union!(RowBoundaries { scalar => Unrestricted, list => Listed, mapping => Reference });

/// What an unexpanded reference means to the typed model: nothing it may
/// read. An empty list means every row, so a reference that reaches typed
/// decoding is refused and never read as one.
const UNRESOLVED_REFERENCE: &str = "a row boundary set reference that the reader expanded";
const UNRESOLVED_REFERENCE_ACTION: &str = "Declare the set under rowBoundarySets in the same file and read the file through the project reader.";

pub(super) fn required_scopes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<UniqueSet<String>, D::Error> {
    Ok(match RequiredScopes::deserialize(deserializer)? {
        RequiredScopes::Unrestricted(_) => UniqueSet::new(),
        RequiredScopes::Listed(Listed(scopes, _)) => scopes,
    })
}

pub(super) fn serialize_required_scopes<S: Serializer>(
    scopes: &UniqueSet<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if scopes.is_empty() {
        serializer.serialize_str(UNRESTRICTED)
    } else {
        scopes.serialize(serializer)
    }
}

type SplitRows = (Vec<RowBoundarySource>, Vec<MembershipRowBoundarySource>);

impl RowBoundaries {
    fn into_boundaries(self) -> Result<SplitRows, Invalid> {
        let entries = match self {
            Self::Unrestricted(_) => return Ok((Vec::new(), Vec::new())),
            Self::Listed(Listed(entries, _)) => entries,
            Self::Reference(_) => {
                return Err(Invalid::expected(
                    UNRESOLVED_REFERENCE,
                    UNRESOLVED_REFERENCE_ACTION,
                ))
            }
        };
        let mut claims = Vec::new();
        let mut memberships = Vec::new();
        for entry in entries {
            match entry {
                RowBoundaryEntry::Direct(direct) => claims.push(direct),
                RowBoundaryEntry::Membership(membership) => memberships.push(membership),
            }
        }
        Ok((claims, memberships))
    }

    fn from_boundaries(
        claims: Vec<RowBoundarySource>,
        memberships: Vec<MembershipRowBoundarySource>,
    ) -> Self {
        if claims.is_empty() && memberships.is_empty() {
            Self::Unrestricted(Unrestricted(PhantomData))
        } else {
            Self::Listed(Listed(
                claims
                    .into_iter()
                    .map(RowBoundaryEntry::Direct)
                    .chain(memberships.into_iter().map(RowBoundaryEntry::Membership))
                    .collect(),
                PhantomData,
            ))
        }
    }
}

impl Serialize for RowBoundaries {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unrestricted(_) => serializer.serialize_str(UNRESTRICTED),
            Self::Listed(Listed(entries, _)) => entries.serialize(serializer),
            Self::Reference(_) => Err(serde::ser::Error::custom(UNRESOLVED_REFERENCE)),
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AuthoredTargetPermission {
    /// The Record type the Action reaches. Naming it here does not let the caller read or
    /// change its Records outside the Action.
    record_type: String,
    row_boundaries: RowBoundaries,
}

macro_rules! target_permission {
    ($source:ident, $record_type:ident) => {
        impl TryFrom<AuthoredTargetPermission> for $source {
            type Error = Invalid;

            fn try_from(authored: AuthoredTargetPermission) -> Result<Self, Invalid> {
                let (row_boundaries, membership_row_boundaries) =
                    authored.row_boundaries.into_boundaries()?;
                Ok(Self {
                    $record_type: authored.record_type,
                    row_boundaries,
                    membership_row_boundaries,
                })
            }
        }

        impl From<$source> for AuthoredTargetPermission {
            fn from(source: $source) -> Self {
                Self {
                    record_type: source.$record_type,
                    row_boundaries: RowBoundaries::from_boundaries(
                        source.row_boundaries,
                        source.membership_row_boundaries,
                    ),
                }
            }
        }
    };
}

target_permission!(ActionTargetPermissionSource, entity);
target_permission!(ProposalTargetPermissionSource, record_type);

/// Declares a member that only narrows: a list of at least one item, omitted
/// when it narrows nothing. A scalar is refused with the same fix as an empty
/// list, so an author who writes `unrestricted` here is told to omit the
/// member.
macro_rules! narrowing_member {
    ($member:ident, $shapes:ident, $read:ident, $list:ty, $expected:literal, $action:literal) => {
        pub(super) enum $member {}

        impl Member for $member {
            const EXPECTED: &'static str = $expected;
            const ACTION: &'static str = $action;
        }

        enum $shapes {
            Scalar(Refused<$member>),
            Listed(Listed<$list, $member>),
        }

        shape_union!($shapes { scalar => Scalar, list => Listed });

        pub(super) fn $read<'de, D: Deserializer<'de>>(deserializer: D) -> Result<$list, D::Error> {
            Ok(match $shapes::deserialize(deserializer)? {
                $shapes::Scalar(Refused(never, _)) => match never {},
                $shapes::Listed(Listed(items, _)) => items,
            })
        }
    };
}

narrowing_member!(
    ProfilePurposes,
    ProfilePurposesShapes,
    profile_purposes,
    UniqueSet<String>,
    "a list of at least one purpose",
    "Omit requiredPurposes to accept every purpose, or list the purposes this profile accepts."
);

narrowing_member!(
    ProfileClients,
    ProfileClientsShapes,
    profile_clients,
    UniqueSet<String>,
    "a list of at least one OAuth client",
    "Omit requesterClients to accept every client, or list the OAuth clients whose tokens may select this profile."
);

narrowing_member!(
    RequirementScopes,
    RequirementScopesShapes,
    requirement_scopes,
    UniqueSet<String>,
    "a list of at least one scope",
    "Omit requiredScopes when the entity demands no scope of its profiles; an access requirement only narrows what a profile may grant."
);

narrowing_member!(
    RequiredFilters,
    RequiredFiltersShapes,
    required_filters,
    Vec<RequiredFilterSource>,
    "a list of at least one alternative set of fields",
    "Omit requiredFilters to let a list run without search criteria, or list the alternative sets of fields a list must pin."
);

narrowing_member!(
    RequirementPurposes,
    RequirementPurposesShapes,
    requirement_purposes,
    UniqueSet<String>,
    "a list of at least one purpose",
    "Omit allowedPurposes when the entity demands no purpose of its profiles; an access requirement only narrows what a profile may grant."
);

narrowing_member!(
    RequirementRows,
    RequirementRowsShapes,
    requirement_rows,
    Vec<RowBoundarySource>,
    "a list of at least one row boundary",
    "Omit rowBoundaries when the entity demands no row boundary of its profiles; an access requirement only narrows what a profile may grant."
);

narrowing_member!(
    RowBoundarySetRows,
    RowBoundarySetRowsShapes,
    row_boundary_set_rows,
    Vec<RowBoundaryEntry>,
    "a list of at least one row boundary",
    "List the row boundaries the set holds. A set is a reusable list, so it is never empty and never unrestricted: write unrestricted on the grant that reaches every row."
);

/// The schema of a record type's required row boundaries: a list of at least
/// one boundary, or a reference to a named set of them.
#[cfg(feature = "schema")]
struct RequirementRowBoundaries;

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RequirementRowBoundaries {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RequirementRowBoundaries".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let listed = generator.subschema_for::<Listed<Vec<RowBoundarySource>, RequirementRows>>();
        let reference = generator.subschema_for::<RowBoundarySetReference>();
        schemars::json_schema!({"anyOf": [listed, reference]})
    }
}

// The authored form of `AccessRequirementsSource`.
/// What every access profile must demand of its callers. A profile that does not is
/// refused. These requirements grant nothing.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "AccessRequirementsSource"))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AuthoredAccessRequirements {
    /// Every profile must require all these scopes. Requirements never grant access. Omit to demand no scope.
    #[serde(
        default,
        deserialize_with = "requirement_scopes",
        skip_serializing_if = "UniqueSet::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Listed<UniqueSet<String>, RequirementScopes>")
    )]
    required_scopes: UniqueSet<String>,
    /// Every profile must restrict purpose to a subset of these values. Omit to demand no purpose.
    #[serde(
        default,
        deserialize_with = "requirement_purposes",
        skip_serializing_if = "UniqueSet::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Listed<UniqueSet<String>, RequirementPurposes>")
    )]
    allowed_purposes: UniqueSet<String>,
    /// Every profile must include these exact field, verified-claim, and operator bindings. Omit to demand no row boundary.
    #[serde(
        default,
        deserialize_with = "requirement_rows",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "RequirementRowBoundaries"))]
    row_boundaries: Vec<RowBoundarySource>,
}

pub(super) fn access_requirements<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AccessRequirementsSource>, D::Error> {
    Ok(
        Option::<AuthoredAccessRequirements>::deserialize(deserializer)?.map(|authored| {
            AccessRequirementsSource {
                required_scopes: authored.required_scopes,
                allowed_purposes: authored.allowed_purposes,
                row_boundaries: authored.row_boundaries,
            }
        }),
    )
}

pub(super) fn serialize_access_requirements<S: Serializer>(
    requirements: &Option<AccessRequirementsSource>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    requirements
        .clone()
        .map(|requirements| AuthoredAccessRequirements {
            required_scopes: requirements.required_scopes,
            allowed_purposes: requirements.allowed_purposes,
            row_boundaries: requirements.row_boundaries,
        })
        .serialize(serializer)
}

// The authored form of `AccessProfileSource`, as a module writes it onto an
// entity. It reads the same sentinels a project profile does.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "AccessProfileSource"))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AuthoredModuleProfile {
    #[serde(deserialize_with = "super::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    id: String,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    description: Option<String>,
    /// Use this profile when a caller names none and more than one profile fits the
    /// request. Defaults to false.
    #[serde(default)]
    default: bool,
    /// The kind of caller this profile serves. A token of another kind is refused. Omit
    /// to serve callers of any kind that act for themselves. A delegated token needs
    /// `actorKind: agent`, and a token with a task grant needs a profile with
    /// `taskGrant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor_kind: Option<ActorKindSource>,
    /// The OAuth clients whose tokens may select this profile. Omit to accept every client.
    #[serde(
        default,
        deserialize_with = "profile_clients",
        skip_serializing_if = "UniqueSet::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Listed<UniqueSet<String>, ProfileClients>")
    )]
    requester_clients: UniqueSet<String>,
    /// Always refused here. Write `taskGrant` on a profile under the top-level
    /// `accessProfiles` of registry.yaml instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task_grant: Option<CompiledTaskGrantSource>,
    /// The token claim that names the caller. Every profile serves authenticated callers, so every profile names one.
    principal_claim: String,
    /// The scopes the verified token must carry: `unrestricted`, or a list of at least one scope, all of which must be present.
    #[serde(
        deserialize_with = "required_scopes",
        serialize_with = "serialize_required_scopes"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "RequiredScopes"))]
    required_scopes: UniqueSet<String>,
    /// The verified token's purpose must match one listed value. Omit to accept every purpose.
    #[serde(
        default,
        deserialize_with = "profile_purposes",
        skip_serializing_if = "UniqueSet::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Listed<UniqueSet<String>, ProfilePurposes>")
    )]
    required_purposes: UniqueSet<String>,
    /// Every request under the profile must carry a `Registry-Access-Reason` header.
    #[serde(default, skip_serializing_if = "super::is_false")]
    require_access_reason: bool,
    /// What the caller may do with the Records in its row reach. Anything not named is
    /// refused.
    operations: UniqueSet<Operation>,
    #[serde(default)]
    readable_fields: ReadableFields,
    /// Record attachment slots the profile may download. Requires `get`.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    readable_attachments: UniqueSet<String>,
    /// The stored fields the caller may set or change, by field id. A write that names
    /// any other field is refused.
    #[serde(default)]
    writable_fields: UniqueSet<String>,
    /// The fields the caller may filter by. Each must also be readable, and an encrypted
    /// field is refused.
    #[serde(default)]
    filterable_fields: UniqueSet<String>,
    /// What a caller must search by to get a `list`. One alternative must be met. Omit to
    /// let it list everything in its row reach. Refused in registry.yaml, where it
    /// belongs in a permission under `accessProfiles.*.permissions.records`.
    #[serde(
        default,
        deserialize_with = "required_filters",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Listed<Vec<RequiredFilterSource>, RequiredFilters>",
            length(max = crate::compiler::MAXIMUM_REQUIRED_FILTER_ALTERNATIVES)
        )
    )]
    required_filters: Vec<RequiredFilterSource>,
    /// The fields the caller may sort by. Each must also be readable, and an encrypted
    /// field is refused.
    #[serde(default)]
    sortable_fields: UniqueSet<String>,
    /// Let the caller search the Records on a map. Omit to refuse such queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spatial_queries: Option<SpatialQueryPermissionSource>,
    /// Which Records the profile reaches: `unrestricted`, or conditions that every Record
    /// must meet. Refused in registry.yaml, where it belongs in a permission under
    /// `accessProfiles.*.permissions.records`.
    row_boundaries: RowBoundaries,
    /// Consents that must all hold before the caller may read a Record. Refused in
    /// registry.yaml, where it belongs in a permission under
    /// `accessProfiles.*.permissions.records`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    require_consent: Vec<ConsentRequirementSource>,
    /// The lookups the caller may use to find one Record by exact values. Refused in
    /// registry.yaml, where it belongs in a permission under
    /// `accessProfiles.*.permissions.records`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lookups: Vec<LookupPermissionSource>,
    /// The related Records the caller may read starting from one of these. Refused in
    /// registry.yaml, where it belongs in a permission under
    /// `accessProfiles.*.permissions.records`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    read_paths: Vec<ReadPathPermissionSource<ReadableFields>>,
    /// Return the total number of matching Records when the caller asks for it. Defaults
    /// to false.
    #[serde(default, skip_serializing_if = "super::is_false")]
    allow_count: bool,
    /// Let the caller read earlier revisions, including values that were changed since.
    /// Refused without the `revisions` operation. Defaults to false.
    #[serde(default)]
    revision_access: bool,
    /// What the caller sees about how each revision came about, such as its reason and
    /// sources. Needs `revisionAccess`. Nothing is shown when left out.
    #[serde(
        default,
        deserialize_with = "super::unique_items",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueSet<ProvenanceFieldSource>")
    )]
    provenance_fields: Vec<ProvenanceFieldSource>,
    /// Let the caller export every Record in its row reach in bulk. Defaults to false.
    #[serde(default)]
    allow_data_export: bool,
}

impl TryFrom<AuthoredModuleProfile> for AccessProfileSource {
    type Error = Invalid;

    fn try_from(authored: AuthoredModuleProfile) -> Result<Self, Invalid> {
        let (row_boundaries, memberships) = authored.row_boundaries.into_boundaries()?;
        let (readable_fields, readable_fields_ceiling) = authored.readable_fields.into_parts();
        Ok(Self {
            id: authored.id,
            display: super::PresentationSource {
                label: authored.label,
                description: authored.description,
            },
            default: authored.default,
            actor_kind: authored.actor_kind,
            requester_clients: authored.requester_clients,
            acting_for: None,
            task_grant: authored.task_grant,
            principal_claim: authored.principal_claim,
            required_scopes: authored.required_scopes,
            required_purposes: authored.required_purposes,
            require_access_reason: authored.require_access_reason,
            operations: authored.operations,
            readable_fields,
            readable_fields_ceiling,
            readable_attachments: authored.readable_attachments,
            writable_fields: authored.writable_fields,
            filterable_fields: authored.filterable_fields,
            required_filters: authored.required_filters,
            sortable_fields: authored.sortable_fields,
            spatial_queries: authored.spatial_queries,
            row_boundaries,
            membership_boundaries: memberships
                .into_iter()
                .map(MembershipBoundarySource::Declared)
                .collect(),
            require_consent: authored.require_consent,
            lookups: authored.lookups,
            read_paths: authored.read_paths.into_iter().map(Into::into).collect(),
            allow_count: authored.allow_count,
            revision_access: authored.revision_access,
            provenance_fields: authored.provenance_fields,
            allow_data_export: authored.allow_data_export,
        })
    }
}

impl From<AccessProfileSource> for AuthoredModuleProfile {
    fn from(profile: AccessProfileSource) -> Self {
        Self {
            id: profile.id,
            label: profile.display.label,
            description: profile.display.description,
            default: profile.default,
            actor_kind: profile.actor_kind,
            requester_clients: profile.requester_clients,
            task_grant: profile.task_grant,
            principal_claim: profile.principal_claim,
            required_scopes: profile.required_scopes,
            required_purposes: profile.required_purposes,
            require_access_reason: profile.require_access_reason,
            operations: profile.operations,
            readable_fields: ReadableFields::from_parts(
                profile.readable_fields,
                profile.readable_fields_ceiling,
            ),
            readable_attachments: profile.readable_attachments,
            writable_fields: profile.writable_fields,
            filterable_fields: profile.filterable_fields,
            required_filters: profile.required_filters,
            sortable_fields: profile.sortable_fields,
            spatial_queries: profile.spatial_queries,
            row_boundaries: RowBoundaries::from_boundaries(
                profile.row_boundaries,
                profile
                    .membership_boundaries
                    .into_iter()
                    .map(|entry| match entry {
                        MembershipBoundarySource::Declared(entry) => entry,
                        MembershipBoundarySource::Expanded(entry) => MembershipRowBoundarySource {
                            field: entry.field,
                            membership: entry.membership_entity,
                            within: entry.within_hierarchy,
                            fields: entry.fields,
                            invalid_anchor: false,
                        },
                    })
                    .collect(),
            ),
            require_consent: profile.require_consent,
            lookups: profile.lookups,
            read_paths: profile.read_paths.into_iter().map(Into::into).collect(),
            allow_count: profile.allow_count,
            revision_access: profile.revision_access,
            provenance_fields: profile.provenance_fields,
            allow_data_export: profile.allow_data_export,
        }
    }
}

pub(super) fn module_access_profiles<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<AccessProfileSource>, D::Error> {
    registry_platform_yaml::id_keyed_by_local_id::<D, AuthoredModuleProfile>(deserializer)?
        .into_iter()
        .map(|profile| AccessProfileSource::try_from(profile).map_err(Invalid::into_error))
        .collect()
}

pub(super) fn serialize_module_access_profiles<S: Serializer>(
    profiles: &[AccessProfileSource],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let authored = profiles
        .iter()
        .cloned()
        .map(AuthoredModuleProfile::from)
        .collect::<Vec<_>>();
    registry_platform_yaml::serialize_id_keyed(&authored, serializer)
}

#[cfg(feature = "schema")]
pub(super) fn module_access_profiles_schema(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    registry_platform_yaml::id_keyed_schema::<AuthoredModuleProfile>(generator)
}

impl registry_platform_yaml::Identified for AuthoredModuleProfile {
    fn id(&self) -> &str {
        &self.id
    }
}

/// A profile's permissions written as anything but the mapping that groups
/// them.
pub(super) enum UngroupedPermissions {}

impl Member for UngroupedPermissions {
    const EXPECTED: &'static str = "a mapping with records, proposals, actions, and datasets";
    const ACTION: &'static str = "Group the permissions by what each names: write Record permissions under permissions.records, Proposal permissions under permissions.proposals, Action permissions under permissions.actions, and statistical dataset permissions under permissions.datasets. A profile that grants nothing omits permissions.";
}

enum PermissionsShapes {
    Scalar(Refused<UngroupedPermissions>),
    List(Refused<UngroupedPermissions>),
    Grouped(PermissionsSource),
}

shape_union!(PermissionsShapes { scalar => Scalar, list => List, mapping => Grouped });

/// Reads a profile's permissions. One list of permissions is refused with the
/// grouping named, so its author is told where each permission goes.
pub(super) fn permissions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<PermissionsSource, D::Error> {
    Ok(match PermissionsShapes::deserialize(deserializer)? {
        PermissionsShapes::Scalar(Refused(never, _))
        | PermissionsShapes::List(Refused(never, _)) => match never {},
        PermissionsShapes::Grouped(permissions) => permissions,
    })
}

// The authored form of `EntityPermissionSource`. It holds the row reach as
// written, so a permission that omits it is told what to write.
/// What a profile may do with the Records of one Record type.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "EntityPermissionSource"))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AuthoredEntityPermission {
    /// The Record type this permission covers. Write one permission for each Record type.
    #[serde(rename = "recordType")]
    entity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_for: Option<super::ActingForSource>,
    /// What the caller may do with the Records in its row reach. Anything not named is
    /// refused. `batch` also needs `create` or `patch`, `lookup` needs `lookups`, and
    /// `reference` must stand alone.
    operations: UniqueSet<Operation>,
    /// The fields the caller receives, by field id. A field left out is never returned,
    /// not even in the answer to the caller's own write.
    #[serde(default)]
    readable_fields: ReadableFields,
    /// Record attachment slots the profile may download. Requires `get`.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    readable_attachments: UniqueSet<String>,
    /// The stored fields the caller may set or change, by field id. A write that names
    /// any other field is refused.
    #[serde(default)]
    writable_fields: UniqueSet<String>,
    /// The fields the caller may filter by. Each must also be readable, and an encrypted
    /// field is refused.
    #[serde(default)]
    filterable_fields: UniqueSet<String>,
    /// What a caller must search by to get a `list`. One alternative must be met. Omit to
    /// let it list everything in its row reach.
    // `skip_serializing_if` keeps the schema from offering `[]`, a value the
    // member refuses, as its default.
    #[serde(
        default,
        deserialize_with = "required_filters",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Listed<Vec<RequiredFilterSource>, RequiredFilters>",
            length(max = crate::compiler::MAXIMUM_REQUIRED_FILTER_ALTERNATIVES)
        )
    )]
    required_filters: Vec<RequiredFilterSource>,
    /// The fields the caller may sort by. Each must also be readable, and an encrypted
    /// field is refused.
    #[serde(default)]
    sortable_fields: UniqueSet<String>,
    /// Let the caller search the Records on a map. Omit to refuse such queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spatial_queries: Option<SpatialQueryPermissionSource>,
    /// Row reach: `unrestricted`, or a list of at least one row boundary.
    #[serde(serialize_with = "serialize_entity_rows")]
    #[cfg_attr(feature = "schema", schemars(with = "RowBoundaries"))]
    row_boundaries: Option<RowBoundaries>,
    /// Consents that must all hold before the caller may read a Record. A person who
    /// withdraws one stops the next read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    require_consent: Vec<ConsentRequirementSource>,
    /// Let the caller find one Record by exact values instead of its id, one permission
    /// for each lookup. Needs the `lookup` operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    lookups: Vec<LookupPermissionSource>,
    /// The related Records the caller may read starting from one of these. The
    /// permissions and row boundaries of the related Record type are not applied, so each
    /// path states its own readable fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    read_paths: Vec<ReadPathPermissionSource<ReadableFields>>,
    /// Return the total number of matching Records when the caller asks for it. Needs
    /// `list` or `snapshot`. Defaults to false.
    #[serde(default, skip_serializing_if = "super::is_false")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = false)))]
    allow_count: bool,
    /// Let the caller read earlier revisions, including values that were changed since.
    /// The `revisions` operation and `provenanceFields` need it. Refused without the
    /// `revisions` operation. Defaults to false.
    #[serde(default)]
    revision_access: bool,
    /// What the caller sees about how each revision came about, such as its reason and
    /// sources. Needs `revisionAccess`. Nothing is shown when left out.
    #[serde(
        default,
        deserialize_with = "super::unique_items",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueSet<ProvenanceFieldSource>", extend("default" = []))
    )]
    provenance_fields: Vec<ProvenanceFieldSource>,
    /// Let the caller export every Record in its row reach in bulk. Needs `list` and
    /// readable fields, and is refused beside `requiredFilters`. Defaults to false.
    #[serde(default)]
    allow_data_export: bool,
}

fn serialize_entity_rows<S: Serializer>(
    rows: &Option<RowBoundaries>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match rows {
        Some(RowBoundaries::Unrestricted(_)) => serializer.serialize_str(UNRESTRICTED),
        Some(RowBoundaries::Listed(Listed(rows, _))) => rows.serialize(serializer),
        Some(RowBoundaries::Reference(_)) => Err(serde::ser::Error::custom(UNRESOLVED_REFERENCE)),
        None => serializer.serialize_none(),
    }
}

impl TryFrom<AuthoredEntityPermission> for EntityPermissionSource {
    type Error = Invalid;

    fn try_from(authored: AuthoredEntityPermission) -> Result<Self, Invalid> {
        let Some(row_boundaries) = authored.row_boundaries else {
            return Err(Invalid::expected(
                "an entity permission with rowBoundaries",
                "Declare rowBoundaries on the permission: list the row boundaries that bind rows to the caller's claims, or write unrestricted to reach every row.",
            ));
        };
        let (readable_fields, readable_fields_ceiling) = authored.readable_fields.into_parts();
        let (row_boundaries, membership_row_boundaries) = row_boundaries.into_boundaries()?;
        Ok(Self {
            entity: authored.entity,
            acting_for: authored.acting_for,
            operations: authored.operations,
            readable_fields,
            readable_fields_ceiling,
            readable_attachments: authored.readable_attachments,
            writable_fields: authored.writable_fields,
            filterable_fields: authored.filterable_fields,
            required_filters: authored.required_filters,
            sortable_fields: authored.sortable_fields,
            spatial_queries: authored.spatial_queries,
            row_boundaries,
            membership_row_boundaries,
            require_consent: authored.require_consent,
            lookups: authored.lookups,
            read_paths: authored.read_paths.into_iter().map(Into::into).collect(),
            allow_count: authored.allow_count,
            revision_access: authored.revision_access,
            provenance_fields: authored.provenance_fields,
            allow_data_export: authored.allow_data_export,
        })
    }
}

impl From<EntityPermissionSource> for AuthoredEntityPermission {
    fn from(source: EntityPermissionSource) -> Self {
        Self {
            entity: source.entity,
            acting_for: source.acting_for,
            operations: source.operations,
            readable_fields: ReadableFields::from_parts(
                source.readable_fields,
                source.readable_fields_ceiling,
            ),
            readable_attachments: source.readable_attachments,
            writable_fields: source.writable_fields,
            filterable_fields: source.filterable_fields,
            required_filters: source.required_filters,
            sortable_fields: source.sortable_fields,
            spatial_queries: source.spatial_queries,
            row_boundaries: Some(RowBoundaries::from_boundaries(
                source.row_boundaries,
                source.membership_row_boundaries,
            )),
            require_consent: source.require_consent,
            lookups: source.lookups,
            read_paths: source.read_paths.into_iter().map(Into::into).collect(),
            allow_count: source.allow_count,
            revision_access: source.revision_access,
            provenance_fields: source.provenance_fields,
            allow_data_export: source.allow_data_export,
        }
    }
}

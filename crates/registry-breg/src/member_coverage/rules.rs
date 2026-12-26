// SPDX-License-Identifier: Apache-2.0
//! The reviewed lists that say how each member of the model counts. A type and
//! a member have the names of the Rust model type and its JSON member.
//!
//! A project that rehearses a feature for the first time also brings the names
//! of that feature into [`NAMES`] and [`FREE_VALUES`].

/// Names that the author chose and names that the compiler derives from them.
/// The value does not count, and any allowed request exercises the member. An
/// [`super::engine_name`] and an empty text count, and a request must name them.
pub(super) const NAMES: &[(&str, &[&str])] = &[
    // Ids, names and codes that the author chose, and the package version.
    ("AccessProfileSource", &["id"]),
    ("CompiledAccessProfileDisplay", &["id"]),
    (
        "CompiledAction",
        &["apiName", "id", "resultEffects", "sourceModule"],
    ),
    ("CompiledActionAccessEntry", &["actionId", "profileIds"]),
    ("CompiledActionInput", &["apiName", "id"]),
    ("CompiledActionPermission", &["profileId"]),
    ("CompiledActionRoute", &["accessProfiles", "actionId"]),
    ("CompiledActionTargetPermission", &["recordType"]),
    ("CompiledActionTargetUse", &["recordType"]),
    ("CompiledActionTargetUseSource", &["effect", "input"]),
    ("CompiledCommitGuard", &["input", "recordType"]),
    ("CompiledDatasetSource", &["id"]),
    (
        "CompiledEntity",
        &[
            "apiName",
            "id",
            "indexes",
            "primaryDataset",
            "route",
            "sourceModule",
        ],
    ),
    (
        "CompiledEntityModuleOrigins",
        &[
            "accessProfiles",
            "constraints",
            "derivedRelations",
            "fields",
            "hooks",
            "indexes",
            "lookups",
            "readPaths",
        ],
    ),
    ("CompiledField", &["id"]),
    ("CompiledLogicalField", &["apiName", "id"]),
    ("CompiledMembershipBoundary", &["field"]),
    ("CompiledMetadataEntity", &["id", "route"]),
    (
        "CompiledMetadataEntry",
        &["accessProfile", "responseRecordType"],
    ),
    ("CompiledMetadataInventory", &["registryId", "version"]),
    ("CompiledModuleIdentity", &["id", "version"]),
    ("CompiledPlanEffect", &["id"]),
    (
        "CompiledPlanFunction",
        &["boundInputs", "id", "sourceModule"],
    ),
    (
        "CompiledPlanFunctionWrite",
        &["fields", "id", "targetFromInput", "targetRecordType"],
    ),
    ("CompiledPlanMutation", &["field"]),
    ("CompiledPlanTarget", &["recordType"]),
    ("CompiledPlanTargetBinding", &["input"]),
    (
        "CompiledPlanValue",
        &["effect", "input", "target_entity_id"],
    ),
    ("CompiledQueryFilterField", &["field"]),
    (
        "CompiledQueryOperation",
        &["processingFields", "profileId", "recordType"],
    ),
    ("CompiledQuerySortField", &["field"]),
    (
        "CompiledRelationship",
        &["fieldId", "name", "sourceRecordType", "targetRecordType"],
    ),
    ("CompiledSelectorProfile", &["id"]),
    ("CompiledSourceRelation", &["recordType", "storedFields"]),
    ("CompiledStoredField", &["apiName", "id"]),
    ("ConstraintSource", &["fields", "id"]),
    ("DisplaySource", &["titleField"]),
    (
        "EffectiveModel",
        &["defaultLanguage", "moduleOrder", "registryId", "version"],
    ),
    ("FieldTypeSource", &["target", "vocabulary"]),
    ("LookupPermissionSource", &["selector"]),
    (
        "MembershipBoundarySource",
        &[
            "activeField",
            "field",
            "membershipKeyField",
            "principalField",
        ],
    ),
    (
        "MembershipDeclarationSource",
        &["active", "key", "principal"],
    ),
    ("Predicate", &["field"]),
    ("RowBoundarySource", &["field"]),
    // Ids and names of Proposals, reviews, hooks and generated identifiers.
    ("CompiledEventDelivery", &["destinationId", "eventId", "id"]),
    ("CompiledEventOwner", &["action", "recordType"]),
    ("CompiledGeneratedIdentifier", &["prefix"]),
    ("CompiledHookSource", &["id"]),
    ("CompiledProposalHook", &["destinationId", "id"]),
    ("CompiledProposalPermission", &["profileId"]),
    ("CompiledProposalTargetPermission", &["recordType"]),
    ("CompiledReviewAuthoritySource", &["id"]),
    ("CompiledSystemApplyGrant", &["actionId"]),
    ("HookHandlerSource", &["destinationId"]),
    ("ProposalReviewContextSource", &["id"]),
    // The member `mode` beside it decides whether the engine applies a Proposal itself.
    ("CompiledProposalApplication", &["maximumAttempts"]),
    // The member `operation` beside them decides what the engine may do.
    (
        "CompiledSystemApplyTarget",
        &["fields", "readFields", "recordType"],
    ),
    // Ids, names and IRIs of a published catalogue.
    ("CompiledManifestAuthority", &["id", "iri", "name"]),
    ("CompiledManifestDataService", &["iri", "servesDatasets"]),
    (
        "CompiledManifestDataset",
        &["effectiveAccessProfile", "entities", "iri"],
    ),
    (
        "CompiledManifestDistribution",
        &["accessService", "dataset", "iri"],
    ),
    (
        "CompiledManifestProjection",
        &["accessProfile", "canonicalBaseIri", "entityDatasets"],
    ),
    (
        "CompiledManifestPublicService",
        &["competentAuthority", "dataServices", "iri", "produces"],
    ),
    (
        "ManifestProjectionCatalogSource",
        &["baseUrl", "conformsTo"],
    ),
    (
        "ManifestProjectionDataServiceSource",
        &[
            "conformsTo",
            "endpointDescription",
            "endpointUrl",
            "id",
            "iri",
            "servesDatasets",
        ],
    ),
    (
        "ManifestProjectionDatasetSource",
        &["accessProfile", "id", "iri", "owner", "version"],
    ),
    (
        "ManifestProjectionDistributionSource",
        &["accessService", "accessUrl", "dataset", "id", "mediaType"],
    ),
    ("ManifestProjectionEntitySource", &["conceptUri", "id"]),
    (
        "ManifestProjectionFieldSource",
        &[
            "concepts",
            "id",
            "relationshipConceptUri",
            "relationshipRole",
        ],
    ),
    ("ManifestProjectionIdentifierSource", &["field"]),
    (
        "ManifestProjectionPublicServiceSource",
        &["competentAuthority", "id"],
    ),
    ("ManifestProjectionPublisherSource", &["id", "iri", "name"]),
    ("ManifestProjectionVocabularySource", &["id", "schemeIri"]),
    // Names, routes and digests that the compiler derives from them.
    (
        "CompiledAction",
        &["conditionRoute", "definitionRevision", "route"],
    ),
    ("CompiledActionAccessEntry", &["routeId"]),
    ("CompiledActionRoute", &["id", "path"]),
    ("CompiledEntity", &["definitionRevision", "physicalTable"]),
    (
        "CompiledEventDelivery",
        &[
            "dataSchema",
            "dataSchemaArtifactPath",
            "dataSchemaFingerprint",
            "maximumPayloadBytes",
        ],
    ),
    ("CompiledField", &["physicalName"]),
    ("CompiledLogicalField", &["sqlName"]),
    (
        "CompiledMembershipBoundary",
        &[
            "activeColumn",
            "membershipKeyColumn",
            "membershipTable",
            "principalColumn",
            "validFromColumn",
            "validUntilColumn",
        ],
    ),
    ("CompiledMetadataEntity", &["schemaPath"]),
    ("CompiledMetadataEntry", &["routeId"]),
    ("CompiledModuleIdentity", &["digest"]),
    ("CompiledPlanEffect", &["dependsOn"]),
    ("CompiledPlanFunction", &["scriptSha256"]),
    ("CompiledQueryOperation", &["id", "routeId"]),
    ("CompiledSourceRelation", &["sqlName"]),
    ("CompiledStoredField", &["physicalName", "sqlName"]),
    ("CompiledSystemApplyGrant", &["actionRevision", "revision"]),
    (
        "EntityPhysicalNames",
        &["constraints", "fields", "indexes", "policies", "table"],
    ),
];

/// Members whose value does not count, but which a request must exercise. An
/// [`super::engine_name`] and an empty text count here too.
///
/// Every other member counts with its value, so a member that is missing here and
/// in [`NAMES`] can only make the answer stricter.
pub(super) const FREE_VALUES: &[(&str, &[&str])] = &[
    // The profile that the engine uses when the caller names none.
    ("CompiledActionAccessEntry", &["defaultProfileId"]),
    ("CompiledActionRoute", &["defaultAccessProfile"]),
    // Which fields, callers and rows a rule selects.
    (
        "AccessProfileSource",
        &[
            "filterableFields",
            "principalClaim",
            "readableFields",
            "requesterClients",
            "requiredPurposes",
            "requiredScopes",
            "sortableFields",
            "writableFields",
        ],
    ),
    (
        "CompiledActionPermission",
        &[
            "principalClaim",
            "requesterClients",
            "requiredPurposes",
            "requiredScopes",
            "results",
        ],
    ),
    ("CompiledActionTargetUse", &["fields"]),
    ("CompiledMembershipBoundary", &["membershipRecordType"]),
    ("CompiledMetadataEntry", &["readableFields"]),
    ("CompiledPlanFunctionWrite", &["requiredFields"]),
    (
        "CompiledProposalPermission",
        &[
            "principalClaim",
            "readableContextFields",
            "readableInputs",
            "requesterClients",
            "requiredPurposes",
            "requiredScopes",
        ],
    ),
    (
        "CompiledQueryOperation",
        &["projectionFields", "requiredFilters", "selectorFields"],
    ),
    ("CompiledSelectorProfile", &["fields"]),
    ("MembershipBoundarySource", &["membershipRecordType"]),
    ("MembershipDeclarationSource", &["profiles"]),
    ("ProposalContextValueSource", &["field", "input"]),
    ("RequiredFilterSource", &["fields"]),
    ("RowBoundarySource", &["claim"]),
    // Which values a rule accepts, and what a refusal says.
    ("CompiledActionInput", &["pattern"]),
    ("CompiledField", &["pattern"]),
    ("CompiledPlanFunction", &["refusals"]),
    ("CompiledPlanValue", &["value"]),
    (
        "FieldTypeSource",
        &["maximumLength", "minimumLength", "values"],
    ),
    ("Predicate", &["equals", "input"]),
    // Between which moments a membership or a Record counts.
    ("CompiledQueryTemporalBinding", &["endField", "startField"]),
    ("CompiledTemporal", &["endField", "startField"]),
    (
        "MembershipBoundarySource",
        &["validFromField", "validUntilField"],
    ),
    ("MembershipValiditySource", &["from", "until"]),
    // Which fields a constraint compares, and with what.
    (
        "ConstraintSource",
        &[
            "endField",
            "field",
            "maximum",
            "minimum",
            "scopeFields",
            "startField",
            "values",
        ],
    ),
    // Why a commit guard refuses, and which references a script may write.
    ("CompiledCommitGuard", &["reason"]),
    (
        "CompiledPlanReferenceSources",
        &["createEntities", "inputs"],
    ),
    // Which approval counts.
    ("CompiledProposalReview", &["authority", "source"]),
    ("PolicySelection", &["id"]),
    // Which data an event carries.
    ("CompiledEventDelivery", &["projectionFields"]),
    ("CompiledHookSource", &["projection"]),
    // Where a generated identifier is unique, and how long it is.
    ("CompiledGeneratedIdentifier", &["scope"]),
    (
        "CompiledGeneratedIdentifierStrategy",
        &["length", "minimumDigits"],
    ),
    // How much a script may compute.
    (
        "CompiledPlanFunctionLimits",
        &["maximumOperations", "maximumOutputBytes"],
    ),
];

/// A type, its member, one value that counts by itself, and the name that every
/// other value counts under. A request must always name the one value, also of a
/// member in [`NAMES`].
pub(super) const TWO_VALUES: &[(&str, &str, &str, &str)] = &[
    // The zone decides which day "today" is. A project in UTC says nothing about a
    // zone with an offset or with summer time. A zone such as `Etc/UTC` counts
    // as another zone, so the listed project needs one that differs from UTC.
    ("EffectiveModel", "timezone", "UTC", "(another zone)"),
    // With one attempt, the first failure blocks the Proposal. A Proposal that
    // was applied does not show that.
    (
        "CompiledProposalApplication",
        "maximumAttempts",
        "1",
        "(several)",
    ),
];

/// Lists that count as `one` or `several`: either every item must hold or any item
/// is enough, and one item does not show which. A free item does not count again.
pub(super) const COUNTED_LISTS: &[(&str, &[&str])] = &[
    (
        "AccessProfileSource",
        &[
            "membershipBoundaries",
            "requesterClients",
            "requireConsent",
            "requiredFilters",
            "requiredPurposes",
            "requiredScopes",
            "rowBoundaries",
        ],
    ),
    (
        "AccessRequirementsSource",
        &["allowedPurposes", "requiredScopes", "rowBoundaries"],
    ),
    ("CompiledAction", &["commitEvidence", "requires"]),
    (
        "CompiledActionPermission",
        &["requesterClients", "requiredPurposes", "requiredScopes"],
    ),
    (
        "CompiledActionTargetPermission",
        &["membershipBoundaries", "rowBoundaries"],
    ),
    (
        "CompiledEntity",
        &[
            "consentRequirements",
            "disclosureConditions",
            "membershipBoundaries",
        ],
    ),
    (
        "CompiledProposalPermission",
        &["requesterClients", "requiredPurposes", "requiredScopes"],
    ),
    (
        "CompiledProposalTargetPermission",
        &["membershipBoundaries", "rowBoundaries"],
    ),
    ("CompiledQueryOperation", &["requiredFilters"]),
    ("CompiledRequiredFilter", &["fields"]),
    ("ConstraintSource", &["scopeFields"]),
    ("Predicate", &["allOf", "anyOf"]),
    ("RequiredFilterSource", &["fields"]),
];

/// Claim names. One that equals the `principalClaim` of its profile names the
/// caller, and counts as that.
pub(super) const CLAIMS: &[(&str, &[&str])] = &[
    ("LookupPermissionSource", &["claimMapping"]),
    ("RowBoundarySource", &["claim"]),
];

/// Members that leave the rest out of an answer and never refuse a request. Only an
/// allowed request whose answer lacks something exercises them.
pub(super) const ANSWER_FILTERS: &[(&str, &[&str])] = &[
    (
        "AccessProfileSource",
        &["provenanceFields", "readableFields"],
    ),
    ("CompiledActionPermission", &["results"]),
    ("CompiledMetadataEntry", &["readableFields"]),
    (
        "CompiledProposalPermission",
        &["readableAttachments", "readableForms", "readableInputs"],
    ),
    ("CompiledQueryOperation", &["projectionFields"]),
    ("DisclosureWithhold", &["fields"]),
    ("ExternalLinkPermissionSource", &["readableFields"]),
    ("ReadPathPermissionSource", &["readableFields"]),
];

/// Members that leave the rest out of an event, as [`ANSWER_FILTERS`] do for an
/// answer.
pub(super) const EVENT_FILTERS: &[(&str, &[&str])] = &[
    ("CompiledEventDelivery", &["projectionFields"]),
    ("CompiledHookSource", &["projection"]),
];

/// Limits of a value. The first limit that fails ends the check, so a refused
/// request exercises only one of them. A limit of an Action input and the same one
/// of a field are two when they stand in two types.
pub(super) const LIMITS: &[(&str, &[&str])] = &[
    ("CompiledActionInput", &["pattern"]),
    ("CompiledField", &["pattern"]),
    ("ConstraintSource", &["maximum", "minimum", "values"]),
    (
        "FieldTypeSource",
        &[
            "bbox",
            "maximum",
            "maximumLength",
            "minimum",
            "minimumLength",
            "values",
        ],
    ),
];

/// Field types that only say how a predicate compares a field. Their [`LIMITS`]
/// refuse nothing, because the engine reads the kind of value from them and no more.
/// The types of a script write do not belong here: the engine checks the value
/// against them.
pub(super) const COMPARED_TYPES: &[(&str, &[&str])] = &[
    ("CompiledCommitGuard", &["fieldTypes"]),
    ("CompiledTimerPredicate", &["fieldTypes"]),
];

/// Values that the engine sets, or that nothing reads. The value counts, and any
/// allowed request exercises the member.
pub(super) const ENGINE_VALUES: &[(&str, &[&str])] = &[
    (
        "CompiledAction",
        &[
            "maximumFieldMutations",
            "maximumSnapshotBytes",
            "maximumTargets",
        ],
    ),
    (
        "CompiledEventDelivery",
        &[
            "attemptTimeoutMs",
            "exponentialBackoffMultiplier",
            "initialBackoffMs",
            "maximumAttempts",
            "maximumBackoffMs",
            "retryDelaysMs",
        ],
    ),
    (
        "CompiledPlanFunction",
        &["abi", "entrypoint", "rhaiVersion"],
    ),
    (
        "CompiledPlanFunctionLimits",
        &[
            "maximumArrayItems",
            "maximumCallDepth",
            "maximumExpressionDepth",
            "maximumMapEntries",
            "maximumModules",
            "maximumSourceBytes",
            "maximumStringBytes",
        ],
    ),
    (
        "CompiledQueryOperation",
        &["maxPageSize", "stableTieBreaker"],
    ),
    // A copy that nothing reads. `compile_metadata_inventory` writes it, and
    // neither `metadata_entry_for_surface` nor `registry_metadata` looks at it. A
    // history read takes the member from the access profile (`RevisionReadPlan`),
    // where it is one of the [`ANSWER_FILTERS`].
    ("CompiledMetadataEntry", &["provenanceFields"]),
];

/// Members that restrict something. A member that is left out, empty or `false`
/// is not simply unused when it is listed here: it may allow more, so a request
/// must name it. The comment above each group gives the reason. A later member
/// that restricts something, or whose effect is not clear, belongs here too.
pub(super) const RESTRICTIONS: &[(&str, &[&str])] = &[
    // Without it, more callers may use the permission.
    (
        "AccessProfileSource",
        &[
            "actingFor",
            "actorKind",
            "principalClaim",
            "requesterClients",
            "requireAccessReason",
            "requireConsent",
            "requiredPurposes",
            "requiredScopes",
            "taskGrant",
        ],
    ),
    (
        "AccessRequirementsSource",
        &["allowedPurposes", "requiredScopes"],
    ),
    (
        "CompiledActionPermission",
        &[
            "actingFor",
            "actorKind",
            "principalClaim",
            "requesterClients",
            "requireAccessReason",
            "requiredPurposes",
            "requiredScopes",
            "taskGrant",
        ],
    ),
    (
        "CompiledProposalPermission",
        &[
            "actingFor",
            "actorKind",
            "attests",
            "party",
            "principalClaim",
            "requesterClients",
            "requireAccessReason",
            "requiredPurposes",
            "requiredScopes",
            "reviewAuthority",
            "taskGrant",
        ],
    ),
    // Without it, a caller reaches more rows, or for a longer time.
    (
        "AccessProfileSource",
        &["membershipBoundaries", "requiredFilters", "rowBoundaries"],
    ),
    ("AccessRequirementsSource", &["rowBoundaries"]),
    (
        "CompiledActionTargetPermission",
        &["membershipBoundaries", "rowBoundaries"],
    ),
    (
        "CompiledConsentRecord",
        &["maximumDurationDays", "refusals", "revokes", "untilColumn"],
    ),
    (
        "CompiledEntity",
        &[
            "accessRequirements",
            "consentRequirements",
            "disclosureConditions",
            "membershipBoundaries",
        ],
    ),
    (
        "CompiledMembershipBoundary",
        &["validFromColumn", "validUntilColumn"],
    ),
    (
        "CompiledProposalTargetPermission",
        &["membershipBoundaries", "rowBoundaries"],
    ),
    ("CompiledQueryOperation", &["requiredFilters"]),
    ("CompiledRequiredFilter", &["fields", "minimumLength"]),
    ("LookupPermissionSource", &["claimMapping"]),
    (
        "MembershipBoundarySource",
        &["validFromField", "validUntilField"],
    ),
    ("MembershipDeclarationSource", &["validity"]),
    ("MembershipValiditySource", &["from", "until"]),
    ("RequiredFilterSource", &["fields", "minimumLength"]),
    // Without it, more is disclosed or less is protected.
    ("CompiledDerivedField", &["encryption"]),
    ("CompiledEntity", &["accessLog"]),
    ("CompiledEventDelivery", &["when"]),
    ("CompiledField", &["encryption"]),
    ("CompiledHookSource", &["when"]),
    ("CompiledLogicalField", &["encryption"]),
    ("CompiledStatisticalDataset", &["sumDisclosure"]),
    ("CompiledStoredField", &["encryption"]),
    ("DisclosureWithhold", &["fields"]),
    (
        "EventConditionSource",
        &["after", "before", "changed", "changedAny"],
    ),
    (
        "ManifestProjectionDatasetSource",
        &["classificationCeiling"],
    ),
    // Without it, more writes are accepted.
    ("AdditionSlotSource", &["contentTypes"]),
    (
        "CompiledAction",
        &["approval", "commitEvidence", "evidence", "requires"],
    ),
    ("CompiledActionAttachment", &["contentTypes"]),
    (
        "CompiledActionInput",
        &[
            "allowedWhen",
            "derivedAllowedWhen",
            "derivedRequiredWhen",
            "pattern",
            "required",
            "requiredWhen",
        ],
    ),
    ("CompiledActionTargetUse", &["conditionRequired"]),
    ("CompiledAttachmentPromotion", &["contentTypes"]),
    ("CompiledAttachmentSlot", &["contentTypes", "required"]),
    ("CompiledBlindIndex", &["unique"]),
    ("CompiledChangeControl", &["requiredFor"]),
    ("CompiledCommitEvidence", &["subjects"]),
    ("CompiledCommitEvidenceSubject", &["selectors"]),
    ("CompiledCommitGuard", &["revisionUnchanged", "when"]),
    ("CompiledEntity", &["changeControl", "constraints"]),
    (
        "CompiledField",
        &[
            "allowedWhen",
            "generate",
            "pattern",
            "required",
            "requiredWhen",
        ],
    ),
    ("CompiledPlanFunctionWrite", &["requiredFields"]),
    ("CompiledProposalPermission", &["writableInputs"]),
    ("CompiledProposalPolicy", &["submitGuards"]),
    ("CompiledRecordAttachmentSlot", &["contentTypes"]),
    ("CompiledStoredField", &["required"]),
    ("CompiledSubmitGuards", &["identity"]),
    ("CompiledTimer", &["notAfter"]),
    ("ConstraintSource", &["maximum", "minimum"]),
    ("FieldTypeSource", &["bbox", "maximum", "minimum", "values"]),
    // Without it, any version of the review policy counts. A pinned review policy is
    // compared by value, because the requests do not show that a lost pin is noticed.
    ("PolicySelection", &["digest", "version"]),
    // `isNull: false` asks for a value, and an empty list can match everything.
    ("Predicate", &["allOf", "anyOf", "in", "isNull"]),
    // Not decided: it is not clear which setting allows more.
    ("CompiledActionPermission", &["targets"]),
    ("CompiledBlindIndex", &["normalization"]),
    ("CompiledMembershipBoundary", &["fields"]),
    ("CompiledPlanFunction", &["limits"]),
    ("CompiledProposalPermission", &["targets"]),
    ("CompiledProposalPolicy", &["subject"]),
    ("CompiledStatisticalDimension", &["includeUnknown"]),
    ("CompiledStatisticalExactReads", &["readers"]),
    ("CompiledStatisticalReleases", &["readers"]),
    ("CompiledStatisticalValidity", &["lastDay", "until"]),
    ("CompiledTemporal", &["lastDay"]),
    ("CompiledTimer", &["when"]),
    ("ConstraintSource", &["activeOnly", "when"]),
    ("MembershipBoundarySource", &["fields"]),
];

/// Labels for people. A text does not count at all, whether it is there or not, nor
/// does a text in several languages.
pub(super) const LABELS: &[(&str, &[&str])] = &[
    ("AccessProfileSource", &["display"]),
    ("CompiledAccessProfileDisplay", &["display"]),
    ("CompiledCommitGuard", &["label"]),
    ("DisplaySource", &["description", "label"]),
    ("ManifestProjectionCatalogSource", &["description", "title"]),
    (
        "ManifestProjectionDataServiceSource",
        &["description", "title"],
    ),
    ("ManifestProjectionDatasetSource", &["description", "title"]),
    (
        "ManifestProjectionDistributionSource",
        &["description", "title"],
    ),
    ("ManifestProjectionEntitySource", &["description", "title"]),
    ("ManifestProjectionPublicServiceSource", &["title"]),
    ("ManifestProjectionVocabularyConceptSource", &["label"]),
    ("PresentationSource", &["description", "label"]),
];

/// The types whose members do not decide who may do or see something, or
/// whether a write is accepted. An entry of any other type decides access.
pub(super) const TYPES_WITHOUT_ACCESS: &[&str] = &[
    // The parts of the model, each of which has its own type.
    "CompiledEventDeliveryInventory",
    "CompiledMetadataEntity",
    "CompiledMetadataInventory",
    "CompiledQueryInventory",
    "PhysicalNameInventory",
    // Names of Records, fields, relations, published services and database
    // objects, and labels.
    "CompiledAccessProfileDisplay",
    "CompiledDatasetSource",
    "ManifestProjectionDataServiceSource",
    "ManifestProjectionPublicServiceSource",
    "CompiledRelationship",
    "CompiledSourceRelation",
    "DisplaySource",
    "EntityPhysicalNames",
    "PresentationSource",
    // Where the project declares something.
    "CompiledEntityModuleOrigins",
    "CompiledModuleIdentity",
    // How much a script may compute.
    "CompiledPlanFunctionLimits",
];

/// The name that an operator knows for what an entry is about. The first row
/// whose member is on the path of the entry gives it. A name that ends in `{}`
/// also shows the value of the entry, and its row counts only for the last member
/// of the path.
pub(super) const FEATURES: &[(&str, &str)] = &[
    // Whole features, whatever stands inside.
    ("manifestProjection", "catalogue projection"),
    ("statisticalDatasets", "statistics"),
    ("externalViews", "external views"),
    ("externalLinkFields", "external views"),
    ("execution", "Proposals"),
    ("timers", "timers"),
    ("eventDeliveryInventory", "event hooks"),
    ("hooks", "event hooks"),
    ("evidence", "Evidence"),
    ("commitEvidence", "Evidence"),
    ("consentIssuer", "consent"),
    ("consentRecord", "consent"),
    ("consentRequirements", "consent"),
    ("requireConsent", "consent"),
    ("accessLog", "access log"),
    ("recipients", "recipients"),
    ("reviewAuthorities", "review authorities"),
    ("moduleClosure", "modules"),
    ("moduleOrder", "modules"),
    ("moduleOrigins", "modules"),
    ("sourceModule", "modules"),
    ("derivedFields", "derived fields"),
    ("derivedRelations", "derived fields"),
    ("geojson", "spatial queries"),
    ("spatial", "spatial queries"),
    ("spatialQueries", "spatial queries"),
    ("temporal", "periods of validity"),
    ("validTimeRole", "periods of validity"),
    ("changeControl", "change control"),
    ("disclosureConditions", "disclosure conditions"),
    ("attachments", "attachments"),
    ("readableAttachments", "attachments"),
    ("batch", "batch writes"),
    ("eventRecord", "event records"),
    ("hierarchy", "hierarchies"),
    ("withinHierarchy", "hierarchies"),
    ("membership", "memberships"),
    ("membershipBoundaries", "memberships"),
    ("readPath", "read paths"),
    ("readPaths", "read paths"),
    ("encryption", "encrypted fields"),
    ("generate", "generated identifiers"),
    ("taskGrant", "task grants"),
    ("mandateChecks", "right to check mandates"),
    // Settings of an access profile or an Action.
    ("accessRequirements", "access requirements"),
    ("actingFor", "acting for another person"),
    ("actorKind", "actor kind {}"),
    ("allowCount", "counts"),
    ("allowDataExport", "data export"),
    ("default", "default access profile"),
    ("defaultAccessProfile", "default access profile"),
    ("defaultProfileId", "default access profile"),
    ("principalClaim", "principal claim"),
    ("provenanceFields", "provenance"),
    ("requesterClients", "client list {}"),
    ("requireAccessReason", "access reason"),
    ("requiredFilters", "required filters {}"),
    ("requiredPurposes", "required purposes {}"),
    ("requiredScopes", "required scopes {}"),
    ("revisionAccess", "Record history"),
    ("rowBoundaries", "row boundaries {}"),
    ("claim", "row boundaries"),
    ("operator", "row boundaries"),
    ("concurrency", "concurrency {}"),
    ("requires", "commit guards"),
    ("handler", "Action scripts"),
    // Settings of a Record type or a field.
    ("allowedWhen", "conditional fields"),
    ("derivedAllowedWhen", "conditional fields"),
    ("derivedRequiredWhen", "conditional fields"),
    ("requiredWhen", "conditional fields"),
    ("classification", "classification {}"),
    ("constraints", "constraints"),
    ("relationship", "relationships"),
    ("relationships", "relationships"),
    ("mutationMode", "mutation mode {}"),
    ("tombstone", "operation (tombstone)"),
    ("type", "field type {}"),
    ("fieldType", "field types"),
    ("fieldTypes", "field types"),
    ("operation", "operation {}"),
    ("operations", "operation {}"),
    ("operators", "filter {}"),
    ("filterFields", "filters"),
    ("filterableFields", "filters"),
    ("sortFields", "sorting"),
    ("sortableFields", "sorting"),
    ("lookups", "lookups"),
    ("timezone", "time zone {}"),
    ("titleField", "title field"),
    ("display", "labels"),
    // The rest of each part of the model.
    ("accessProfiles", "access profiles"),
    ("actionInventory", "Actions"),
    ("datasets", "datasets"),
    ("defaultLanguage", "default language"),
    ("metadataInventory", "metadata"),
    ("physicalNames", "database names"),
    ("queryInventory", "queries"),
    ("recordTypes", "Record types"),
    ("registryId", "registry"),
    ("version", "registry"),
];

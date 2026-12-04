// SPDX-License-Identifier: Apache-2.0
//! Navigation edges in the Discovery, Manifest, Render, and wallet-delivery contracts.
//! These rules describe authored names and local files, never remote resources or credentials.

use super::spec::{DocumentRules, FileRule, NameRule, ProductKind, ProductSpec, Scope};

pub(super) fn spec(product: ProductKind) -> Option<ProductSpec> {
    let (marker, discriminator, version_prefix, kind, documents) = match product {
        ProductKind::Discovery => (
            "origins.yaml",
            "apiVersion",
            "id.registrystack.org/formats/discovery/origins/v1",
            "DiscoveryOrigins",
            DISCOVERY,
        ),
        ProductKind::Manifest => (
            "metadata.yaml",
            "apiVersion",
            "id.registrystack.org/formats/manifest/metadata/v1",
            "ManifestMetadata",
            MANIFEST,
        ),
        ProductKind::Render => (
            "render.yaml",
            "apiVersion",
            "id.registrystack.org/formats/render/project/",
            "RenderProject",
            RENDER,
        ),
        // Delivery has no product discriminator. It requires explicit editor setup so an ordinary
        // version: 1 YAML document can never cause this family to claim a directory.
        ProductKind::EvidenceOid4vci => ("", "", "", "", OID4VCI),
        ProductKind::EvidenceOid4vp => ("", "", "", "", OID4VP),
        _ => return None,
    };
    Some(ProductSpec {
        product,
        marker,
        discriminator,
        version_prefix,
        kind,
        documents,
    })
}

// Discovery's evidence type and requirement identifiers name externally published vocabulary.
// They are visible symbols, but they are not unresolved local references and are never fetched.
const DISCOVERY: &[DocumentRules] = &[
    DocumentRules {
        pattern: "@document",
        declarations: &[NameRule::global("origins/$key", "origin")],
        references: &[],
        files: &[],
    },
    DocumentRules {
        pattern: "mappings/*",
        declarations: &[
            NameRule::global("mappingId", "mapping"),
            // The same requirement can have a mapping in each jurisdiction. Document scoping
            // prevents those independent mappings from looking like duplicate declarations.
            NameRule {
                path: "requirementId",
                kind: "requirement",
                scope: Scope::Document,
                suffix: None,
                reports_unresolved: true,
                ignored_when_present: None,
                only_when: None,
            },
            NameRule {
                path: "alternatives/*/evidenceTypeListId",
                kind: "evidence-type-list",
                scope: Scope::Document,
                suffix: None,
                reports_unresolved: true,
                ignored_when_present: None,
                only_when: None,
            },
        ],
        references: &[],
        files: &[],
    },
];

// Source: registry-manifest-core's MetadataManifest and validate_* cross-reference checks.
// Field names belong to an entity inside a dataset, not to the entire metadata document.
const MANIFEST: &[DocumentRules] = &[DocumentRules {
    pattern: "@document",
    declarations: &[
        NameRule::global("catalog/id", "catalog"),
        NameRule::global("vocabularies/$key", "vocabulary"),
        NameRule::global("evaluationProfiles/*/id", "evaluation-profile"),
        NameRule::global("evaluationProfiles/*/ruleset", "evaluation-ruleset"),
        NameRule::global("requirements/*/id", "requirement"),
        NameRule::scoped(
            "requirements/*/evidenceTypeLists/*/id",
            "evidence-type-list",
            1,
            "id",
        ),
        NameRule::global("evidenceTypes/*/id", "evidence-type"),
        NameRule::global("authorities/*/id", "authority"),
        NameRule::global("publicServices/*/id", "public-service"),
        NameRule::scoped("publicServices/*/channels/*/id", "channel", 1, "id"),
        NameRule::global("dataServices/*/id", "data-service"),
        NameRule::global("distributions/*/id", "distribution"),
        NameRule::global("forms/*/id", "form"),
        NameRule::scoped("forms/*/sections/*/id", "form-section", 1, "id"),
        NameRule::scoped("forms/*/fields/*/id", "form-field", 1, "id"),
        NameRule::scoped("forms/*/sections/*/fields/*/id", "form-field", 3, "id"),
        NameRule::global("datasets/*/id", "dataset"),
        NameRule::scoped("datasets/*/entities/*/name", "entity", 0, "id"),
        NameRule {
            path: "datasets/*/entities/*/fields/*/name",
            kind: "field",
            scope: Scope::Composite(&[(0, "id"), (1, "name")]),
            suffix: None,
            reports_unresolved: true,
            ignored_when_present: None,
            only_when: None,
        },
        NameRule {
            path: "datasets/*/entities/*/relationships/*/name",
            kind: "relationship",
            scope: Scope::Composite(&[(0, "id"), (1, "name")]),
            suffix: None,
            reports_unresolved: true,
            ignored_when_present: None,
            only_when: None,
        },
        NameRule::global("datasets/*/evidenceOfferings/*/id", "evidence-offering"),
        NameRule::global("codelists/*/id", "codelist"),
        NameRule::scoped("codelists/*/concepts/*/code", "code", 0, "id"),
    ],
    references: &[
        NameRule::global("evidenceTypes/*/proves/*", "requirement"),
        NameRule::global(
            "requirements/*/evidenceTypeLists/*/evidenceTypes/*",
            "evidence-type",
        ),
        NameRule::global("publicServices/*/competentAuthority", "authority"),
        NameRule::global("publicServices/*/holdsRequirements/*", "requirement"),
        NameRule::global("publicServices/*/produces/*", "dataset"),
        NameRule::global("publicServices/*/dataServices/*", "data-service"),
        NameRule::global("publicServices/*/forms/*", "form"),
        NameRule::global("dataServices/*/servesDatasets/*", "dataset"),
        NameRule::global("distributions/*/dataset", "dataset"),
        NameRule::global("distributions/*/accessService", "data-service"),
        NameRule::global("forms/*/service", "public-service"),
        NameRule::scoped("forms/*/channel", "channel", 0, "service"),
        NameRule::global("forms/*/fields/*/supportsRequirement", "requirement"),
        NameRule::global(
            "forms/*/sections/*/fields/*/supportsRequirement",
            "requirement",
        ),
        NameRule::scoped("forms/*/fields/*/visibleWhen/field", "form-field", 2, "id"),
        NameRule::scoped(
            "forms/*/sections/*/visibleWhen/field",
            "form-field",
            2,
            "id",
        ),
        NameRule::scoped(
            "forms/*/sections/*/fields/*/visibleWhen/field",
            "form-field",
            4,
            "id",
        ),
        NameRule::global("datasets/*/entities/*/fields/*/codelist", "codelist"),
        NameRule {
            path: "datasets/*/entities/*/identifiers/*/name",
            kind: "field",
            scope: Scope::Composite(&[(0, "id"), (1, "name")]),
            suffix: None,
            reports_unresolved: true,
            ignored_when_present: None,
            only_when: None,
        },
        NameRule::scoped(
            "datasets/*/entities/*/relationships/*/targetEntity",
            "entity",
            0,
            "id",
        ),
        NameRule {
            ignored_when_present: Some("targetEntity"),
            ..NameRule::scoped(
                "datasets/*/entities/*/relationships/*/target",
                "entity",
                0,
                "id",
            )
        },
        NameRule::global(
            "datasets/*/evidenceOfferings/*/evidenceType",
            "evidence-type",
        ),
        NameRule {
            only_when: Some(("kind", "registry-evidence")),
            ..NameRule::global(
                "datasets/*/evidenceOfferings/*/access/ruleset",
                "evaluation-ruleset",
            )
        },
        NameRule::scoped("datasets/*/evidenceOfferings/*/entity", "entity", 1, "id"),
        NameRule {
            path: "datasets/*/evidenceOfferings/*/lookupKeys/*",
            kind: "field",
            scope: Scope::Composite(&[(2, "id"), (0, "entity")]),
            suffix: None,
            reports_unresolved: true,
            ignored_when_present: None,
            only_when: None,
        },
    ],
    files: &[],
}];

// Source: registry-render::manifest::DocumentSpec and Bundle's labels/<locale>.yaml resolution.
// Templates, JSON schemas, and label tables are navigation targets. They are not parsed as product
// manifests, and neither Typst includes nor external assets are executed or fetched by the editor.
const RENDER: &[DocumentRules] = &[DocumentRules {
    pattern: "@document",
    declarations: &[NameRule::global("documentTypes/*/id", "document")],
    references: &[],
    files: &[
        FileRule::root("documentTypes/*/entryFile", false),
        FileRule::root("documentTypes/*/schemaFile", false),
        FileRule {
            path: "documentTypes/*/labels/*",
            prefix: "labels/",
            suffix: ".yaml",
            relative_to_document: false,
            index_target: false,
        },
    ],
}];

// A delivery runtime names its client key by secret reference, resolved by the configured secret
// provider when the service starts, so no member is a navigable file and key bytes never enter
// the index.
const OID4VCI: &[DocumentRules] = &[DocumentRules {
    pattern: "@document",
    declarations: &[NameRule::global("$key", "configuration-section")],
    references: &[],
    files: &[],
}];

// A verifier runtime names its signing keys and certificate chains by secret reference, resolved
// by the configured secret provider when the service starts, so no member is a navigable file and
// key bytes never enter the index. A policy names the client identifier it presents under, a
// declaration in the same document.
const OID4VP: &[DocumentRules] = &[DocumentRules {
    pattern: "@document",
    declarations: &[
        NameRule::global("$key", "configuration-section"),
        NameRule::global("clientIdentifiers/*/id", "client-identifier"),
        NameRule::global("policies/*/id", "policy"),
    ],
    references: &[NameRule::global(
        "policies/*/clientIdentifier",
        "client-identifier",
    )],
    files: &[],
}];

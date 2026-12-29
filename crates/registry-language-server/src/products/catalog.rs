// SPDX-License-Identifier: Apache-2.0
//! Edges declared by BReg, Casework, Booking, and Notifications authoring contracts.

use super::spec::{DocumentRules, FileRule, NameRule as N, ProductKind, ProductSpec, Scope};

const BREG_DECLARATIONS: &[N] = &[
    N::global("project/id", "BReg registry"),
    N::global("recordTypes/$key", "BReg record type"),
    N::rooted("recordTypes/*/fields/*/id", "BReg field"),
    N::rooted("recordTypes/*/derived/*/fields/*/id", "BReg field"),
    N::rooted("extendRecordTypes/*/derived/*/fields/*/id", "BReg field"),
    N::rooted("recordTypes/*/lookups/*/id", "BReg lookup"),
    N::rooted("recordTypes/*/readPaths/*/id", "BReg read path"),
    N::rooted(
        "recordTypes/*/accessProfiles/$key",
        "BReg record type access profile",
    ),
    N::rooted("recordTypes/*/indexes/*/id", "BReg index"),
    N::rooted("recordTypes/*/derived/*/id", "BReg derivation"),
    N::rooted("extendRecordTypes/*/fields/*/id", "BReg field"),
    N::rooted("extendRecordTypes/*/lookups/*/id", "BReg lookup"),
    N::rooted("extendRecordTypes/*/readPaths/*/id", "BReg read path"),
    N::global("actions/$key", "BReg action"),
    N::keyed("actions/*/inputs/*/id", "BReg action input"),
    N::keyed("actions/*/plan/effects/*/id", "BReg action effect"),
    N::keyed("actions/*/plan/writes/*/id", "BReg action effect"),
    N::keyed("actions/*/plan/refusals/*/code", "BReg action refusal"),
    N::global("accessProfiles/$key", "BReg access profile"),
    N::global("vocabularies/$key", "BReg vocabulary"),
    N::global("evidenceProviders/$key", "BReg Evidence provider"),
    N::global(
        "recipients/organizations/*/id",
        "BReg recipient organization",
    ),
    N::global("recipients/groups/*/id", "BReg recipient group"),
    N::global("datasets/$key", "BReg dataset"),
    N::global("valueTypes/$key", "BReg value type"),
    N::global("actionPlans/$key", "BReg Action Plan"),
    N::global("reviewAuthorities/$key", "BReg review authority"),
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/execution/proposal/attachments/*/id",
            "BReg attachment",
        )
    },
    // The files a party adds to a submitted Proposal are one more slot.
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/execution/proposal/additions/id",
            "BReg attachment",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/execution/proposal/reviewContext/fields/$key",
            "BReg review context field",
        )
    },
    N::global("manifestProjection/dataServices/*/id", "BReg data service"),
    N::global("manifestProjection/authorities/*/id", "BReg authority"),
    N::global(
        "manifestProjection/publicServices/*/id",
        "BReg public service",
    ),
];

const BREG_REFERENCES: &[N] = &[
    N::global("recordTypes/*/fields/*/typeRef", "BReg value type"),
    N::global("extendRecordTypes/*/fields/*/typeRef", "BReg value type"),
    N::global("actions/*/inputs/*/typeRef", "BReg value type"),
    N::global("actions/*/plan/actionPlan", "BReg Action Plan"),
    N::global(
        "actions/*/execution/proposal/review/authority",
        "BReg review authority",
    ),
    N::global(
        "accessProfiles/*/permissions/proposals/*/reviewAuthority",
        "BReg review authority",
    ),
    N::global(
        "accessProfiles/*/permissions/proposals/*/action",
        "BReg action",
    ),
    N::global(
        "accessProfiles/*/permissions/proposals/*/targets/*/recordType",
        "BReg record type",
    ),
    N::scoped(
        "accessProfiles/*/permissions/proposals/*/readableInputs/*",
        "BReg action input",
        0,
        "action",
    ),
    N::scoped(
        "accessProfiles/*/permissions/proposals/*/writableInputs/*",
        "BReg action input",
        0,
        "action",
    ),
    N::scoped(
        "accessProfiles/*/permissions/proposals/*/readableContextFields/*",
        "BReg review context field",
        0,
        "action",
    ),
    N::scoped(
        "accessProfiles/*/permissions/proposals/*/readableAttachments/*",
        "BReg attachment",
        0,
        "action",
    ),
    N::scoped(
        "accessProfiles/*/permissions/proposals/*/writableAttachments/*",
        "BReg attachment",
        0,
        "action",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/readPaths/*/path",
        "BReg read path",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/lookups/*/selector",
        "BReg lookup",
        2,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/proposals/*/targets/*/rowBoundaries/*/field",
        "BReg field",
        0,
        "recordType",
    ),
    N {
        scope: Scope::BregAction,
        ..N::global("actions/*/plan/inputs/*", "BReg action input")
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/plan/effects/*/target/fromInput",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/plan/writes/*/target/fromInput",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/targets/*/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/targets/*/when/**/equals/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/targets/*/when/**/atLeast/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/targets/*/when/**/atMost/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/targets/*/when/**/lessThan/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/targets/*/when/**/greaterThan/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/execution/proposal/reviewContext/fields/*/input",
            "BReg action input",
        )
    },
    N::global(
        "actions/*/execution/proposal/reviewContext/fields/*/recordType",
        "BReg record type",
    ),
    N::scoped(
        "actions/*/execution/proposal/reviewContext/fields/*/fields/*",
        "BReg field",
        0,
        "recordType",
    ),
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/evidence/*/subjects/*/selectors/*/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/evidence/*/when/**/equals/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/evidence/*/when/**/atLeast/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/evidence/*/when/**/atMost/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/evidence/*/when/**/lessThan/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/commitGuards/evidence/*/when/**/greaterThan/input",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregInputTarget("input"),
        ..N::global(
            "actions/*/commitGuards/targets/*/when/**/field",
            "BReg field",
        )
    },
    N {
        scope: Scope::BregInputTarget("input"),
        ..N::global(
            "actions/*/execution/proposal/reviewContext/fields/*/field",
            "BReg field",
        )
    },
    N {
        scope: Scope::BregInputTarget("input"),
        ..N::global(
            "actions/*/commitGuards/evidence/*/subjects/*/selectors/*/field",
            "BReg field",
        )
    },
    N {
        scope: Scope::BregTarget,
        ..N::global("actions/*/plan/effects/*/clear/*", "BReg field")
    },
    N::rooted("recordTypes/*/titleField", "BReg field"),
    N::global(
        "actions/*/commitGuards/evidence/*/provider",
        "BReg Evidence provider",
    ),
    N::global("modules/$key", "BReg module"),
    N::global("dependencies/*", "BReg module"),
    N::global("extendRecordTypes/$key", "BReg record type"),
    N::global("recordTypes/*/fields/*/target", "BReg record type"),
    N::global("recordTypes/*/fields/*/vocabulary", "BReg vocabulary"),
    N::rooted("recordTypes/*/fields/*/generate/scope/*", "BReg field"),
    N::rooted(
        "extendRecordTypes/*/fields/*/generate/scope/*",
        "BReg field",
    ),
    N::global("extendRecordTypes/*/fields/*/target", "BReg record type"),
    N::global("extendRecordTypes/*/fields/*/vocabulary", "BReg vocabulary"),
    N {
        reports_unresolved: false,
        ..N::global("recordTypes/*/primaryDataset", "BReg dataset")
    },
    N::rooted("recordTypes/*/lookups/*/fields/*", "BReg field"),
    N::rooted("extendRecordTypes/*/lookups/*/fields/*", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/fields/*", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/left", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/right", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/field", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/startField", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/endField", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/scopeFields/*", "BReg field"),
    N::rooted("recordTypes/*/constraints/*/when/*/field", "BReg field"),
    N::rooted("recordTypes/*/indexes/*/fields/*", "BReg field"),
    N::global("recordTypes/*/readPaths/*/through", "BReg record type"),
    N::global("recordTypes/*/readPaths/*/to", "BReg record type"),
    N::rooted("recordTypes/*/geojson/geometryField", "BReg field"),
    N::rooted("recordTypes/*/temporal/startField", "BReg field"),
    N::rooted("recordTypes/*/temporal/endField", "BReg field"),
    N::rooted("recordTypes/*/temporal/scopeFields/*", "BReg field"),
    N::rooted(
        "recordTypes/*/accessProfiles/*/readableFields/*",
        "BReg field",
    ),
    N::rooted(
        "recordTypes/*/accessProfiles/*/writableFields/*",
        "BReg field",
    ),
    N::rooted(
        "recordTypes/*/accessProfiles/*/filterableFields/*",
        "BReg field",
    ),
    N::rooted(
        "recordTypes/*/accessProfiles/*/requiredFilters/*/fields/*",
        "BReg field",
    ),
    N::rooted(
        "recordTypes/*/accessProfiles/*/sortableFields/*",
        "BReg field",
    ),
    N::rooted(
        "recordTypes/*/accessProfiles/*/rowBoundaries/*/field",
        "BReg field",
    ),
    N::rooted(
        "recordTypes/*/accessProfiles/*/lookups/*/selector",
        "BReg lookup",
    ),
    N::rooted(
        "extendRecordTypes/*/accessProfiles/*/lookups/*/selector",
        "BReg lookup",
    ),
    N::global(
        "accessProfiles/*/permissions/records/*/recordType",
        "BReg record type",
    ),
    N::global(
        "accessProfiles/*/permissions/actions/*/action",
        "BReg action",
    ),
    N::global(
        "accessProfiles/*/permissions/actions/*/targets/*/recordType",
        "BReg record type",
    ),
    N::scoped(
        "accessProfiles/*/permissions/actions/*/results/*",
        "BReg action effect",
        0,
        "action",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/readableFields/*",
        "BReg field",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/writableFields/*",
        "BReg field",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/filterableFields/*",
        "BReg field",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/requiredFilters/*/fields/*",
        "BReg field",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/sortableFields/*",
        "BReg field",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/records/*/rowBoundaries/*/field",
        "BReg field",
        0,
        "recordType",
    ),
    N::scoped(
        "accessProfiles/*/permissions/actions/*/targets/*/rowBoundaries/*/field",
        "BReg field",
        0,
        "recordType",
    ),
    N::global("actions/*/inputs/*/target", "BReg record type"),
    N::global("actions/*/inputs/*/vocabulary", "BReg vocabulary"),
    N::global(
        "actions/*/plan/effects/*/target/recordType",
        "BReg record type",
    ),
    N::global(
        "actions/*/plan/writes/*/target/recordType",
        "BReg record type",
    ),
    N {
        scope: Scope::BregTarget,
        ..N::global("actions/*/plan/writes/*/fields/*", "BReg field")
    },
    N {
        scope: Scope::BregTarget,
        ..N::global("actions/*/plan/effects/*/set/$key", "BReg field")
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/plan/effects/*/set/*/fromInput",
            "BReg action input",
        )
    },
    N {
        scope: Scope::BregAction,
        ..N::global(
            "actions/*/plan/effects/*/set/*/fromEffect",
            "BReg action effect",
        )
    },
    N::global("manifestProjection/accessProfile", "BReg access profile"),
    N::global(
        "manifestProjection/dataServices/*/servesDatasets/*",
        "BReg dataset",
    ),
    N::global("manifestProjection/distributions/*/dataset", "BReg dataset"),
    N::global(
        "manifestProjection/distributions/*/accessService",
        "BReg data service",
    ),
    N::global(
        "manifestProjection/publicServices/*/competentAuthority",
        "BReg authority",
    ),
];

const BREG_FILES: &[FileRule] = &[
    FileRule {
        path: "modules/$key",
        prefix: "modules/",
        suffix: "/module.yaml",
        relative_to_document: false,
        index_target: true,
    },
    FileRule::root("actionPlans/*/source", false),
    FileRule::root("recordTypes/*/hooks/*/handler/script", false),
    FileRule::root("recordTypes/*/hooks/*/handler/module", false),
    FileRule::root("recordTypes/*/derived/*/sql", false),
    FileRule::root("extendRecordTypes/*/derived/*/sql", false),
];

const BREG_MODULE_FILES: &[FileRule] = &[
    FileRule {
        relative_to_document: true,
        ..FileRule::root("actionPlans/*/source", false)
    },
    FileRule {
        relative_to_document: true,
        ..FileRule::root("recordTypes/*/hooks/*/handler/script", false)
    },
    FileRule {
        relative_to_document: true,
        ..FileRule::root("recordTypes/*/hooks/*/handler/module", false)
    },
    FileRule {
        relative_to_document: true,
        ..FileRule::root("recordTypes/*/derived/*/sql", false)
    },
    FileRule {
        relative_to_document: true,
        ..FileRule::root("extendRecordTypes/*/derived/*/sql", false)
    },
];

const CASEWORK_DECLARATIONS: &[N] = &[
    N::global("project/id", "Casework project"),
    N::global("queues/$key", "Casework queue"),
    N::global("accessProfiles/$key", "Casework access profile"),
    N::global("teams/$key", "Casework team"),
    N::global("contextProviders/$key", "Casework context provider"),
    N::global(
        "contextProviders/*/deploymentRef",
        "Casework context provider deployment",
    ),
    N::global("reviewPolicies/$key", "Casework review policy"),
    N::keyed("reviewPolicies/*/version", "Casework review policy version"),
    N::keyed("reviewPolicies/*/stages/*/id", "Casework review stage"),
    N::keyed("reviewPolicies/*/outcomes/$key", "Casework review outcome"),
    N {
        scope: Scope::EnclosingKey,
        reports_unresolved: false,
        ..N::global(
            "reviewPolicies/*/displaySchema/properties/$key",
            "Casework context field",
        )
    },
    N::global("trustedProducers/$key", "Casework trusted producer"),
    N::global("calendars/$key", "Casework calendar"),
    N::global("clocks/$key", "Casework clock"),
    N::global("taskTemplates/$key", "Casework task template"),
];
const CASEWORK_REFERENCES: &[N] = &[
    N::global(
        "reviewPolicies/*/context/provider",
        "Casework context provider",
    ),
    N::keyed(
        "reviewPolicies/*/routing/*/when/stage",
        "Casework review stage",
    ),
    N {
        scope: Scope::EnclosingKey,
        reports_unresolved: false,
        ..N::global(
            "reviewPolicies/*/routing/*/when/fields/$key",
            "Casework context field",
        )
    },
    N::global("reviewPolicies/*/routing/*/queue", "Casework queue"),
    N::global("reviewPolicies/*/stages/*/queue", "Casework queue"),
    N::global(
        "reviewPolicies/*/stages/*/decidingProfiles/*",
        "Casework access profile",
    ),
    N::global("reviewPolicies/*/clocks/*", "Casework clock"),
    N::global("trustedProducers/*/profile", "Casework access profile"),
    N {
        reports_unresolved: false,
        ..N::global(
            "trustedProducers/*/completion/destinationId",
            "Casework hook destination",
        )
    },
    N::global(
        "trustedProducers/*/initiatorProfile",
        "Casework access profile",
    ),
    N::global(
        "trustedProducers/*/reviewPolicies/*",
        "Casework review policy",
    ),
    N::global("teams/*/serves/*", "Casework queue"),
    N::global("teams/*/memberProfiles/*", "Casework access profile"),
    N::global("teams/*/supervisorProfiles/*", "Casework access profile"),
    N::global("calendars/*/holidaySet", "Casework holiday set"),
    N::global("clocks/*/calendar", "Casework calendar"),
    N::global("clocks/*/steps/*/action/reassign/queue", "Casework queue"),
    N::global("taskTemplates/*/eligibleTeams/*", "Casework team"),
    N::global(
        "taskTemplates/*/eligibleProfiles/*",
        "Casework access profile",
    ),
    N::global("taskTemplates/*/reviewPolicies/*", "Casework review policy"),
];
const CASEWORK_RUNTIME_DECLARATIONS: &[N] = &[N::global(
    "destinations/hooks/$key",
    "Casework hook destination",
)];
const CASEWORK_RUNTIME_REFERENCES: &[N] = &[N::global(
    "contextProviders/$key",
    "Casework context provider deployment",
)];

const BOOKING_DECLARATIONS: &[N] = &[
    N::global("booking/id", "Booking project"),
    N::global("services/$key", "Booking service"),
    N::global("offerings/$key", "Booking offering"),
    N::global("openings/$key", "Booking opening"),
    N::global("holidaySets/$key", "Booking holiday set"),
];
const BOOKING_REFERENCES: &[N] = &[
    N::global("offerings/*/service", "Booking service"),
    N::global("openings/*/holidaySet", "Booking holiday set"),
    // These names are runtime records. They remain navigable to records.yaml when available,
    // but a policy's compiler cannot require local development records to exist.
    N {
        reports_unresolved: false,
        ..N::global("offerings/*/location", "Booking location")
    },
    N {
        reports_unresolved: false,
        ..N::global("offerings/*/exactTime/pool", "Booking resource pool")
    },
    N {
        reports_unresolved: false,
        ..N::global("offerings/*/arrival/window", "Booking arrival window")
    },
    N {
        reports_unresolved: false,
        ..N::global("openings/*/location", "Booking location")
    },
];

const BREG_DOCUMENTS: &[DocumentRules] = &[
    DocumentRules {
        pattern: "@document",
        declarations: BREG_DECLARATIONS,
        references: BREG_REFERENCES,
        files: BREG_FILES,
    },
    DocumentRules {
        pattern: "modules/*/module.yaml",
        declarations: &[N::global("id", "BReg module")],
        references: &[],
        files: &[],
    },
    DocumentRules {
        pattern: "modules/*/module.yaml",
        declarations: BREG_DECLARATIONS,
        references: BREG_REFERENCES,
        files: BREG_MODULE_FILES,
    },
];

const CASEWORK_DOCUMENTS: &[DocumentRules] = &[
    DocumentRules {
        pattern: "@document",
        declarations: CASEWORK_DECLARATIONS,
        references: CASEWORK_REFERENCES,
        files: &[
            FileRule::root("reviewPolicies/*/displaySchema/$ref", false),
            FileRule::root("reviewPolicies/*/resultSchema/$ref", false),
        ],
    },
    DocumentRules {
        pattern: "runtime.yaml",
        declarations: CASEWORK_RUNTIME_DECLARATIONS,
        references: CASEWORK_RUNTIME_REFERENCES,
        files: &[],
    },
    DocumentRules {
        pattern: "runtime.example.yaml",
        declarations: CASEWORK_RUNTIME_DECLARATIONS,
        references: CASEWORK_RUNTIME_REFERENCES,
        files: &[],
    },
    DocumentRules {
        pattern: "fixtures/*.yaml",
        declarations: &[N::global("id", "Casework fixture")],
        references: &[
            N::global("review/policy", "Casework review policy"),
            N::global("expect/queue", "Casework queue"),
            N::scoped(
                "expect/outcomes/*",
                "Casework review outcome",
                0,
                "review.policy",
            ),
        ],
        files: &[],
    },
    DocumentRules {
        pattern: "fixtures/*.yml",
        declarations: &[N::global("id", "Casework fixture")],
        references: &[
            N::global("review/policy", "Casework review policy"),
            N::global("expect/queue", "Casework queue"),
            N::scoped(
                "expect/outcomes/*",
                "Casework review outcome",
                0,
                "review.policy",
            ),
        ],
        files: &[],
    },
    DocumentRules {
        pattern: "holiday-sets/*.yaml",
        declarations: &[N::global("id", "Casework holiday set")],
        references: &[],
        files: &[],
    },
    DocumentRules {
        pattern: "holiday-sets/*.yml",
        declarations: &[N::global("id", "Casework holiday set")],
        references: &[],
        files: &[],
    },
];

const BOOKING_DOCUMENTS: &[DocumentRules] = &[
    DocumentRules {
        pattern: "@document",
        declarations: BOOKING_DECLARATIONS,
        references: BOOKING_REFERENCES,
        files: &[],
    },
    DocumentRules {
        pattern: "records.yaml",
        declarations: &[
            N::global("locations/$key", "Booking location"),
            N::global("pools/$key", "Booking resource pool"),
            N::global("windows/*/id", "Booking arrival window"),
            N::scoped("exceptions/$key", "Booking exception", 0, "location"),
        ],
        references: &[
            N::global("windows/*/location", "Booking location"),
            N::global("exceptions/*/location", "Booking location"),
            N::scoped("exceptions/*/reopens", "Booking exception", 0, "location"),
        ],
        files: &[],
    },
    DocumentRules {
        pattern: "fixtures/*.yaml",
        declarations: &[N::global("name", "Booking fixture")],
        references: &[N::global("cases/*/request/offering", "Booking offering")],
        files: &[],
    },
];

const NOTIFICATIONS_DOCUMENTS: &[DocumentRules] = &[
    DocumentRules {
        pattern: "@document",
        declarations: &[
            N::global("providers/$key", "Notifications provider"),
            N::global("senderProfiles/$key", "Notifications sender profile"),
            N::global("templates/*/id", "Notifications template"),
            // An access profile names the template family. Its declarations
            // and metadata files still distinguish each shipped version.
            N::scoped(
                "templates/*/version",
                "Notifications template version",
                0,
                "id",
            ),
            N::global("accessProfiles/*/id", "Notifications access profile"),
        ],
        references: &[
            N::global("senderProfiles/*/provider", "Notifications provider"),
            N::global(
                "accessProfiles/*/senderProfiles/*",
                "Notifications sender profile",
            ),
            N::global("accessProfiles/*/templates/*", "Notifications template"),
        ],
        files: &[FileRule {
            path: "templates/*/id",
            prefix: "templates/",
            suffix: "/{version}/template.yaml",
            relative_to_document: false,
            index_target: true,
        }],
    },
    DocumentRules {
        pattern: "runtime.yaml",
        declarations: &[],
        references: &[N::global("providers/$key", "Notifications provider")],
        files: &[],
    },
    DocumentRules {
        pattern: "templates/*/*/template.yaml",
        declarations: &[
            N {
                scope: super::spec::Scope::Document,
                ..N::global("locales/*", "Notifications locale")
            },
            N {
                scope: super::spec::Scope::Document,
                ..N::global("parts/*", "Notifications part")
            },
        ],
        references: &[],
        files: &[],
    },
    DocumentRules {
        pattern: "providers/*/provider.yaml",
        declarations: &[],
        references: &[],
        files: &[
            FileRule {
                relative_to_document: true,
                ..FileRule::root("prepareScript", false)
            },
            FileRule {
                relative_to_document: true,
                ..FileRule::root("interpretScript", false)
            },
            FileRule {
                relative_to_document: true,
                ..FileRule::root("receiptScript", false)
            },
        ],
    },
];

pub(super) fn spec(product: ProductKind) -> Option<ProductSpec> {
    let (marker, version_prefix, kind, documents) = match product {
        ProductKind::Breg => (
            "registry.yaml",
            "id.registrystack.org/formats/breg/project/v1",
            "BRegProject",
            BREG_DOCUMENTS,
        ),
        ProductKind::Casework => (
            "casework.yaml",
            "id.registrystack.org/formats/casework/project/v1",
            "CaseworkProject",
            CASEWORK_DOCUMENTS,
        ),
        ProductKind::Booking => (
            "booking.yaml",
            "id.registrystack.org/formats/booking/project/",
            "BookingProject",
            BOOKING_DOCUMENTS,
        ),
        ProductKind::Notifications => (
            "notifications.yaml",
            "id.registrystack.org/formats/notifications/project/",
            "NotificationsProject",
            NOTIFICATIONS_DOCUMENTS,
        ),
        _ => return None,
    };
    Some(ProductSpec {
        product,
        marker,
        discriminator: "apiVersion",
        version_prefix,
        kind,
        documents,
    })
}

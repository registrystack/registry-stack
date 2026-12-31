//! The generated JSON Schemas for the task connection file and the two
//! identity generator inputs (identity facts and the identity deployment).
//!
//! Each schema is derived from the type its reader parses, never written by
//! hand. Regenerate the committed document in
//! `products/platform/schemas` with:
//!
//! ```bash
//! cargo run -p registry-thunderid-tooling --features schema \
//!   --example tooling-schemas -- --output products/platform/schemas
//! ```

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::identity_deployment::IdentityDeployment;
use crate::identity_facts::IdentityFacts;
use crate::task_connection::{TaskConnection, API_VERSION, KIND};

/// The `$id` of the task connection schema.
pub const TASK_CONNECTION_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/platform/task-connection/task-connection.v1alpha1.schema.json";

pub const TASK_CONNECTION_SCHEMA_FILE: &str = "task-connection.schema.json";

/// The `$id` of the identity facts schema.
pub const IDENTITY_FACTS_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/platform/identity-facts/identity-facts.v1.schema.json";

pub const IDENTITY_FACTS_SCHEMA_FILE: &str = "identity-facts.schema.json";

/// The `$id` of the identity deployment schema.
pub const IDENTITY_DEPLOYMENT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/platform/identity-deployment/identity-deployment.v1.schema.json";

pub const IDENTITY_DEPLOYMENT_SCHEMA_FILE: &str = "identity-deployment.schema.json";

pub const FUNCTION_CALLER_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/rstack/function-caller/function-caller.v1alpha1.schema.json";
pub const FUNCTION_CALLER_SCHEMA_FILE: &str = "function-caller.v1alpha1.schema.json";

pub fn function_caller_schema() -> Result<String, serde_json::Error> {
    use crate::function_caller::{self, FunctionCaller};
    let mut schema = serde_json::to_value(schemars::schema_for!(FunctionCaller))?;
    install_envelope(
        &mut schema,
        function_caller::API_VERSION,
        function_caller::KIND,
    );
    install_bounds(
        &mut schema,
        "/properties/baseUrl",
        json!({
            "pattern": "^https://[^/?#@]+/?$|^http://(?:127\\.0\\.0\\.1|\\[::1\\])(?::[0-9]+)?/?$"
        }),
    );
    install_bounds(
        &mut schema,
        "/properties/tokenEndpoint",
        json!({"pattern": ENDPOINT_PATTERN}),
    );
    install_bounds(
        &mut schema,
        "/properties/clientAssertionAudience",
        json!({
            "pattern": RESOURCE_PATTERN,
            "not": {"pattern": USERINFO_PATTERN}
        }),
    );
    install_bounds(
        &mut schema,
        "/properties/audience",
        json!({
            "pattern": "^urn:registry:service:[a-z][a-z0-9_-]{0,63}:functions$"
        }),
    );
    render(
        schema,
        FUNCTION_CALLER_SCHEMA_ID,
        "Registry Stack function caller",
    )
}

/// A claim name: letters, digits and underscores.
const CLAIM_NAME_PATTERN: &str = "^[A-Za-z0-9_]{1,128}$";

/// An environment secret reference: the only kind a deployment file states.
const ENVIRONMENT_SECRET_PATTERN: &str = "^secret:env/[A-Z][A-Z0-9_]{0,127}$";

const DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

/// `https`, or `http` to 127.0.0.1, localhost, or [::1]; no query or
/// fragment.
const ENDPOINT_PATTERN: &str = "^(?:[Hh][Tt][Tt][Pp][Ss]://[^/?#@]+|[Hh][Tt][Tt][Pp]://(?:127\\.0\\.0\\.1|localhost|\\[::1\\])(?::[0-9]+)?)(?:/[^?#]*)?$";

/// An absolute URI written in URI characters, without a fragment.
const RESOURCE_PATTERN: &str =
    "^[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$";

/// A hierarchical URI that carries user information.
const USERINFO_PATTERN: &str = "^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*@";

/// An OAuth scope token without `*`.
const SCOPE_PATTERN: &str = "^[!#-)+-\\[\\]-~]+$";

const CLIENT_ID_PATTERN: &str = "^[a-z0-9-]{1,64}$";

pub const IDENTITY_RECEIPT_SCHEMA_FILE: &str = "identity-receipt.schema.json";

/// Every generated schema, by file name, as the bytes to commit.
pub fn schema_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut connection = serde_json::to_value(schemars::schema_for!(TaskConnection))?;
    install_constraints(&mut connection);
    let mut facts = serde_json::to_value(schemars::schema_for!(IdentityFacts))?;
    install_facts_constraints(&mut facts);
    let mut deployment = serde_json::to_value(schemars::schema_for!(IdentityDeployment))?;
    install_deployment_constraints(&mut deployment);
    use crate::identity_generate::{
        session_receipt::SessionIdentityReceipt, RECEIPT_API_VERSION, RECEIPT_KIND,
    };
    let mut receipt = serde_json::to_value(schemars::schema_for!(SessionIdentityReceipt))?;
    install_envelope(&mut receipt, RECEIPT_API_VERSION, RECEIPT_KIND);
    for (pointer, id_type) in [
        ("/properties/clients", "ExternalId"),
        ("/properties/users", "ExternalId"),
        ("/properties/sessionApps", "ExternalId"),
        ("/properties/personRoles", "LocalId"),
        ("/properties/sessionExchangeClients", "ExternalId"),
        ("/$defs/ReceiptInputs/properties/facts", "LocalId"),
        ("/$defs/ReceiptInputs/properties/publicJwks", "ExternalId"),
        ("/$defs/FunctionBindings/properties/serviceRoles", "LocalId"),
        ("/$defs/ServiceRoleBinding/properties/products", "LocalId"),
        (
            "/$defs/SessionExchangeClient/properties/products",
            "LocalId",
        ),
        (
            "/$defs/SessionExchangeClient/properties/scopes",
            "ExternalId",
        ),
    ] {
        install_bounds(
            &mut receipt,
            pointer,
            json!({
                "propertyNames": {"$ref": format!("#/$defs/{id_type}")}
            }),
        );
    }
    install_bounds(
        &mut receipt,
        "/$defs/FunctionBindings/properties/serviceRoles",
        json!({"default": {}}),
    );
    Ok([
        (
            IDENTITY_RECEIPT_SCHEMA_FILE,
            render(
                receipt,
                "https://id.registrystack.org/schemas/platform/identity-receipt/identity-receipt.v1.schema.json",
                "Registry Stack identity receipt",
            )?,
        ),
        (
            TASK_CONNECTION_SCHEMA_FILE,
            render(
                connection,
                TASK_CONNECTION_SCHEMA_ID,
                "Registry Stack task connection",
            )?,
        ),
        (
            IDENTITY_FACTS_SCHEMA_FILE,
            render(
                facts,
                IDENTITY_FACTS_SCHEMA_ID,
                "Registry Stack identity facts",
            )?,
        ),
        (
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            render(
                deployment,
                IDENTITY_DEPLOYMENT_SCHEMA_ID,
                "Registry Stack identity deployment",
            )?,
        ),
    ]
    .into())
}

/// The derived schema with its `$schema`, `$id`, and `title`, pretty printed
/// with a final newline.
fn render(derived: Value, id: &str, title: &str) -> Result<String, serde_json::Error> {
    let Value::Object(mut object) = derived else {
        unreachable!("schemars derives a schema object for a struct")
    };
    object.insert("$schema".to_owned(), Value::String(DRAFT.to_owned()));
    object.insert("$id".to_owned(), Value::String(id.to_owned()));
    object.insert("title".to_owned(), Value::String(title.to_owned()));
    let mut rendered = serde_json::to_string_pretty(&Value::Object(object))?;
    rendered.push('\n');
    Ok(rendered)
}

/// State in the schema what `task_connection::check` enforces beyond the
/// types: the envelope values, the endpoint and resource rules, client ids
/// that are file names, and the client and scope bounds. Each rule narrows
/// a member with `allOf` beside its shared type, which stays unchanged.
fn install_constraints(schema: &mut Value) {
    for (property, value) in [("apiVersion", API_VERSION), ("kind", KIND)] {
        if let Some(member) = schema
            .pointer_mut(&format!("/properties/{property}"))
            .and_then(Value::as_object_mut)
        {
            member.insert("const".to_owned(), Value::String(value.to_owned()));
        }
    }
    let narrowings = [
        (
            "/properties/caseworkUrl",
            json!([{"pattern": ENDPOINT_PATTERN}]),
        ),
        (
            "/properties/tokenEndpoint",
            json!([{"pattern": ENDPOINT_PATTERN}]),
        ),
        (
            "/properties/clientAssertionAudience",
            json!([{"pattern": RESOURCE_PATTERN}]),
        ),
        (
            "/properties/bootstrapResource",
            json!([{"pattern": RESOURCE_PATTERN}]),
        ),
        (
            "/$defs/TaskClient/properties/resource",
            json!([{"pattern": RESOURCE_PATTERN}]),
        ),
        (
            "/$defs/TaskClient/properties/scopes",
            json!([{
                "minItems": 1,
                "maxItems": crate::task_connection::MAXIMUM_SCOPES,
                "items": {
                    "maxLength": crate::task_connection::MAXIMUM_SCOPE_BYTES,
                    "pattern": SCOPE_PATTERN
                }
            }]),
        ),
    ];
    for (pointer, all_of) in narrowings {
        if let Some(member) = schema.pointer_mut(pointer).and_then(Value::as_object_mut) {
            member.insert("allOf".to_owned(), all_of);
        }
    }
    if let Some(clients) = schema
        .pointer_mut("/properties/clients")
        .and_then(Value::as_object_mut)
    {
        clients.insert(
            "propertyNames".to_owned(),
            json!({
                "$ref": "#/$defs/ExternalId",
                "allOf": [{"pattern": CLIENT_ID_PATTERN}]
            }),
        );
        clients.insert("minProperties".to_owned(), json!(1));
        clients.insert(
            "maxProperties".to_owned(),
            json!(crate::task_connection::MAXIMUM_CLIENTS),
        );
    }
}

/// Pin `apiVersion` and `kind` to the values the reader accepts.
fn install_envelope(schema: &mut Value, api_version: &str, kind: &str) {
    for (property, value) in [("apiVersion", api_version), ("kind", kind)] {
        if let Some(member) = schema
            .pointer_mut(&format!("/properties/{property}"))
            .and_then(Value::as_object_mut)
        {
            member.insert("const".to_owned(), Value::String(value.to_owned()));
        }
    }
}

/// Name the keys of the claim mapping at `pointer`: external ids that are
/// also claim names. Defines `ExternalId` when no member of the schema
/// already uses it.
fn install_claim_names(schema: &mut Value, pointer: &str) {
    if schema.pointer("/$defs/ExternalId").is_none() {
        let mut definition =
            serde_json::to_value(schemars::schema_for!(registry_platform_yaml::ExternalId))
                .expect("the ExternalId schema is JSON");
        if let Some(object) = definition.as_object_mut() {
            object.remove("$schema");
            object.remove("title");
        }
        if let Some(definitions) = schema.pointer_mut("/$defs").and_then(Value::as_object_mut) {
            definitions.insert("ExternalId".to_owned(), definition);
        }
    }
    install_bounds(
        schema,
        pointer,
        json!({"propertyNames": {
            "$ref": "#/$defs/ExternalId",
            "allOf": [{"pattern": CLAIM_NAME_PATTERN}]
        }}),
    );
}

/// Bound a list or mapping member the way the reader's limits do.
fn install_bounds(schema: &mut Value, pointer: &str, bounds: Value) {
    if let (Some(member), Some(bounds)) = (
        schema.pointer_mut(pointer).and_then(Value::as_object_mut),
        bounds.as_object(),
    ) {
        member.extend(bounds.clone());
    }
}

/// State in the schema what `identity_facts::read` enforces beyond the types:
/// the envelope, claim names and counts, and the list limits.
fn install_facts_constraints(schema: &mut Value) {
    use crate::identity_facts as facts;
    install_envelope(schema, facts::API_VERSION, facts::KIND);
    install_claim_names(schema, "/properties/claims");
    install_claim_names(schema, "/$defs/AssertionIssuer/properties/projectedClaims");
    install_bounds(
        schema,
        "/properties/claims",
        json!({"maxProperties": facts::MAXIMUM_CLAIMS}),
    );
    install_bounds(
        schema,
        "/properties/accessProfiles",
        json!({"maxItems": facts::MAXIMUM_PROFILES}),
    );
    install_bounds(
        schema,
        "/properties/assertionIssuers",
        json!({"maxItems": facts::MAXIMUM_ASSERTION_ISSUERS}),
    );
    // The call context member and the `reused` result's key id are omitted or
    // present, never null, as the reader accepts; the key id is bounded
    // printable ASCII.
    if let Some(call_context) = schema
        .pointer_mut("/properties/callContext")
        .and_then(Value::as_object_mut)
    {
        call_context.remove("anyOf");
        call_context.insert("$ref".to_owned(), json!("#/$defs/CallContextFacts"));
    }
    if let Some(kid) = schema
        .pointer_mut("/$defs/CallContextFacts/oneOf/2/properties/kid")
        .and_then(Value::as_object_mut)
    {
        kid.remove("default");
    }
    install_bounds(
        schema,
        "/$defs/CallContextFacts/oneOf/2/properties/kid",
        json!({"type": "string", "maxLength": facts::MAXIMUM_NAME_BYTES, "pattern": "^[!-~]+$"}),
    );
    install_bounds(
        schema,
        "/properties/delegatingClients",
        json!({"default": [], "maxItems": facts::MAXIMUM_CLIENTS, "uniqueItems": true}),
    );
    install_bounds(
        schema,
        "/properties/delegatingClients/items",
        json!({"maxLength": facts::MAXIMUM_NAME_BYTES, "not": {"enum": ["*", facts::UNRESTRICTED]}}),
    );
    install_bounds(
        schema,
        "/$defs/Admission/anyOf/1",
        json!({"minItems": 1, "maxItems": facts::MAXIMUM_CLIENTS}),
    );
    install_bounds(
        schema,
        "/$defs/AccessProfile/properties/scopes",
        json!({"minItems": 1, "maxItems": facts::MAXIMUM_SCOPES}),
    );
    install_claim_names(schema, "/$defs/AccessProfile/properties/selectedBy");
    install_bounds(
        schema,
        "/$defs/AccessProfile/properties/selectedBy",
        json!({"maxProperties": facts::MAXIMUM_CLAIMS}),
    );
    install_bounds(
        schema,
        "/$defs/AccessProfile/properties/selectedBy/additionalProperties",
        json!({"maxItems": facts::MAXIMUM_SELECTOR_VALUES}),
    );
    install_bounds(
        schema,
        "/$defs/AccessProfile/properties/purposes",
        json!({"maxItems": facts::MAXIMUM_PURPOSES}),
    );
    install_bounds(
        schema,
        "/$defs/AccessProfile/properties/requiredClaims",
        json!({"maxItems": facts::MAXIMUM_CLAIMS, "uniqueItems": true}),
    );
    for pointer in [
        "/$defs/AccessProfile/properties/requiredClaims/items",
        "/$defs/AccessProfile/properties/refusedClaims/items",
    ] {
        install_bounds(schema, pointer, json!({"pattern": CLAIM_NAME_PATTERN}));
    }
    for pointer in [
        "/$defs/AccessProfile/properties/scopes",
        "/$defs/AccessProfile/properties/purposes",
        "/$defs/AccessProfile/properties/requesterClients",
        "/$defs/AccessProfile/properties/selectedBy/additionalProperties",
        "/$defs/AccessProfile/properties/admittedActorKinds",
        "/$defs/AccessProfile/properties/refusedClaims",
    ] {
        install_bounds(schema, pointer, json!({"uniqueItems": true}));
    }
}

/// State in the schema what `identity_deployment::read` enforces beyond the
/// types: the envelope, environment-only secret references, and the principal
/// and grant limits.
fn install_deployment_constraints(schema: &mut Value) {
    use crate::identity_deployment as deployment;
    install_envelope(schema, deployment::API_VERSION, deployment::KIND);
    for pointer in [
        "/properties/clients",
        "/properties/browserApps",
        "/properties/sessionApps",
        "/properties/sessionExchangeClients",
        "/properties/users",
    ] {
        install_bounds(
            schema,
            pointer,
            json!({"maxItems": deployment::MAXIMUM_PRINCIPALS}),
        );
    }
    install_claim_names(schema, "/$defs/Client/properties/claims");
    install_claim_names(schema, "/$defs/User/properties/claims");
    for definition in ["Client", "BrowserApp"] {
        install_bounds(
            schema,
            &format!("/$defs/{definition}/properties/roles"),
            json!({"minItems": 1, "maxItems": deployment::MAXIMUM_ROLES, "uniqueItems": true}),
        );
    }
    install_bounds(
        schema,
        "/properties/publicOrigin",
        json!({
            "pattern": "^[Hh][Tt][Tt][Pp][Ss]://[^/?#@]+/?$"
        }),
    );
    for pointer in [
        "/$defs/BrowserApp/properties/clientSecretRef",
        "/$defs/SessionApp/properties/clientSecretRef",
        "/$defs/User/properties/passwordRef",
    ] {
        install_bounds(
            schema,
            pointer,
            json!({"allOf": [{"pattern": ENVIRONMENT_SECRET_PATTERN}]}),
        );
    }
    install_bounds(
        schema,
        "/$defs/SessionApp/properties/products",
        json!({"minItems": 1, "maxItems": deployment::MAXIMUM_SESSION_PRODUCTS}),
    );
    install_bounds(
        schema,
        "/$defs/SessionExchangeClient/properties/identityProvider",
        json!({
            "pattern": "^[Hh][Tt][Tt][Pp][Ss]://[^/?#@\\s\\\\]+(?:/[^?#\\s\\\\]*)?$",
            "maxLength": 2048
        }),
    );
    install_bounds(
        schema,
        "/$defs/SessionExchangeClient/properties/products",
        json!({"minItems": 1, "maxItems": deployment::MAXIMUM_SESSION_PRODUCTS, "uniqueItems": true}),
    );
    for definition in ["User", "SessionApp", "SessionExchangeClient"] {
        install_bounds(
            schema,
            &format!("/$defs/{definition}/properties/roles"),
            json!({"maxItems": deployment::MAXIMUM_ROLES, "uniqueItems": true}),
        );
    }
    install_bounds(
        schema,
        "/properties/audiences",
        json!({"propertyNames": {"$ref": "#/$defs/LocalId"}}),
    );
    // Any absolute URI, as the reader accepts: not only http or https.
    for pointer in [
        "/properties/personAudience",
        "/properties/audiences/additionalProperties",
    ] {
        install_bounds(
            schema,
            pointer,
            json!({"pattern": RESOURCE_PATTERN, "maxLength": 4096, "not": {"pattern": USERINFO_PATTERN}}),
        );
    }
    install_bounds(
        schema,
        "/$defs/SessionApp/properties/postLogoutRedirectUris",
        json!({"minItems": 1, "maxItems": 8}),
    );
    for pointer in [
        "/$defs/BrowserApp/properties/redirectUris",
        "/$defs/BrowserApp/properties/tokenAttributes",
        "/$defs/BrowserApp/properties/userTypes",
        "/$defs/SessionApp/properties/redirectUris",
        "/$defs/SessionApp/properties/postLogoutRedirectUris",
        "/$defs/SessionApp/properties/products",
        "/$defs/SessionApp/properties/tokenAttributes",
        "/$defs/SessionApp/properties/userTypes",
        "/$defs/UserType/properties/attributes",
    ] {
        install_bounds(schema, pointer, json!({"uniqueItems": true}));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use jsonschema::{Draft, JSONSchema};
    use registry_platform_yaml::Reader;

    use super::*;
    use crate::task_connection::read;

    const PLATFORM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../products/platform");

    fn validator() -> JSONSchema {
        let schema: Value =
            serde_json::from_str(&schema_documents().unwrap()[TASK_CONNECTION_SCHEMA_FILE])
                .unwrap();
        JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&schema)
            .unwrap_or_else(|error| panic!("the schema compiles as Draft 2020-12: {error}"))
    }

    fn example() -> Value {
        let bytes =
            std::fs::read(Path::new(PLATFORM).join("examples/task-connection.yaml")).unwrap();
        Reader::new("task-connection.yaml")
            .scan(&bytes)
            .expect("the example is YAML")
            .expect("the example is not empty")
            .to_json_value()
    }

    /// The example with the member at `pointer` replaced.
    fn with(pointer: &str, value: Value) -> Value {
        let mut document = example();
        *document.pointer_mut(pointer).unwrap() = value;
        document
    }

    fn judged_alike(document: &Value, accepted: bool, case: &str) {
        let text = serde_json::to_string(document).unwrap();
        assert_eq!(
            read("task-connection.yaml", text.as_bytes()).is_ok(),
            accepted,
            "reader: {case}"
        );
        assert_eq!(validator().is_valid(document), accepted, "schema: {case}");
    }

    #[test]
    fn the_identity_receipt_schema_and_reader_agree_on_the_example_and_unknown_fields() {
        use crate::identity_generate::session_receipt;
        let schema =
            serde_json::from_str(&schema_documents().unwrap()[IDENTITY_RECEIPT_SCHEMA_FILE])
                .unwrap();
        let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
        let sample = include_bytes!("../fixtures/identity/expected/identity-receipt.json");
        let mut document: Value = serde_json::from_slice(sample).unwrap();
        assert!(validator.is_valid(&document));
        assert!(session_receipt::read("identity-receipt.json", sample).is_ok());
        document["clients"]["case-portal"]["unknown"] = json!(true);
        assert!(!validator.is_valid(&document));
        assert!(
            session_receipt::read("identity-receipt.json", document.to_string().as_bytes())
                .is_err()
        );
    }

    #[test]
    fn the_identity_receipt_distinguishes_legacy_absence_from_an_affirmed_empty_scope_set() {
        use crate::identity_generate::session_receipt;
        let schema =
            serde_json::from_str(&schema_documents().unwrap()[IDENTITY_RECEIPT_SCHEMA_FILE])
                .unwrap();
        let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
        let mut document: Value = serde_json::from_slice(include_bytes!(
            "../fixtures/identity/expected/identity-receipt.json"
        ))
        .unwrap();
        let accepts = |document: &Value, accepted| {
            assert_eq!(validator.is_valid(document), accepted);
            let bytes = serde_json::to_vec(document).unwrap();
            assert_eq!(
                session_receipt::read("identity-receipt.json", &bytes).is_ok(),
                accepted
            );
        };
        document["functionBindings"] = json!({"machineAudience": "urn:functions"});
        accepts(&document, true);
        document["functionBindings"]["serviceRoles"] = json!({
            "requester": {
                "clientId": "permits-functions-requester",
                "products": {"documents": {
                    "kind": "documents",
                    "audience": "urn:documents",
                    "accessProfiles": ["read"],
                    "scopes": []
                }}
            }
        });
        accepts(&document, true);

        let mut duplicate_scope = document.clone();
        duplicate_scope["functionBindings"]["serviceRoles"]["requester"]["products"]["documents"]
            ["scopes"] = json!(["documents:get", "documents:get"]);
        accepts(&duplicate_scope, false);

        document["functionBindings"]["serviceRoles"]["requester"]["products"]["documents"]
            .as_object_mut()
            .unwrap()
            .remove("scopes");
        accepts(&document, false);
    }

    #[test]
    fn committed_schemas_match_generated_bytes() {
        for (name, generated) in schema_documents().unwrap() {
            let committed = std::fs::read_to_string(Path::new(PLATFORM).join("schemas").join(name))
                .unwrap_or_else(|error| panic!("{name} reads: {error}"));
            assert_eq!(
                committed, generated,
                "{name} drifted from its generator; regenerate it with \
                 `cargo run -p registry-thunderid-tooling --features schema --example \
                 tooling-schemas -- --output products/platform/schemas`"
            );
        }
    }

    #[test]
    fn the_function_caller_schema_matches_its_reader() {
        let generated = function_caller_schema().unwrap();
        let committed = std::fs::read_to_string(
            Path::new(PLATFORM)
                .join("generated")
                .join(FUNCTION_CALLER_SCHEMA_FILE),
        )
        .unwrap();
        assert_eq!(committed, generated);
        let schema: Value = serde_json::from_str(&generated).unwrap();
        let validator = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let example = include_str!("../fixtures/identity/function-caller.yaml");
        let acceptable = |text: &str| {
            let document = Reader::new("function-caller.yaml")
                .read(
                    text.as_bytes(),
                    &registry_platform_yaml::Expect::one(&crate::function_caller::FORMAT),
                )
                .unwrap();
            let schema_check = validator.is_valid(&document.to_json_value());
            assert_eq!(
                crate::function_caller::read("function-caller.yaml", text.as_bytes()).is_ok(),
                schema_check
            );
            schema_check
        };
        assert!(acceptable(example));
        assert!(!acceptable(&example.replace(
            "https://service.example.test",
            "https://service.example.test/subpath"
        )));
        assert!(!acceptable(&example.replace(
            "secret:file/signing-permits-functions-caller.jwk",
            "file:/private/caller.key"
        )));
    }

    #[test]
    fn shared_blocks_are_embedded_unchanged() {
        let canonical: Value = serde_json::from_str(include_str!(
            "../../../products/platform/generated/runtime-config-blocks.schema.json"
        ))
        .unwrap();
        for (name, document) in schema_documents().unwrap() {
            let document: Value = serde_json::from_str(&document).unwrap();
            for (definition, schema) in document["$defs"].as_object().unwrap() {
                if let Some(shared) = canonical["$defs"].get(definition) {
                    assert_eq!(schema, shared, "{name} changed shared block {definition}");
                }
            }
        }
    }

    #[test]
    fn the_committed_example_is_accepted_by_schema_and_reader() {
        judged_alike(&example(), true, "the example");
    }

    #[test]
    fn endpoints_are_judged_alike_by_schema_and_reader() {
        for (url, accepted) in [
            ("https://casework.example", true),
            ("https://casework.example:8443/api", true),
            ("http://127.0.0.1:8090", true),
            ("http://localhost/api", true),
            ("http://[::1]:8090", true),
            ("http://casework.example", false),
            ("https://casework.example/api?tenant=a", false),
            ("https://casework.example/api#part", false),
            ("ftp://casework.example", false),
        ] {
            for member in ["/caseworkUrl", "/tokenEndpoint"] {
                judged_alike(
                    &with(member, json!(url)),
                    accepted,
                    &format!("{member} {url}"),
                );
            }
        }
    }

    #[test]
    fn resources_are_judged_alike_by_schema_and_reader() {
        for (resource, accepted) in [
            ("urn:registry:breg", true),
            ("https://breg.example/api", true),
            ("https://breg.example/api#part", false),
            ("registry", false),
            ("urn:registry breg", false),
            ("1urn:registry", false),
        ] {
            for member in [
                "/clientAssertionAudience",
                "/bootstrapResource",
                "/clients/task-agent/resource",
            ] {
                judged_alike(
                    &with(member, json!(resource)),
                    accepted,
                    &format!("{member} {resource}"),
                );
            }
        }
    }

    #[test]
    fn scopes_are_judged_alike_by_schema_and_reader() {
        let long = "s".repeat(crate::task_connection::MAXIMUM_SCOPE_BYTES + 1);
        let many: Vec<String> = (0..=crate::task_connection::MAXIMUM_SCOPES)
            .map(|index| format!("scope-{index}"))
            .collect();
        for (scopes, accepted) in [
            (json!(["records:get", "records:list"]), true),
            (json!([]), false),
            (json!(["records:*"]), false),
            (json!(["records get"]), false),
            (json!(["records\"get"]), false),
            (json!([long]), false),
            (json!(many), false),
            (json!(["records:get", "records:get"]), false),
        ] {
            judged_alike(
                &with("/clients/task-agent/scopes", scopes.clone()),
                accepted,
                &scopes.to_string(),
            );
        }
    }

    #[test]
    fn clients_are_judged_alike_by_schema_and_reader() {
        let client = example()["clients"]["task-agent"].clone();
        let clients = |ids: &[String]| {
            Value::Object(ids.iter().map(|id| (id.clone(), client.clone())).collect())
        };
        let bound = crate::task_connection::MAXIMUM_CLIENTS;
        for (ids, accepted) in [
            (vec!["task-agent".to_owned()], true),
            (
                (0..bound).map(|index| format!("agent-{index}")).collect(),
                true,
            ),
            (vec![], false),
            (
                (0..=bound).map(|index| format!("agent-{index}")).collect(),
                false,
            ),
            (vec!["Task-Agent".to_owned()], false),
            (vec!["task_agent".to_owned()], false),
            (vec!["task/agent".to_owned()], false),
            (vec!["a".repeat(65)], false),
        ] {
            judged_alike(
                &with("/clients", clients(&ids)),
                accepted,
                &format!("{ids:?}"),
            );
        }
    }

    fn identity_validator(file: &str) -> JSONSchema {
        let schema: Value = serde_json::from_str(&schema_documents().unwrap()[file]).unwrap();
        JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&schema)
            .unwrap_or_else(|error| panic!("the schema compiles as Draft 2020-12: {error}"))
    }

    fn identity_example(name: &str) -> Value {
        let bytes =
            std::fs::read(Path::new(PLATFORM).join("examples/identity").join(name)).unwrap();
        Reader::new(name)
            .scan(&bytes)
            .expect("the example is YAML")
            .expect("the example is not empty")
            .to_json_value()
    }

    /// The schema and the reader must agree on `document`.
    fn identity_judged_alike(
        file: &str,
        read: fn(&str, &[u8]) -> bool,
        document: &Value,
        accepted: bool,
        case: &str,
    ) {
        let text = serde_json::to_string(document).unwrap();
        assert_eq!(
            read("example.yaml", text.as_bytes()),
            accepted,
            "reader: {case}"
        );
        assert_eq!(
            identity_validator(file).is_valid(document),
            accepted,
            "schema: {case}"
        );
    }

    fn reads_facts(file: &str, bytes: &[u8]) -> bool {
        crate::identity_facts::read(file, bytes).is_ok()
    }

    fn reads_deployment(file: &str, bytes: &[u8]) -> bool {
        crate::identity_deployment::read(file, bytes).is_ok()
    }

    fn facts_judged(pointer: &str, value: Value, accepted: bool) {
        let mut document = identity_example("identity-facts.yaml");
        *document.pointer_mut(pointer).unwrap() = value.clone();
        identity_judged_alike(
            IDENTITY_FACTS_SCHEMA_FILE,
            reads_facts,
            &document,
            accepted,
            &format!("{pointer} {value}"),
        );
    }

    fn deployment_judged(pointer: &str, value: Value, accepted: bool) {
        let mut document = identity_example("identity-deployment.yaml");
        *document.pointer_mut(pointer).unwrap() = value.clone();
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &document,
            accepted,
            &format!("{pointer} {value}"),
        );
    }

    #[test]
    fn the_identity_examples_are_accepted_by_schema_and_reader() {
        identity_judged_alike(
            IDENTITY_FACTS_SCHEMA_FILE,
            reads_facts,
            &identity_example("identity-facts.yaml"),
            true,
            "the facts example",
        );
        let deployment = identity_example("identity-deployment.yaml");
        let text = serde_json::to_string(&deployment).unwrap();
        assert!(identity_validator(IDENTITY_DEPLOYMENT_SCHEMA_FILE).is_valid(&deployment));
        // The reader needs the key file beside the example only at generation
        // time; reading the document alone does not open it.
        assert!(reads_deployment("example.yaml", text.as_bytes()));
    }

    #[test]
    fn audience_names_are_local_ids_in_schema_and_reader() {
        let mut document = Reader::new("deployment.yaml")
            .scan(include_bytes!(
                "../fixtures/identity/registers/deployment.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &document,
            true,
            "several instances of one product",
        );
        document["audiences"]["bad/name"] = json!("urn:registry:other");
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &document,
            false,
            "invalid audience name",
        );
    }

    #[test]
    fn deployment_schema_describes_audience_names_and_session_product_references() {
        let schema: Value =
            serde_json::from_str(&schema_documents().unwrap()[IDENTITY_DEPLOYMENT_SCHEMA_FILE])
                .unwrap();
        assert_eq!(
            schema["properties"]["audiences"]["propertyNames"]["$ref"],
            "#/$defs/LocalId"
        );
        for definition in ["SessionApp", "SessionExchangeClient"] {
            let products = &schema["$defs"][definition]["properties"]["products"];
            let description = products["description"].as_str().unwrap();
            assert!(description.contains("`product`"), "{definition}");
            assert!(description.contains("`audiences`"), "{definition}");
            assert_eq!(products["minItems"], 1);
            assert_eq!(products["maxItems"], 8);
            assert_eq!(products["uniqueItems"], true);
        }
    }

    #[test]
    fn deployment_schema_declares_a_list_claim_value_a_set() {
        let schema: Value =
            serde_json::from_str(&schema_documents().unwrap()[IDENTITY_DEPLOYMENT_SCHEMA_FILE])
                .unwrap();
        let list = schema["$defs"]["ClaimValue"]["anyOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|branch| branch["type"] == "array")
            .expect("an array branch");
        assert_eq!(list["uniqueItems"], true);
    }

    #[test]
    fn person_and_named_audiences_are_absolute_uris_in_schema_and_reader() {
        let longest = format!("urn:{}", "a".repeat(4096 - "urn:".len()));
        let too_long = format!("{longest}a");
        for (audience, accepted) in [
            ("urn:registry:person", true),
            ("https://id.registry.example/person", true),
            ("not a uri", false),
            ("urn:registry:person#fragment", false),
            ("https://user:secret@id.registry.example/person", false),
            ("person", false),
            (longest.as_str(), true),
            (too_long.as_str(), false),
        ] {
            for (field, value) in [
                ("personAudience", json!(audience)),
                ("audiences", json!({"farmers": audience})),
            ] {
                let mut document = identity_example("identity-deployment.yaml");
                document[field] = value;
                identity_judged_alike(
                    IDENTITY_DEPLOYMENT_SCHEMA_FILE,
                    reads_deployment,
                    &document,
                    accepted,
                    field,
                );
            }
        }
    }

    #[test]
    fn identity_envelopes_are_judged_alike_by_schema_and_reader() {
        for (pointer, value, accepted) in [
            ("/kind", json!("PlatformIdentityFacts"), true),
            ("/kind", json!("PlatformIdentityDeployment"), false),
            (
                "/apiVersion",
                json!("id.registrystack.org/formats/platform/identity-facts/v2"),
                false,
            ),
        ] {
            facts_judged(pointer, value, accepted);
        }
        deployment_judged("/kind", json!("PlatformIdentityFacts"), false);
    }

    #[test]
    fn delegating_clients_are_judged_alike_by_schema_and_reader() {
        for (clients, accepted) in [
            (json!([]), true),
            (json!(["case-portal"]), true),
            (json!(["case-portal", "case-portal"]), false),
            (json!("unrestricted"), false),
            (json!(["unrestricted"]), false),
            (json!([""]), false),
            (json!([1]), false),
        ] {
            let mut document = identity_example("identity-facts.yaml");
            document["allowedClients"] = json!("unrestricted");
            document["delegatingClients"] = clients.clone();
            identity_judged_alike(
                IDENTITY_FACTS_SCHEMA_FILE,
                reads_facts,
                &document,
                accepted,
                &clients.to_string(),
            );
        }
    }

    #[test]
    fn admission_is_judged_alike_by_schema_and_reader() {
        for (value, accepted) in [
            (json!("unrestricted"), true),
            (json!(["case-portal"]), true),
            (json!([]), false),
            (json!(["case-portal", "case-portal"]), false),
            (json!("everyone"), false),
            (json!([1]), false),
        ] {
            facts_judged("/allowedClients", value, accepted);
        }
    }

    #[test]
    fn the_call_context_member_is_judged_alike_by_schema_and_reader() {
        let longest = "k".repeat(crate::identity_facts::MAXIMUM_NAME_BYTES);
        let too_long = "k".repeat(crate::identity_facts::MAXIMUM_NAME_BYTES + 1);
        let omitted = identity_example("identity-facts.yaml");
        assert!(omitted.get("callContext").is_none(), "the example omits it");
        identity_judged_alike(
            IDENTITY_FACTS_SCHEMA_FILE,
            reads_facts,
            &omitted,
            true,
            "no call context verifier",
        );
        for (member, accepted) in [
            (json!({"type": "compared-clean"}), true),
            (json!({"type": "not-compared"}), true),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": "office-2026"}),
                true,
            ),
            (json!({"type": "reused", "issuerId": "farm-office"}), true),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": longest}),
                true,
            ),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": null}),
                false,
            ),
            (Value::Null, false),
            (json!({}), false),
            (json!({"issuerKeys": "compared-clean"}), false),
            (json!({"type": "fetched"}), false),
            (json!({"type": "reused"}), false),
            (json!({"type": "reused", "kid": "office-2026"}), false),
            (
                json!({"type": "compared-clean", "issuerId": "farm-office"}),
                false,
            ),
            (json!({"type": "not-compared", "kid": "office-2026"}), false),
            (
                json!({"type": "reused", "issuerId": "farm-office", "verifier": "secret:file/call-context.jwks.json"}),
                false,
            ),
            (json!({"type": "reused", "issuerId": "Farm Office"}), false),
            (json!({"type": "reused", "issuerId": ""}), false),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": "office 2026"}),
                false,
            ),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": ""}),
                false,
            ),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": "clé"}),
                false,
            ),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": too_long}),
                false,
            ),
            (
                json!({"type": "reused", "issuerId": "farm-office", "kid": 7}),
                false,
            ),
        ] {
            let mut document = omitted.clone();
            document["callContext"] = member.clone();
            identity_judged_alike(
                IDENTITY_FACTS_SCHEMA_FILE,
                reads_facts,
                &document,
                accepted,
                &member.to_string(),
            );
        }
    }

    #[test]
    fn claims_are_judged_alike_by_schema_and_reader() {
        // The example's profiles require registry_principal, so every case
        // keeps it declared.
        for (claims, accepted) in [
            (json!({"registry_principal": "string"}), true),
            (
                json!({"registry_principal": "string", "evidence_tags": "string-array"}),
                true,
            ),
            (json!({"registry_principal": "number"}), false),
            (
                json!({"registry_principal": "string", "bad name": "string"}),
                false,
            ),
            (json!({"registry_principal": "string", "": "string"}), false),
        ] {
            facts_judged("/claims", claims, accepted);
        }
    }

    #[test]
    fn required_claims_are_judged_alike_by_schema_and_reader() {
        let many: Vec<String> = (0..=crate::identity_facts::MAXIMUM_CLAIMS)
            .map(|index| format!("claim_{index}"))
            .collect();
        for (required, accepted) in [
            (json!(["registry_role"]), true),
            (json!([]), true),
            (json!(["registry_role", "registry_role"]), false),
            (json!(["bad name"]), false),
            (json!(many), false),
        ] {
            facts_judged(
                "/accessProfiles/0/requiredClaims",
                required.clone(),
                accepted,
            );
        }
    }

    #[test]
    fn secret_references_are_judged_alike_by_schema_and_reader() {
        for (member, valid) in [
            (
                "/browserApps/0/clientSecretRef",
                "secret:env/PORTAL_APP_SECRET",
            ),
            ("/users/0/passwordRef", "secret:env/OFFICER_PASSWORD"),
        ] {
            for (reference, accepted) in [
                (valid, true),
                ("secret:file/staff-portal.secret", false),
                ("secret:env/lowercase", false),
                ("plain-text", false),
            ] {
                deployment_judged(member, json!(reference), accepted);
            }
        }
    }

    #[test]
    fn principal_ids_are_judged_alike_by_schema_and_reader() {
        for (member, valid) in [
            ("/clients/0/id", "machine-client"),
            ("/browserApps/0/id", "portal-app"),
            ("/users/0/id", "officer"),
        ] {
            for (id, accepted) in [
                (valid, true),
                ("Case-Portal", false),
                ("case portal", false),
                ("", false),
            ] {
                deployment_judged(member, json!(id), accepted);
            }
        }
    }

    #[test]
    fn roles_are_judged_alike_by_schema_and_reader() {
        deployment_judged("/users/0/roles", json!([]), true);
        let mut document = identity_example("identity-deployment.yaml");
        document["clients"][0]
            .as_object_mut()
            .unwrap()
            .remove("roles");
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &document,
            false,
            "a client without roles",
        );
        let many: Vec<Value> = (0..=crate::identity_deployment::MAXIMUM_ROLES)
            .map(|index| json!(format!("job-{index}")))
            .collect();
        for (roles, accepted) in [
            (json!(["case-reader"]), true),
            (json!(["case-reader", "case-reader"]), false),
            (json!(["Case Reader"]), false),
            (json!([]), false),
            (Value::Array(many), false),
        ] {
            deployment_judged("/clients/0/roles", roles, accepted);
        }
    }

    #[test]
    fn identity_schemas_are_closed() {
        for file in [IDENTITY_FACTS_SCHEMA_FILE, IDENTITY_DEPLOYMENT_SCHEMA_FILE] {
            let schema: Value = serde_json::from_str(&schema_documents().unwrap()[file]).unwrap();
            assert_eq!(schema["additionalProperties"], json!(false), "{file}");
        }
        let mut document = identity_example("identity-facts.yaml");
        document["surprise"] = json!(true);
        identity_judged_alike(
            IDENTITY_FACTS_SCHEMA_FILE,
            reads_facts,
            &document,
            false,
            "an unknown member",
        );
    }

    #[test]
    fn session_exchange_clients_are_judged_alike_by_schema_and_reader() {
        let with_entry = |entry: Value| {
            let mut document = identity_example("identity-deployment.yaml");
            document["sessionExchangeClients"] = json!([entry]);
            document
        };
        let valid = json!({
            "id": "citizen-product-exchange",
            "identityProvider": "https://esignet.example.org",
            "products": ["breg", "casework"],
            "roles": []
        });
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(valid.clone()),
            true,
            "scope-free session exchange client",
        );
        let mut with_role = valid.clone();
        with_role["roles"] = json!(["resident-applicant"]);
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(with_role),
            true,
            "scoped session exchange client",
        );
        for missing in ["id", "identityProvider", "products", "roles"] {
            let mut stripped = valid.clone();
            stripped.as_object_mut().unwrap().remove(missing);
            identity_judged_alike(
                IDENTITY_DEPLOYMENT_SCHEMA_FILE,
                reads_deployment,
                &with_entry(stripped),
                false,
                &format!("missing {missing}"),
            );
        }
        let mut http_provider = valid.clone();
        http_provider["identityProvider"] = json!("http://esignet.example.org");
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(http_provider),
            false,
            "http identityProvider",
        );
        let mut empty_products = valid.clone();
        empty_products["products"] = json!([]);
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(empty_products),
            false,
            "empty products",
        );
        let mut duplicate_product = valid.clone();
        duplicate_product["products"] = json!(["breg", "breg"]);
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(duplicate_product),
            false,
            "duplicate product",
        );
        let mut duplicate_role = valid.clone();
        duplicate_role["roles"] = json!(["resident-applicant", "resident-applicant"]);
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(duplicate_role),
            false,
            "duplicate role",
        );
        let many_roles: Vec<Value> = (0..=crate::identity_deployment::MAXIMUM_ROLES)
            .map(|index| json!(format!("role-{index}")))
            .collect();
        let mut too_many_roles = valid;
        too_many_roles["roles"] = Value::Array(many_roles);
        identity_judged_alike(
            IDENTITY_DEPLOYMENT_SCHEMA_FILE,
            reads_deployment,
            &with_entry(too_many_roles),
            false,
            "too many roles",
        );
    }

    #[test]
    fn the_identity_receipt_accepts_session_exchange_clients_and_refuses_unknown_fields() {
        use crate::identity_generate::session_receipt;
        let schema =
            serde_json::from_str(&schema_documents().unwrap()[IDENTITY_RECEIPT_SCHEMA_FILE])
                .unwrap();
        let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
        let mut document: Value = serde_json::from_slice(include_bytes!(
            "../fixtures/identity/expected/identity-receipt.json"
        ))
        .unwrap();
        document["sessionExchangeClients"] = json!({
            "citizen-product-exchange": {
                "roles": ["resident-applicant"],
                "products": {
                    "breg": {
                        "kind": "breg",
                        "accessProfiles": [],
                        "audience": "urn:breg:example",
                        "scopes": []
                    },
                    "casework": {
                        "kind": "casework",
                        "accessProfiles": ["resident-applications"],
                        "audience": "urn:casework:applications",
                        "scopes": ["casework:apply"]
                    }
                },
                "audiences": ["urn:breg:example", "urn:casework:applications"],
                "scopes": {
                    "urn:breg:example": [],
                    "urn:casework:applications": ["casework:apply"]
                }
            }
        });
        assert!(validator.is_valid(&document));
        assert!(session_receipt::read(
            "identity-receipt.json",
            serde_json::to_vec(&document).unwrap().as_slice()
        )
        .is_ok());

        document["sessionExchangeClients"]["citizen-product-exchange"]["extra"] = json!(true);
        assert!(!validator.is_valid(&document));
        assert!(session_receipt::read(
            "identity-receipt.json",
            serde_json::to_vec(&document).unwrap().as_slice()
        )
        .is_err());
    }
}

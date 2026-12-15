//! The credential catalog, derived from what Evidence publishes.
//!
//! Every credential this service offers is one Evidence already agreed to issue
//! holder-bound. The catalog is built from the Evidence definitions document
//! and from nothing else: there is no configuration member to write an entry
//! into, and no member of this module accepts a hand-written one. One deployment
//! generation therefore cannot publish a credential description the matching
//! Evidence generation would refuse.
//!
//! Two rules narrow the document to what a wallet can actually be handed:
//!
//! - a definition whose subject bindings are audience-scoped is dropped. Such a
//!   credential names a relying party rather than a holder key, and offering it
//!   to a wallet would launder an audience-scoped assertion into one;
//! - a definition that does not permit the holder-bound batch response is
//!   dropped. This service requests that exact response from Evidence for every
//!   credential delivery;
//! - a requirement carried by more than one definition is dropped, because the
//!   protocol identifies a credential by one identifier and this service will
//!   not choose between two shapes of it on a wallet's behalf.

use std::collections::BTreeMap;

use registry_evidence_client::{
    AssuranceProfile, DefinitionDisplay, DefinitionResponseFormat, DefinitionSubject, DisplayLogo,
    EvidenceClientError, EvidenceDefinition, EvidenceDefinitionsDocument, ExpectedOutputDocument,
    SubjectBindingMode, MAXIMUM_EXPECTED_OUTPUTS, MAXIMUM_HOLDER_KEYS,
};
use registry_platform_yaml::LocalizedText;
use serde_json::{json, Map, Value};

use crate::{config::DeliveryConfig, CREDENTIAL_FORMAT};

/// The proof signing algorithm a wallet must use, and the algorithm Evidence
/// signs a holder-bound credential with. Both are fixed by the frozen profile.
pub(crate) const ES256: &str = "ES256";

/// The two binding methods a holder may present. Both are self-contained in
/// the proof header; the `did:jwk` form is decoded locally and never resolved
/// over the network.
const JWK_BINDING: &str = "jwk";
const DID_JWK_BINDING: &str = "did:jwk";

/// One credential this service can offer, as Evidence described it.
#[derive(Debug, Clone)]
pub struct CredentialConfiguration {
    /// The `credential_configuration_id` a wallet names, which is the Evidence
    /// requirement identifier and never a value of this service's own.
    pub id: String,
    /// The SD-JWT VC type, as Evidence publishes it.
    pub vct: String,
    pub purpose: String,
    pub configuration_revision: String,
    pub subjects: Vec<DefinitionSubject>,
    pub expected_outputs: Vec<ExpectedOutputDocument>,
    credential_metadata: Value,
}

/// Everything derived from one Evidence definitions document.
#[derive(Debug, Clone)]
pub struct CredentialCatalog {
    pub issued_by: String,
    pub provided_by: String,
    pub assurance_profile: AssuranceProfile,
    issuer_display: Option<Value>,
    /// Effective holder-key ceiling reported by the backing Evidence
    /// deployment, bounded again by the requester's compile-time ceiling.
    maximum_holder_keys: usize,
    entries: BTreeMap<String, CredentialConfiguration>,
}

impl CredentialCatalog {
    /// Derive the catalog from what Evidence published.
    pub fn derive(document: &EvidenceDefinitionsDocument) -> Result<Self, EvidenceClientError> {
        // Discovery is authenticated authoring input, but its values still have
        // to form a request accepted by the public Evidence contract. Refuse the
        // complete catalog rather than advertise a partial deployment whose
        // malformed sibling would fail only after a wallet spent its token.
        document.validate_for_request()?;
        let mut entries: BTreeMap<String, CredentialConfiguration> = BTreeMap::new();
        let mut ambiguous: Vec<String> = Vec::new();
        for definition in &document.definitions {
            if definition.subject_binding_mode != Some(SubjectBindingMode::HolderBound) {
                continue;
            }
            let Some(configuration) = configuration_for(definition) else {
                continue;
            };
            if entries
                .insert(configuration.id.clone(), configuration)
                .is_some()
            {
                ambiguous.push(definition.requirement.clone());
            }
        }
        for requirement in ambiguous {
            entries.remove(&requirement);
        }
        let maximum_holder_keys =
            usize::from(document.maximum_holder_bound_batch_size).min(MAXIMUM_HOLDER_KEYS);
        // Zero is outside the definitions contract. Treat such a document as
        // incapable of serving holder-bound credentials instead of silently
        // widening it to one.
        if maximum_holder_keys == 0 {
            entries.clear();
        }
        Ok(Self {
            issued_by: document.issued_by.clone(),
            provided_by: document.provided_by.clone(),
            assurance_profile: document.assurance_profile,
            issuer_display: document
                .issuer_display
                .as_ref()
                .map(|issuer| Value::Array(display_entries(&issuer.label, issuer.logo.as_ref()))),
            maximum_holder_keys,
            entries,
        })
    }

    /// The configuration a wallet named, when this service publishes one.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&CredentialConfiguration> {
        self.entries.get(id)
    }

    /// Every published configuration, in identifier order.
    pub fn configurations(&self) -> impl Iterator<Item = &CredentialConfiguration> {
        self.entries.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Effective batch ceiling shared by metadata, offers, and credential
    /// validation. It is derived once from authenticated Evidence discovery.
    #[must_use]
    pub fn maximum_holder_keys(&self) -> usize {
        self.maximum_holder_keys
    }

    /// The published issuer metadata document.
    ///
    /// `credential_configurations_supported` is this catalog, rendered. Nothing
    /// else in the process can add an entry to it.
    #[must_use]
    pub fn issuer_metadata(&self, config: &DeliveryConfig) -> Value {
        // The configured identifier, verbatim. It is held in its published
        // spelling by the configuration that loaded it, so publishing anything
        // derived from it here would be a second opinion on one identifier.
        let issuer = &config.credential_issuer;
        let mut supported = Map::new();
        for (id, configuration) in &self.entries {
            supported.insert(
                id.clone(),
                json!({
                    "format": CREDENTIAL_FORMAT,
                    "vct": configuration.vct,
                    "credential_metadata": configuration.credential_metadata,
                    "cryptographic_binding_methods_supported": [JWK_BINDING, DID_JWK_BINDING],
                    "credential_signing_alg_values_supported": [ES256],
                    // An object keyed by proof type, not a list of type names.
                    "proof_types_supported": {
                        "jwt": {"proof_signing_alg_values_supported": [ES256]},
                    },
                }),
            );
        }
        let mut metadata = json!({
            "credential_issuer": issuer,
            "credential_endpoint": format!("{issuer}{}", crate::service::CREDENTIAL_PATH),
            "nonce_endpoint": format!("{issuer}{}", crate::service::NONCE_PATH),
            "authorization_servers": [issuer],
            "credential_configurations_supported": Value::Object(supported),
        });
        if let Some(display) = &self.issuer_display {
            metadata["display"] = display.clone();
        }
        if self.maximum_holder_keys() > 1 {
            // The ceiling comes from authenticated Evidence discovery and is
            // pinned into each offer. It can never exceed either the backing
            // deployment's effective bundle limit or the client request limit.
            // One proof is the ordinary credential endpoint shape, so the
            // optional batch capability is published only when at least two
            // proofs can be honored together.
            metadata["batch_credential_issuance"] =
                json!({"batch_size": self.maximum_holder_keys()});
        }
        metadata
    }
}

/// The authorization server metadata for this service's own token endpoint.
///
/// This service is the authorization server for the only grant it supports, so
/// a wallet that read the issuer metadata can find the token endpoint the same
/// way it would find any other: RFC 8414 discovery at the issuer origin.
#[must_use]
pub fn authorization_server_metadata(config: &DeliveryConfig) -> Value {
    let issuer = &config.credential_issuer;
    json!({
        "issuer": issuer,
        "token_endpoint": format!("{issuer}{}", crate::service::TOKEN_PATH),
        "grant_types_supported": [crate::PRE_AUTHORIZED_CODE_GRANT_TYPE],
        "token_endpoint_auth_methods_supported": ["none"],
        // A pre-authorized code is redeemed by whoever holds it, with no client
        // registration and no client authentication. Stating so is what tells a
        // wallet it may redeem one without an identity of its own, and it
        // matches the auth method published above.
        "pre-authorized_grant_anonymous_access_supported": true,
    })
}

/// Translate one holder-bound definition, or decline it.
///
/// A definition whose concepts the Evidence client would refuse to request is
/// declined rather than published: metadata describing a credential this
/// service could never ask for is metadata a wallet would be misled by.
fn configuration_for(definition: &EvidenceDefinition) -> Option<CredentialConfiguration> {
    if !definition
        .response_formats
        .contains(&DefinitionResponseFormat::SdJwtVcBatch)
    {
        return None;
    }
    let mut expected_outputs = Vec::with_capacity(definition.concepts.len());
    for concept in &definition.concepts {
        let expected = if concept.form.is_list() {
            concept.list_expected_output()
        } else {
            concept.scalar_expected_output()
        }?;
        expected_outputs.push(expected);
    }
    if expected_outputs.is_empty() || expected_outputs.len() > MAXIMUM_EXPECTED_OUTPUTS {
        return None;
    }
    if definition.subjects.is_empty() {
        return None;
    }
    Some(CredentialConfiguration {
        id: definition.requirement.clone(),
        vct: definition.evidence_type.clone(),
        purpose: definition.purpose.clone(),
        configuration_revision: definition.configuration_revision.clone(),
        subjects: definition.subjects.clone(),
        expected_outputs,
        credential_metadata: credential_metadata(definition),
    })
}

fn credential_metadata(definition: &EvidenceDefinition) -> Value {
    let style = definition.display.as_ref();
    let mut display = display_for(
        &definition.handle,
        definition.label.as_ref(),
        style.and_then(|style| style.logo.as_ref()),
    );
    if let Some(DefinitionDisplay {
        background_color: Some(background),
        text_color: Some(text),
        ..
    }) = style
    {
        for entry in &mut display {
            entry["background_color"] = json!(background);
            entry["text_color"] = json!(text);
        }
    }

    // Order only the wallet descriptions. The Evidence request keeps discovery order.
    let order = style
        .map(|style| style.order.as_slice())
        .unwrap_or_default();
    let mut outputs: Vec<_> = definition.concepts.iter().collect();
    outputs.sort_unstable_by_key(|output| {
        let rank = order.iter().position(|name| name == &output.handle);
        (rank.unwrap_or(order.len()), &output.handle)
    });
    let claims: Vec<_> = outputs
        .into_iter()
        .map(|output| {
            json!({
                "path": [output.sd_jwt_vc_claim.as_ref().unwrap_or(&output.concept)],
                "display": display_for(&output.handle, output.label.as_ref(), None),
            })
        })
        .collect();
    json!({"display": display, "claims": claims})
}

fn display_for(
    handle: &str,
    label: Option<&LocalizedText>,
    logo: Option<&DisplayLogo>,
) -> Vec<Value> {
    if let Some(label) = label {
        return display_entries(label, logo);
    }
    // Validated definition and output handles start with an ASCII letter.
    let mut name = handle.replace(['-', '_'], " ");
    name[..1].make_ascii_uppercase();
    display_entries(&LocalizedText::Plain(name), logo)
}

fn display_entries(label: &LocalizedText, logo: Option<&DisplayLogo>) -> Vec<Value> {
    let entry = |name: &str, locale: Option<&str>| {
        let mut entry = json!({"name": name});
        if let Some(locale) = locale {
            entry["locale"] = json!(locale);
        }
        if let Some(logo) = logo {
            entry["logo"] = json!({"uri": logo.uri});
            let alt_text = match &logo.alt_text {
                Some(LocalizedText::Plain(text)) => Some(text),
                Some(LocalizedText::Localized(texts)) => locale.and_then(|locale| {
                    texts
                        .iter()
                        .find(|(tag, _)| tag.eq_ignore_ascii_case(locale))
                        .map(|(_, text)| text)
                }),
                None => None,
            };
            if let Some(text) = alt_text {
                entry["logo"]["alt_text"] = json!(text);
            }
        }
        entry
    };
    match label {
        LocalizedText::Plain(name) => vec![entry(name, None)],
        LocalizedText::Localized(names) => names
            .iter()
            .map(|(locale, name)| entry(name, Some(locale)))
            .collect(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use registry_platform_yaml::LocalizedText;

    use crate::config::DeliveryConfig;

    pub(crate) const DEFINITIONS: &str = r#"{
      "schema": "registry.evidence-definitions/v1",
      "assuranceProfile": "local",
      "audience": "https://wallet.example.org",
      "issuedBy": "https://registry.example.org",
      "providedBy": "https://provider.example.org",
      "maximumHolderBoundBatchSize": 4,
      "definitions": [
        {
          "handle": "holder-bound",
          "requirement": "urn:example:requirement:holder-bound",
          "configurationRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          "kind": "criterion",
          "subjectBindingMode": "holder-bound",
          "evidenceType": "urn:example:evidence-type:holder-bound",
          "purpose": "urn:example:purpose:demonstration",
          "responseFormats": ["sd-jwt-vc", "sd-jwt-vc-batch"],
          "referenceFrameworks": ["urn:example:framework:holder-bound"],
          "subjects": [
            {
              "role": "primary",
              "cardinality": "one",
              "selector": {
                "profile": "identifier-v1",
                "valueOrigin": "request",
                "maximumAggregateBytes": 64,
                "fields": [
                  {"type": "string", "name": "identifier", "minimumBytes": 1, "maximumBytes": 64}
                ]
              }
            }
          ],
          "concepts": [{"handle": "outcome", "concept": "urn:example:concept:outcome", "required": true, "form": {"type": "boolean"}}]
        },
        {
          "handle": "audience-scoped",
          "requirement": "urn:example:requirement:audience-scoped",
          "configurationRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          "kind": "criterion",
          "evidenceType": "urn:example:evidence-type:audience-scoped",
          "purpose": "urn:example:purpose:demonstration",
          "responseFormats": ["signed-jws"],
          "referenceFrameworks": ["urn:example:framework:audience-scoped"],
          "subjects": [
            {
              "role": "primary",
              "cardinality": "one",
              "selector": {
                "profile": "identifier-v1",
                "valueOrigin": "request",
                "maximumAggregateBytes": 64,
                "fields": [
                  {"type": "string", "name": "identifier", "minimumBytes": 1, "maximumBytes": 64}
                ]
              }
            }
          ],
          "concepts": [{"handle": "outcome", "concept": "urn:example:concept:outcome", "required": true, "form": {"type": "boolean"}}]
        }
      ]
    }"#;

    pub(crate) fn document() -> EvidenceDefinitionsDocument {
        serde_json::from_str(DEFINITIONS).expect("the definitions document parses")
    }

    fn catalog() -> CredentialCatalog {
        CredentialCatalog::derive(&document()).expect("the catalog is valid")
    }

    fn issuer_metadata(document: &EvidenceDefinitionsDocument) -> Value {
        CredentialCatalog::derive(document)
            .expect("the catalog is valid")
            .issuer_metadata(&crate::config::tests::valid_config())
    }

    fn credential_metadata(document: &EvidenceDefinitionsDocument) -> Value {
        let metadata = issuer_metadata(document);
        let configuration = &metadata["credential_configurations_supported"]
            ["urn:example:requirement:holder-bound"];
        assert!(configuration.get("display").is_none());
        configuration["credential_metadata"].clone()
    }

    #[test]
    fn the_default_credential_name_is_the_identifier_made_readable() {
        let mut document = document();
        let definition = &mut document.definitions[0];
        definition.handle = "review-status_card".to_owned();
        definition.concepts[0].handle = "review_result".to_owned();

        let metadata = credential_metadata(&document);
        let display = json!([{"name": "Review status card"}]);
        let claims = json!([{
            "path": ["urn:example:concept:outcome"],
            "display": [{"name": "Review result"}]
        }]);
        assert!(metadata["display"] == display);
        assert!(metadata["claims"] == claims);
    }

    fn translated_document(alt_text: Value) -> EvidenceDefinitionsDocument {
        let mut document = document();
        let definition = &mut document.definitions[0];
        definition.label = Some(LocalizedText::Localized(BTreeMap::from([
            ("fr-CA".to_owned(), "Attestation".to_owned()),
            ("en".to_owned(), "Certificate".to_owned()),
        ])));
        definition.display = Some(
            serde_json::from_value(json!({
                "logo": {"uri": "https://registry.example.org/logo.png", "altText": alt_text}
            }))
            .expect("the display parses"),
        );
        document
    }

    #[test]
    fn authored_names_are_published_per_language_and_a_plain_name_carries_no_locale() {
        let mut document = translated_document(json!("Seal"));
        document.definitions[0].concepts[0].label =
            Some(LocalizedText::Plain("Decision".to_owned()));

        let metadata = credential_metadata(&document);
        let logo = json!({"uri": "https://registry.example.org/logo.png", "alt_text": "Seal"});
        let display = json!([
            {"name": "Certificate", "locale": "en", "logo": logo},
            {"name": "Attestation", "locale": "fr-CA", "logo": logo}
        ]);
        let claim_display = json!([{"name": "Decision"}]);
        assert!(metadata["display"] == display);
        assert!(metadata["claims"][0]["display"] == claim_display);
    }

    #[test]
    fn a_missing_translation_is_omitted_never_copied_from_another_language() {
        let mut document = translated_document(json!({"en": "Seal"}));
        document.definitions[0].concepts[0].label = Some(LocalizedText::Localized(BTreeMap::from(
            [("fr-CA".to_owned(), "Décision".to_owned())],
        )));

        let metadata = credential_metadata(&document);
        let display = json!([
            {
                "name": "Certificate", "locale": "en",
                "logo": {"uri": "https://registry.example.org/logo.png", "alt_text": "Seal"}
            },
            {
                "name": "Attestation", "locale": "fr-CA",
                "logo": {"uri": "https://registry.example.org/logo.png"}
            }
        ]);
        let claim_display = json!([{"name": "Décision", "locale": "fr-CA"}]);
        assert!(metadata["display"] == display);
        assert!(metadata["claims"][0]["display"] == claim_display);
    }

    #[test]
    fn absent_branding_publishes_no_branding_member() {
        let mut document = document();
        document.definitions[0].label = Some(LocalizedText::Plain("Certificate".to_owned()));

        let metadata = credential_metadata(&document);
        let display = json!([{"name": "Certificate"}]);
        assert!(metadata["display"] == display);
    }

    fn multi_output_document() -> EvidenceDefinitionsDocument {
        let mut document = document();
        let definition = &mut document.definitions[0];
        let output = &definition.concepts[0];
        // Discovery order and concept identifier order both differ from output name order.
        definition.concepts = [
            ("charlie", "b"),
            ("bravo", "a"),
            ("delta", "c"),
            ("alpha", "d"),
        ]
        .into_iter()
        .map(|(handle, id)| registry_evidence_client::DefinitionConcept {
            handle: handle.to_owned(),
            concept: format!("urn:example:concept:{id}"),
            ..output.clone()
        })
        .collect();
        document
    }

    #[test]
    fn claims_follow_display_order_then_name_order_with_one_path_each() {
        let mut document = multi_output_document();
        let alpha = json!({"path": ["urn:example:concept:d"], "display": [{"name": "Alpha"}]});
        let bravo = json!({"path": ["urn:example:concept:a"], "display": [{"name": "Bravo"}]});
        let charlie = json!({"path": ["urn:example:concept:b"], "display": [{"name": "Charlie"}]});
        let delta = json!({"path": ["urn:example:concept:c"], "display": [{"name": "Delta"}]});
        let by_name = json!([alpha, bravo, charlie, delta]);
        assert!(credential_metadata(&document)["claims"] == by_name);

        document.definitions[0].display = Some(
            serde_json::from_value(json!({"order": ["delta", "bravo"]}))
                .expect("the display parses"),
        );
        let ordered = json!([delta, bravo, alpha, charlie]);
        assert!(credential_metadata(&document)["claims"] == ordered);
    }

    fn project_details(output: &mut registry_evidence_client::DefinitionConcept) {
        output.form = serde_json::from_value(json!({"type": "structured"}))
            .expect("the structured form parses");
        output.sd_jwt_vc_claim = Some("decision_details".to_owned());
        output.label = Some(LocalizedText::Plain("Details".to_owned()));
    }

    #[test]
    fn a_projected_structured_value_is_described_under_its_claim_name() {
        let mut document = document();
        project_details(&mut document.definitions[0].concepts[0]);

        let metadata = credential_metadata(&document);
        let claims = json!([{"path": ["decision_details"], "display": [{"name": "Details"}]}]);
        assert!(metadata["claims"] == claims);
    }

    #[test]
    fn technical_members_are_never_described_as_claims() {
        let metadata = credential_metadata(&document());
        let claims = json!([{
            "path": ["urn:example:concept:outcome"],
            "display": [{"name": "Outcome"}]
        }]);
        assert!(metadata["claims"] == claims);

        let mut document = multi_output_document();
        project_details(&mut document.definitions[0].concepts[0]);
        let claims = json!([
            {"path": ["urn:example:concept:d"], "display": [{"name": "Alpha"}]},
            {"path": ["urn:example:concept:a"], "display": [{"name": "Bravo"}]},
            {"path": ["decision_details"], "display": [{"name": "Details"}]},
            {"path": ["urn:example:concept:c"], "display": [{"name": "Delta"}]}
        ]);
        assert!(credential_metadata(&document)["claims"] == claims);
    }

    fn document_with_issuer_display() -> EvidenceDefinitionsDocument {
        let mut document = document();
        document.issuer_display = Some(
            serde_json::from_value(json!({
                "label": {"fr": "Registre", "en": "Registry"},
                "logo": {"uri": "https://registry.example.org/seal.png", "altText": {"en": "Seal"}}
            }))
            .expect("the issuer display parses"),
        );
        document
    }

    #[test]
    fn issuer_display_is_published_only_when_evidence_states_one() {
        assert!(issuer_metadata(&document()).get("display").is_none());

        let metadata = issuer_metadata(&document_with_issuer_display());
        let display = json!([
            {
                "name": "Registry", "locale": "en",
                "logo": {"uri": "https://registry.example.org/seal.png", "alt_text": "Seal"}
            },
            {
                "name": "Registre", "locale": "fr",
                "logo": {"uri": "https://registry.example.org/seal.png"}
            }
        ]);
        assert!(metadata["display"] == display);
    }

    #[test]
    fn metadata_carries_only_catalog_text() {
        let mut document = document();
        let definition = &mut document.definitions[0];
        definition.label = Some(LocalizedText::Plain("Certificate".to_owned()));
        definition.concepts[0].label = Some(LocalizedText::Plain("Decision".to_owned()));
        definition.display = Some(
            serde_json::from_value(json!({
                "backgroundColor": "#12107C", "textColor": "#FFFFFF"
            }))
            .expect("the display parses"),
        );

        // Pin the whole public document so extra fields fail without printing their contents.
        let metadata = issuer_metadata(&document);
        let expected = expected_issuer_metadata(json!({
            "display": [{
                "name": "Certificate",
                "background_color": "#12107C",
                "text_color": "#FFFFFF"
            }],
            "claims": [{
                "path": ["urn:example:concept:outcome"],
                "display": [{"name": "Decision"}]
            }]
        }));
        assert!(metadata == expected);
    }

    fn expected_issuer_metadata(credential_metadata: Value) -> Value {
        json!({
            "credential_issuer": "https://wallet.example.org",
            "credential_endpoint": "https://wallet.example.org/credential",
            "nonce_endpoint": "https://wallet.example.org/nonce",
            "authorization_servers": ["https://wallet.example.org"],
            "batch_credential_issuance": {"batch_size": 4},
            "credential_configurations_supported": {
                "urn:example:requirement:holder-bound": {
                    "format": "dc+sd-jwt",
                    "vct": "urn:example:evidence-type:holder-bound",
                    "cryptographic_binding_methods_supported": ["jwk", "did:jwk"],
                    "credential_signing_alg_values_supported": ["ES256"],
                    // An object keyed by proof type, never an array of type names.
                    "proof_types_supported": {
                        "jwt": {"proof_signing_alg_values_supported": ["ES256"]}
                    },
                    "credential_metadata": credential_metadata
                }
            }
        })
    }

    #[test]
    fn every_published_configuration_is_derived_from_the_evidence_bundle() {
        let catalog = catalog();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog.maximum_holder_keys, 4);
        let entry = catalog
            .get("urn:example:requirement:holder-bound")
            .expect("the holder-bound requirement is published");
        assert_eq!(entry.vct, "urn:example:evidence-type:holder-bound");
        assert_eq!(entry.purpose, "urn:example:purpose:demonstration");
        assert_eq!(
            entry.configuration_revision,
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(entry.expected_outputs.len(), 1);
        assert_eq!(catalog.issued_by, "https://registry.example.org");
        assert_eq!(catalog.provided_by, "https://provider.example.org");
    }

    #[test]
    fn an_audience_scoped_requirement_is_never_published_to_a_wallet() {
        assert!(catalog()
            .get("urn:example:requirement:audience-scoped")
            .is_none());
    }

    #[test]
    fn a_holder_bound_requirement_without_batch_issuance_is_never_published() {
        let mut document = document();
        document.definitions[0].response_formats = vec![DefinitionResponseFormat::SdJwtVc];
        assert!(CredentialCatalog::derive(&document)
            .expect("the catalog remains valid")
            .is_empty());
    }

    #[test]
    fn a_requirement_carried_by_two_definitions_is_dropped_rather_than_chosen_between() {
        let mut document = document();
        let mut second = document.definitions[0].clone();
        second.handle = "holder-bound-other-purpose".to_owned();
        second.purpose = "urn:example:purpose:other".to_owned();
        document.definitions.push(second);

        let catalog = CredentialCatalog::derive(&document).expect("the catalog remains valid");
        assert!(
            catalog.is_empty(),
            "an ambiguous requirement must be dropped"
        );
    }

    #[test]
    fn a_malformed_definition_is_refused_rather_than_described() {
        let mut document = document();
        document.definitions[0].concepts.clear();
        assert!(CredentialCatalog::derive(&document).is_err());
    }

    #[test]
    fn request_names_that_cannot_form_an_evidence_request_are_refused() {
        let mut cases = Vec::new();

        let mut purpose = document();
        purpose.definitions[0].purpose = "https://purpose.example.org".to_owned();
        cases.push(("purpose", purpose));

        let mut role = document();
        role.definitions[0].subjects[0].role = "Primary".to_owned();
        cases.push(("role", role));

        let mut profile = document();
        profile.definitions[0].subjects[0].selector.profile =
            "urn:example:selector:identifier".to_owned();
        cases.push(("selector profile", profile));

        let mut field = document();
        match &mut field.definitions[0].subjects[0].selector.fields[0] {
            registry_evidence_client::SelectorField::String { name, .. } => {
                *name = "Identifier".to_owned();
            }
            _ => panic!("the fixture selector field is a string"),
        }
        cases.push(("selector field", field));

        let mut output = document();
        output.definitions[0].concepts[0].handle = "Outcome".to_owned();
        cases.push(("output handle", output));

        for (label, document) in cases {
            assert!(
                CredentialCatalog::derive(&document).is_err(),
                "an invalid {label} was advertised"
            );
        }
    }

    #[test]
    fn the_published_metadata_states_the_frozen_profile() {
        let metadata = issuer_metadata(&document());
        let expected = expected_issuer_metadata(json!({
            "display": [{"name": "Holder bound"}],
            "claims": [{
                "path": ["urn:example:concept:outcome"],
                "display": [{"name": "Outcome"}]
            }]
        }));
        assert!(metadata == expected);
    }

    /// The published batch ceiling is the effective backing Evidence ceiling,
    /// bounded by the client ceiling the credential endpoint also enforces.
    ///
    #[test]
    fn batch_metadata_is_published_only_for_an_effective_ceiling_of_two_through_sixteen() {
        let config = crate::config::tests::valid_config();
        let metadata = catalog().issuer_metadata(&config);

        assert_eq!(
            metadata["batch_credential_issuance"]["batch_size"],
            json!(4)
        );

        let mut narrow = document();
        narrow.maximum_holder_bound_batch_size = 2;
        assert_eq!(
            CredentialCatalog::derive(&narrow)
                .expect("the catalog is valid")
                .issuer_metadata(&config)["batch_credential_issuance"]["batch_size"],
            json!(2)
        );

        let mut singular = document();
        singular.maximum_holder_bound_batch_size = 1;
        let singular = CredentialCatalog::derive(&singular)
            .expect("the catalog is valid")
            .issuer_metadata(&config);
        assert!(singular.get("batch_credential_issuance").is_none());

        let mut invalid_zero = document();
        invalid_zero.maximum_holder_bound_batch_size = 0;
        let invalid_zero = CredentialCatalog::derive(&invalid_zero)
            .expect("the zero ceiling is handled conservatively")
            .issuer_metadata(&config);
        assert!(invalid_zero.get("batch_credential_issuance").is_none());
        assert_eq!(
            invalid_zero["credential_configurations_supported"],
            json!({})
        );

        let mut wider = document();
        wider.maximum_holder_bound_batch_size = u16::MAX;
        assert_eq!(
            CredentialCatalog::derive(&wider)
                .expect("the wide ceiling is bounded conservatively")
                .issuer_metadata(&config)["batch_credential_issuance"]["batch_size"],
            json!(MAXIMUM_HOLDER_KEYS)
        );
    }

    #[test]
    fn metadata_advertises_no_capability_outside_the_frozen_profile() {
        fn keys(metadata: &Value) -> Vec<&str> {
            metadata
                .as_object()
                .expect("metadata object")
                .keys()
                .map(String::as_str)
                .collect()
        }

        let issuer = issuer_metadata(&document_with_issuer_display());
        let authorization = authorization_server_metadata(&crate::config::tests::valid_config());
        assert_eq!(
            keys(&issuer),
            [
                "authorization_servers",
                "batch_credential_issuance",
                "credential_configurations_supported",
                "credential_endpoint",
                "credential_issuer",
                "display",
                "nonce_endpoint",
            ]
        );
        let configuration =
            &issuer["credential_configurations_supported"]["urn:example:requirement:holder-bound"];
        assert_eq!(
            keys(configuration),
            [
                "credential_metadata",
                "credential_signing_alg_values_supported",
                "cryptographic_binding_methods_supported",
                "format",
                "proof_types_supported",
                "vct",
            ]
        );
        assert_eq!(
            keys(&authorization),
            [
                "grant_types_supported",
                "issuer",
                "pre-authorized_grant_anonymous_access_supported",
                "token_endpoint",
                "token_endpoint_auth_methods_supported",
            ]
        );
        let rendered = format!("{issuer}{authorization}");
        for unsupported in [
            "authorization_endpoint",
            "pushed_authorization_request_endpoint",
            "dpop_signing_alg_values_supported",
            "notification_endpoint",
            "deferred_credential_endpoint",
            "vc+sd-jwt",
        ] {
            assert!(!rendered.contains(unsupported), "advertised {unsupported}");
        }
    }

    #[test]
    fn the_authorization_server_metadata_states_only_the_pre_authorized_grant() {
        let config: DeliveryConfig = crate::config::tests::valid_config();
        let metadata = authorization_server_metadata(&config);
        assert_eq!(metadata["issuer"], json!("https://wallet.example.org"));
        assert_eq!(
            metadata["token_endpoint"],
            json!("https://wallet.example.org/token")
        );
        assert_eq!(
            metadata["grant_types_supported"],
            json!(["urn:ietf:params:oauth:grant-type:pre-authorized_code"])
        );
        assert!(metadata.get("response_types_supported").is_none());
        assert!(metadata.get("authorization_endpoint").is_none());
    }

    /// A wallet with no client registration must be told it may redeem a
    /// pre-authorized code anyway. The key is spelled the way OpenID4VCI spells
    /// it, with a hyphen inside `pre-authorized` and underscores elsewhere, so
    /// it is asserted verbatim rather than through a helper that could
    /// normalize it.
    #[test]
    fn the_authorization_server_metadata_states_anonymous_pre_authorized_access() {
        let config: DeliveryConfig = crate::config::tests::valid_config();
        let metadata = authorization_server_metadata(&config);

        assert_eq!(
            metadata["pre-authorized_grant_anonymous_access_supported"],
            json!(true)
        );
        assert_eq!(
            metadata["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );
    }
}

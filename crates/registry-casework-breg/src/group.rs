// SPDX-License-Identifier: Apache-2.0
//! Authenticated filing and complete relationship reads. The deployment
//! supplies the narrow reader. Only its caller-filtered, pinned BReg metadata
//! can select an operation, path route or target type.
use crate::ServiceReads;
use async_trait::async_trait;
use registry_breg_client::{
    BRegMetadata, BRegMetadataOperation, BRegOperationKind, BRegRecordOptions,
    BRegRelationshipListRequest, BaseRegistryClient, BearerToken, TokenError, TokenProvider,
};
use registry_casework_core::{
    canonical_bytes, ContentDigest, HumanIdentity, ReviewContextError as Error, ReviewMember,
    ReviewPolicyClosure, ReviewWork, SubjectBinding, MAXIMUM_PORTABLE_JSON_INTEGER,
};
use registry_platform_config::{Posture, SecretReference, SecretResolver};
use registry_platform_httputil::client::ServiceBaseUrl;
use registry_platform_yaml::{Digest, ExternalId, LocalId, UniqueList, Url};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BregGroupBinding {
    pub base_url: Url,
    pub token_ref: SecretReference,
    pub profile: LocalId,
    pub source: LocalId,
    pub registry_revision: Digest,
    pub record_type: LocalId,
    pub procedure: LocalId,
    pub step: LocalId,
    pub issuer_field: ExternalId,
    pub claim_field: ExternalId,
    pub subject_field: ExternalId,
    pub first_submitted_at: ExternalId,
    pub subject_fields: UniqueList<ExternalId>,
}

struct Credential {
    resolver: Arc<SecretResolver>,
    reference: SecretReference,
}

#[async_trait]
impl TokenProvider for Credential {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        let value = self
            .resolver
            .resolve_reference(&self.reference)
            .map_err(|_private_credential_reference| TokenError::Unavailable)?;
        BearerToken::new(
            std::str::from_utf8(value.expose_secret())
                .map_err(|_non_utf8_credential| TokenError::Unavailable)?,
        )
    }
}

pub struct GroupReader {
    binding: BregGroupBinding,
    client: BaseRegistryClient,
    service_reads: ServiceReads,
}

/// Live verification input. Only the relationship identities and versions
/// participate in findings. No BReg document is stored or returned.
pub struct GroupObservation {
    pub initiator: HumanIdentity,
    pub first_submitted_at: String,
    pub relationships: BTreeMap<String, Vec<ReviewMember>>,
    pub facts: Value,
    pub authority: ContentDigest,
}

fn require(condition: bool) -> Result<(), Error> {
    condition.then_some(()).ok_or(Error::Invalid)
}

// An invalid field selection, access profile or page size is a local binding
// error. Only failures from an actual source call go through ServiceReads.
fn invalid_record_options(_rejected_options: registry_breg_client::BRegRequestError) -> Error {
    Error::Invalid
}

fn digest(value: &Value) -> Result<ContentDigest, Error> {
    Ok(ContentDigest::for_bytes(
        &canonical_bytes(value).map_err(|_noncanonical_filing_facts| Error::Invalid)?,
    ))
}

fn member(key: &str, version: &str) -> Result<ReviewMember, Error> {
    let id = Uuid::parse_str(key).map_err(|_invalid_member_uuid| Error::Invalid)?;
    let revision: u64 = version
        .parse()
        .map_err(|_invalid_member_revision| Error::Invalid)?;
    require(
        !id.is_nil()
            && id.to_string() == key
            && (1..=MAXIMUM_PORTABLE_JSON_INTEGER).contains(&revision)
            && revision.to_string() == version,
    )?;
    Ok(ReviewMember {
        key: id,
        version: revision,
    })
}

fn members<'a>(
    records: impl IntoIterator<Item = (&'a str, &'a str)>,
    continued: bool,
    maximum: u32,
) -> Result<Vec<ReviewMember>, Error> {
    require(!continued)?;
    let mut list = Vec::<ReviewMember>::new();
    for (key, revision) in records {
        let current = member(key, revision)?;
        require(
            list.len() < maximum as usize && list.last().is_none_or(|last| last.key < current.key),
        )?;
        list.push(current);
    }
    // A complete empty page still permits an independent file check.
    // ReviewGroupSnapshot rejects empty findings for a decision, and
    // membership still requires an observed member for an item answer.
    Ok(list)
}

impl BregGroupBinding {
    fn system(&self) -> [&str; 4] {
        [
            &self.issuer_field,
            &self.claim_field,
            &self.subject_field,
            &self.first_submitted_at,
        ]
        .map(ExternalId::as_str)
    }

    fn selection(&self) -> BTreeSet<&str> {
        self.subject_fields
            .iter()
            .map(ExternalId::as_str)
            .chain(self.system())
            .collect()
    }

    pub fn check(&self) -> Result<(), Error> {
        ServiceBaseUrl::new(
            self.base_url
                .as_str()
                .parse()
                .map_err(|_malformed_source_url| Error::Invalid)?,
        )
        .map_err(|_unsupported_service_base_url| Error::Invalid)?;
        let selected = self.selection();
        require(
            !self.subject_fields.is_empty()
                && selected.len() == self.subject_fields.len() + 4
                && !selected.contains("recordId")
                && !selected.contains("revision"),
        )?;
        self.options()?
            .select(selected)
            .map_err(invalid_record_options)?;
        Ok(())
    }

    fn options(&self) -> Result<BRegRecordOptions, Error> {
        BRegRecordOptions::default()
            .access_profile(self.profile.as_str())
            .map_err(invalid_record_options)
    }

    pub fn reader(
        &self,
        resolver: Arc<SecretResolver>,
        posture: Posture,
    ) -> Result<GroupReader, Error> {
        self.check()?;
        let config = crate::BregBinding::client_config_for_url(self.base_url.as_str(), posture)?
            .with_token_provider(Arc::new(Credential {
                resolver,
                reference: self.token_ref.clone(),
            }));
        Ok(GroupReader {
            binding: self.clone(),
            service_reads: ServiceReads::new(self.source.as_str()),
            client: BaseRegistryClient::new(config)
                .map_err(|_invalid_source_client_configuration| Error::Invalid)?,
        })
    }

    fn operation<'a>(
        &self,
        meta: &'a BRegMetadata,
        path: Option<&str>,
    ) -> Result<&'a BRegMetadataOperation, Error> {
        let mut operations = meta.operations().iter().filter(|operation| {
            operation.method() == "GET"
                && operation.source_record_type() == self.record_type.as_str()
                && operation.access_profile() == self.profile.as_str()
                && operation.required_capabilities().is_empty()
                && operation.read_path().map(|p| p.identifier()) == path
                && *operation.kind()
                    == if path.is_some() {
                        BRegOperationKind::List
                    } else {
                        BRegOperationKind::Get
                    }
        });
        let operation = operations.next().ok_or(Error::Denied)?;
        require(operations.next().is_none())?;
        Ok(operation)
    }
}

impl GroupReader {
    pub fn matches_work(&self, work: &ReviewWork) -> bool {
        work.procedure == self.binding.procedure.as_str() && work.step == self.binding.step.as_str()
    }

    pub async fn read(
        &self,
        subject: &SubjectBinding,
        decision: &ReviewPolicyClosure,
    ) -> Result<GroupObservation, Error> {
        let cfg = &self.binding;
        let formal = decision.formal_return();
        require(
            cfg.source.as_str() == subject.source
                && cfg.record_type.as_str() == subject.subject_type
                && (!decision.answer_roles.is_empty() || formal.is_some()),
        )?;
        let identity = member(&subject.id, &subject.version)?;
        let metadata = self
            .client
            .registry_contract(Some(cfg.profile.as_str()))
            .await
            .map_err(|error| self.service_reads.map_error(error))?
            .value;
        require(
            metadata.registry_identifier() == cfg.source.as_str()
                && metadata.registry_revision() == cfg.registry_revision.as_str(),
        )?;
        let (route, dataset) = metadata
            .record_surface(&subject.subject_type)
            .ok_or(Error::Denied)?;
        let mut selected = cfg.selection();
        let root = cfg.operation(&metadata, None)?;
        let mut filing = json!({"version":1,"fields":cfg.system()});
        // Formal returns require independent owner confirmation that the
        // replacement field is set exclusively from the previous revision.
        let replacement = formal.as_ref().map(|p| p.replacement_field.as_str());
        if let Some(name) = replacement {
            require(selected.insert(name))?;
            filing["previousRevision"] = json!(name);
        }
        let descriptor = digest(&filing)?;
        let root_path = format!("/v1/records/{route}/{{record_id}}");
        require(
            root.path() == root_path
                && root.response_record_type() == subject.subject_type
                && root
                    .trusted_filing_digests()
                    .iter()
                    .any(|d| d == descriptor.as_str())
                && selected.iter().all(|api| {
                    root.fields().iter().any(|f| {
                        f.api_name() == *api
                            && root.readable_fields().iter().any(|id| id == f.identifier())
                    })
                }),
        )?;
        let options = cfg
            .options()?
            .select(selected.iter().copied())
            .map_err(invalid_record_options)?;
        let row = self
            .client
            .get_record(route, &subject.id, &options)
            .await
            .map_err(|error| self.service_reads.map_error(error))?
            .value;
        require(
            row.meta.registry_id == subject.source
                && row.meta.dataset_id == dataset
                && row.meta.record_type_id == subject.subject_type
                && member(&row.data.record_id, &row.data.revision_id)? == identity
                && row.data.domain_data.keys().map(String::as_str).eq(selected),
        )?;
        let field = |id: &ExternalId| {
            row.data
                .domain_data
                .get(id.as_str())
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Invalid)
        };
        let initiator = HumanIdentity {
            issuer: field(&cfg.issuer_field)?,
            principal_claim: field(&cfg.claim_field)?,
            subject: field(&cfg.subject_field)?,
        };
        initiator
            .check()
            .map_err(|_invalid_filing_identity| Error::Invalid)?;
        let first_submitted_at = field(&cfg.first_submitted_at)?;
        let mut facts = json!({"recordId":subject.id,"revision":identity.version});
        for name in cfg.subject_fields.iter() {
            facts[name.as_str()] = row
                .data
                .domain_data
                .get(name.as_str())
                .filter(|v| !v.is_null())
                .ok_or(Error::Invalid)?
                .clone();
        }
        require(digest(&facts)? == subject.digest)?;
        // The pointer is a filing control outside the business projection.
        if let Some(name) = replacement {
            facts[name] = row
                .data
                .domain_data
                .get(name)
                .ok_or(Error::Invalid)?
                .clone();
        }
        let mut relationships = BTreeMap::<String, Vec<ReviewMember>>::new();
        for role in decision.answer_roles.values() {
            let Some(name) = &role.relationship else {
                continue;
            };
            let maximum = role.maximum_items.ok_or(Error::Invalid)?.get();
            if let Some(known) = relationships.get(name.as_str()) {
                require(known.len() <= maximum as usize)?;
                continue;
            }
            let grant = cfg.operation(&metadata, Some(name.as_str()))?;
            let path = grant
                .path()
                .strip_prefix(&format!("{root_path}/"))
                .ok_or(Error::Denied)?;
            let target = grant.response_record_type();
            let (_, dataset) = metadata.record_surface(target).ok_or(Error::Denied)?;
            let query = grant.query().ok_or(Error::Denied)?;
            require(
                !path.contains('/')
                    && !path.is_empty()
                    && query.pagination.exclusive
                    && query.required_filters.is_empty()
                    && query.maximum_page_size >= u64::from(maximum)
                    && grant.readable_fields().len() == 1,
            )?;
            let request = BRegRelationshipListRequest::default()
                .options(cfg.options()?)
                .limit(maximum)
                .map_err(invalid_record_options)?;
            let page = self
                .client
                .list_relationship_records(route, &subject.id, path, &request)
                .await
                .map_err(|error| self.service_reads.map_error(error))?
                .value;
            let data = &page.value;
            require(
                data.meta.registry_id == subject.source
                    && data.meta.dataset_id == dataset
                    && data.meta.record_type_id == target,
            )?;
            let list = members(
                data.items
                    .iter()
                    .map(|item| (item.record_id.as_str(), item.revision_id.as_str())),
                page.continuation.is_some() || data.page_info.next_cursor.is_some(),
                maximum,
            )?;
            relationships.insert(name.to_string(), list);
        }
        let authority = digest(
            &json!({"source":cfg.source,"revision":cfg.registry_revision,"profile":cfg.profile,
            "filing":descriptor,"procedure":cfg.procedure,"step":cfg.step}),
        )?;
        Ok(GroupObservation {
            initiator,
            first_submitted_at,
            relationships,
            facts,
            authority,
        })
    }
}

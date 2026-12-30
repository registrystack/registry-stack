// SPDX-License-Identifier: Apache-2.0
//! Find one record by the value of its fields. The answer is one, none or
//! several among the records that this service may read, never a guess and
//! never a hint that the register holds another record.
use super::*;
use registry_breg_client::{
    BRegListRequest, BRegMetadataField, BRegMetadataOperation, RegistryRecordCollectionResponse,
    RegistryRecordSingleResponse,
};
use registry_flow_core::SEARCH_RESULTS;

/// Two rows already prove that the conditions do not name one record.
const ROWS: u32 = 2;
/// The register refuses a longer text in a condition.
const MAXIMUM_TEXT_BYTES: usize = 1024;

impl Lookup {
    /// A found record is the same evidence as a read by its ID, so that a
    /// later step can change it.
    fn read(&self) -> Result<Read> {
        Ok(Read {
            record_type: self.record_type.clone(),
            route: self.route.clone(),
            dataset: self.dataset.clone(),
            record_id: self.identity.clone(),
            revision: None,
            historical: false,
            identity: Some(self.identity.clone()),
            version: Some(self.version.clone()),
            status: Some(
                LocalId::new(SEARCH_RESULTS[0]).map_err(|_invalid_code| Error::Incompatible)?,
            ),
            fields: self.fields.clone(),
            proposed: self.proposed.clone(),
            filing: None,
        })
    }

    pub(super) fn check(&self, op: &Operation, source: &str) -> Result<()> {
        let conditions: BTreeSet<_> = self.equals.values().map(ExternalId::as_str).collect();
        require(
            op.search_issue().is_none()
                && !conditions.is_empty()
                && conditions.len() == self.equals.len()
                && op.inputs.keys().map(String::as_str).eq(conditions)
                && !self.fields.is_empty()
                && self.read()?.selected().len() == self.fields.len()
                && self.proposed.iter().all(|f| self.fields.contains_key(f)),
        )?;
        let mut outputs = BTreeSet::new();
        declare(&mut outputs, &op.outputs, "status", Type::Code)?;
        declare(
            &mut outputs,
            &op.outputs,
            self.identity.as_str(),
            Type::Reference,
        )?;
        declare(
            &mut outputs,
            &op.outputs,
            self.version.as_str(),
            Type::Integer,
        )?;
        check_resource(
            &op.outputs[self.identity.as_str()],
            source,
            self.record_type.as_str(),
        )?;
        for name in self.fields.keys() {
            let basis = if self.proposed.contains(name) {
                Basis::Proposed
            } else {
                Basis::Confirmed
            };
            require(
                outputs.insert(name.as_str())
                    && op
                        .outputs
                        .get(name.as_str())
                        .is_some_and(|f| f.basis == basis),
            )?;
        }
        require(outputs.len() == op.outputs.len())
    }

    /// The search that the register lets this service make. A missing right
    /// or a field that cannot be searched is an error and never the result
    /// none.
    pub(super) fn grant<'a>(
        &self,
        meta: &'a BRegMetadata,
        profile: &str,
        op: &Operation,
    ) -> Checked<&'a BRegMetadataOperation> {
        let (route, kind) = (self.route.as_str(), self.record_type.as_str());
        let grant = collection::only_grant(
            meta,
            profile,
            BRegOperationKind::List,
            &format!("/v1/records/{route}"),
            kind,
            kind,
        )?;
        require(meta.record_surface(kind) == Some((route, self.dataset.as_str())))?;
        for (name, api) in &self.fields {
            let field = collection::readable(grant, api)?;
            check_field(
                api,
                read::schema_matches(&op.outputs[name.as_str()], field.schema()),
            )?;
        }
        let query = grant.query().ok_or(Error::Denied)?;
        require(
            query.kind == "list"
                && query.maximum_page_size >= u64::from(ROWS)
                && self
                    .read()?
                    .selected()
                    .iter()
                    .all(|name| query.selectable_fields.iter().any(|f| f.api_name == *name)),
        )?;
        collection::may_compare(grant, &self.equals, &op.inputs)?;
        Ok(grant)
    }

    /// The register takes no question about these values, so none of its
    /// records can answer to them. The process gets the same result as for
    /// any other value that finds nothing. Every other refusal is an error.
    fn can_match(&self, grant: &BRegMetadataOperation, op: &Operation, values: &Value) -> bool {
        let given = |api: &str| {
            self.equals
                .iter()
                .find(|(name, _)| name.as_str() == api)
                .map(|(_, input)| (&op.inputs[input.as_str()], &values[input.as_str()]))
        };
        // The register refuses a condition with a value that its own field
        // could not hold.
        let holds = |field: &BRegMetadataField| {
            let Some((input, Value::String(text))) = given(field.api_name()) else {
                return true;
            };
            let stored = field.schema();
            let stored = stored["anyOf"]
                .as_array()
                .and_then(|kinds| kinds.iter().find(|kind| kind["type"] != "null"))
                .unwrap_or(stored);
            let length = text.chars().count() as u64;
            text.len() <= MAXIMUM_TEXT_BYTES
                && !text.chars().any(char::is_control)
                && stored["minLength"]
                    .as_u64()
                    .is_none_or(|least| length >= least)
                && stored["maxLength"]
                    .as_u64()
                    .is_none_or(|most| length <= most)
                && (input.kind != Type::Reference
                    || Uuid::parse_str(text).is_ok_and(|id| id.to_string() == *text))
        };
        // It can also demand some of the conditions, with a least number of
        // characters in each of them.
        let demanded = grant.query().map_or(&[][..], |q| &q.required_filters[..]);
        grant.fields().iter().all(holds)
            && (demanded.is_empty()
                || demanded.iter().any(|demand| {
                    let least = demand.minimum_length.unwrap_or_default() as usize;
                    demand.fields.iter().all(|api| {
                        given(api).is_some_and(|(_, value)| {
                            value
                                .as_str()
                                .is_none_or(|text| text.chars().count() >= least)
                        })
                    })
                }))
    }

    fn without_record(&self, source: &str, result: &str) -> Observation {
        Observation::Confirmed {
            output: json!({"status":result}),
            evidence: json!({"source":source,"recordType":self.record_type,
                "dataset":self.dataset,"route":self.route,"result":result}),
            completed_at: None,
        }
    }

    pub(super) fn answer(
        &self,
        source: &str,
        found: RegistryRecordCollectionResponse,
    ) -> Result<Observation> {
        let [_, none, several] = SEARCH_RESULTS;
        require(
            found.meta.registry_id == source
                && found.meta.record_type_id == self.record_type.as_str()
                && found.meta.dataset_id == self.dataset.as_str()
                && found.items.len() <= ROWS as usize
                // A page that is not full is the whole answer.
                && (found.items.len() == ROWS as usize || found.page_info.next_cursor.is_none()),
        )?;
        let mut rows = found.items.into_iter();
        match (rows.next(), rows.next()) {
            (None, _) => Ok(self.without_record(source, none)),
            (Some(_), Some(_)) => Ok(self.without_record(source, several)),
            (Some(data), None) => {
                let row = RegistryRecordSingleResponse {
                    json_ld_context: None,
                    extensions: Default::default(),
                    meta: found.meta,
                    data,
                };
                let id = row.data.record_id.clone();
                self.read()?.project(source, &id, None, &row)
            }
        }
    }

    pub(super) async fn observe(&self, host: &Register, values: &Value) -> Result<Observation> {
        let source = host.config.source.as_str();
        let meta = host.metadata(&host.client, &host.profile).await?;
        let allowed = self.grant(&meta, &host.profile, &host.export)?;
        if !self.can_match(allowed, &host.export, values) {
            let [_, none, _] = SEARCH_RESULTS;
            return Ok(self.without_record(source, none));
        }
        let conditions = collection::clauses(&self.equals, values)?;
        let query = BRegListRequest::default()
            .options(read::options(&host.profile, self.read()?.selected())?)
            .limit(ROWS)
            .and_then(|query| query.filter(conditions))
            .map_err(|_invalid_query| Error::Invalid)?;
        let page = host
            .client
            .list_records(self.route.as_str(), &query)
            .await
            .map_err(breg_error)?;
        self.answer(source, page.value.value)
    }
}

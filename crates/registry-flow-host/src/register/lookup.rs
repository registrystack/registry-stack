// SPDX-License-Identifier: Apache-2.0
//! Find one record by the value of its fields. The answer is one, none or
//! several among the records that this service may read, never a guess and
//! never a hint that the register holds another record.
use super::*;
use registry_breg_client::{
    BRegListRequest, BRegProblemCode, RegistryRecordCollectionResponse,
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

    pub(super) fn grant(&self, meta: &BRegMetadata, profile: &str, op: &Operation) -> Result<()> {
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
            require(read::schema_matches(
                &op.outputs[name.as_str()],
                field.schema(),
            ))?;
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
        collection::may_compare(grant, &self.equals, &op.inputs)
    }

    /// The register refuses these values in a condition, so none of its
    /// records can answer to them. The process gets the same result as for
    /// any other value that finds nothing.
    fn can_match(&self, op: &Operation, values: &Value) -> bool {
        self.equals.values().all(|name| {
            values[name.as_str()].as_str().is_none_or(|text| {
                text.len() <= MAXIMUM_TEXT_BYTES
                    && !text.chars().any(char::is_control)
                    && (op.inputs[name.as_str()].kind != Type::Reference
                        || Uuid::parse_str(text).is_ok())
            })
        })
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
        let [_, none, _] = SEARCH_RESULTS;
        if !self.can_match(&host.export, values) {
            return Ok(self.without_record(source, none));
        }
        let conditions = collection::clauses(&self.equals, values)?;
        let query = BRegListRequest::default()
            .options(read::options(&host.profile, self.read()?.selected())?)
            .limit(ROWS)
            .and_then(|query| query.filter(conditions))
            .map_err(|_invalid_query| Error::Invalid)?;
        match host.client.list_records(self.route.as_str(), &query).await {
            Ok(page) => self.answer(source, page.value.value),
            // The conditions name every field that the register demands, so
            // only a text shorter than its minimum is refused in this way.
            Err(error) if error.problem_code() == Some(BRegProblemCode::QueryFilterRequired) => {
                Ok(self.without_record(source, none))
            }
            Err(error) => Err(breg_error(error)),
        }
    }
}

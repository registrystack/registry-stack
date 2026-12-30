// SPDX-License-Identifier: Apache-2.0
//! Bounded complete reads. No truncated or concealed set can become evidence.
//! Pagination belongs to the BReg client. It never follows an external link.
use super::*;
use registry_breg_client::{
    BRegBatchGetItem, BRegListRequest, BRegMetadataField, BRegMetadataOperation,
    BRegRelationshipListRequest, BRegResponseMetadata, BRegSnapshotListRequest, RegistryRecord,
    RegistryRecordCollectionResponse, RegistryRecordMeta,
};

#[cfg(test)]
mod tests;

/// Rows and their version evidence are ordered by canonical record identity.
/// A cursor is consumed within one attempt and never becomes a Flow input.
pub(super) struct Rows<'a> {
    cfg: &'a Collection,
    source: &'a str,
    bytes: usize,
    pages: u32,
    data: BTreeMap<String, (u64, Value)>,
}

impl<'a> Rows<'a> {
    pub(super) fn new(cfg: &'a Collection, source: &'a str) -> Self {
        Self {
            cfg,
            source,
            bytes: 0,
            pages: 0,
            data: BTreeMap::new(),
        }
    }

    fn bounded(&self, client: &BaseRegistryClient) -> Result<BaseRegistryClient> {
        require(
            self.pages < self.cfg.maximum_pages.get()
                && self.data.len() < self.cfg.maximum_items.get() as usize,
        )?;
        let remaining = self.cfg.maximum_bytes.get() as usize - self.bytes;
        require(remaining > 0)?;
        client
            .with_maximum_response_bytes(remaining as u64)
            .map_err(|_invalid_response_limit| Error::Invalid)
    }

    pub(super) fn page(&mut self, len: usize, bytes: usize) -> Result<()> {
        require(
            len <= self.cfg.page_size.get() as usize
                && self.pages < self.cfg.maximum_pages.get()
                && self.data.len() + len <= self.cfg.maximum_items.get() as usize
                && bytes > 0
                && bytes <= self.cfg.maximum_bytes.get() as usize - self.bytes,
        )?;
        self.bytes += bytes;
        self.pages += 1;
        Ok(())
    }

    fn surface(&self, meta: &RegistryRecordMeta) -> Result<()> {
        require(
            meta.registry_id == self.source
                && meta.record_type_id == self.cfg.record_type.as_str()
                && meta.dataset_id == self.cfg.dataset.as_str(),
        )
    }

    fn absorb(
        &mut self,
        collection: &RegistryRecordCollectionResponse,
        metadata: &BRegResponseMetadata,
    ) -> Result<()> {
        self.surface(&collection.meta)?;
        self.page(
            collection.items.len(),
            metadata.response_bytes().ok_or(Error::Invalid)?,
        )?;
        require(!collection.items.is_empty() || collection.page_info.next_cursor.is_none())?;
        for row in &collection.items {
            self.push(&collection.meta, row)?;
        }
        Ok(())
    }

    pub(super) fn push(&mut self, meta: &RegistryRecordMeta, row: &RegistryRecord) -> Result<()> {
        self.surface(meta)?;
        let id = &row.record_id;
        check_id(id)?;
        let rev: u64 = row
            .revision_id
            .parse()
            .map_err(|_invalid_record_revision| Error::Invalid)?;
        require(
            (1..=MAX_REVISION).contains(&rev)
                && row.revision_id == rev.to_string()
                && !self.data.contains_key(id)
                && self.data.len() < self.cfg.maximum_items.get() as usize
                && row
                    .domain_data
                    .keys()
                    .map(String::as_str)
                    .eq(self.cfg.selection()),
        )?;
        let mut item = json!({});
        item[self.cfg.identity.as_str()] = json!(id);
        item[self.cfg.version.as_str()] = json!(rev);
        for (out, api) in &self.cfg.fields {
            let value = &row.domain_data[api.as_str()];
            if !value.is_null() {
                item[out.as_str()] = value.clone();
            }
        }
        self.data.insert(id.clone(), (rev, item));
        Ok(())
    }

    pub(super) fn finish(self, snapshot: Option<String>) -> Result<Observation> {
        require(
            self.pages > 0
                && snapshot.is_some()
                    == matches!(
                        self.cfg.request,
                        CollectionRequest::Query { snapshot: true, .. }
                    ),
        )?;
        let (members, items): (Vec<_>, Vec<_>) = self
            .data
            .into_iter()
            .map(|(id, (revision, item))| (json!({"recordId":id,"revision":revision}), item))
            .unzip();
        let mut evidence = json!({"source":self.source,"recordType":self.cfg.record_type,
            "members":members,"projectionDigest":digest(&items)?,"pages":self.pages,"bytes":self.bytes});
        if let CollectionRequest::Relationship { path, .. } = &self.cfg.request {
            evidence["relationship"] = json!(path);
        }
        if let Some(snapshot) = snapshot {
            evidence["snapshot"] = json!(snapshot);
        }
        let output = json!({"status":self.cfg.status,(self.cfg.output.as_str()):items});
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }
}

pub(super) fn row_fields(op: &Operation, output: &str, items: u32) -> Result<Fields> {
    let out = op.outputs.get(output).ok_or(Error::Incompatible)?;
    let value = serde_json::to_value(out)?;
    require(
        output != "status"
            && op.outputs.len() == 2
            && out.basis == Basis::Confirmed
            && !out.optional
            && value["type"] == "collection"
            && value["maximumItems"]
                .as_u64()
                .is_some_and(|n| n >= u64::from(items))
            && value["maximumBytes"].as_u64().is_some_and(|n| n > 0),
    )?;
    serde_json::from_value(value["items"].clone())
        .map_err(|_invalid_item_schema| Error::Incompatible)
}

// BReg advertises "equals" in metadata and spells it "eq" on the wire.
pub(super) fn supports_equality(operators: &[String]) -> bool {
    operators.iter().any(|operator| operator == "equals")
}

/// The one operation of this kind that the register gives this profile.
pub(super) fn only_grant<'a>(
    meta: &'a BRegMetadata,
    profile: &str,
    kind: BRegOperationKind,
    path: &str,
    source: &str,
    returned: &str,
) -> Result<&'a BRegMetadataOperation> {
    let mut eligible = meta.operations().iter().filter(|grant| {
        grant.method() == "GET"
            && grant.path() == path
            && grant.source_record_type() == source
            && grant.response_record_type() == returned
            && grant.access_profile() == profile
            && *grant.kind() == kind
            && grant.required_capabilities().is_empty()
    });
    let grant = eligible.next().ok_or(Error::Denied)?;
    require(eligible.next().is_none())?;
    Ok(grant)
}

pub(super) fn readable<'a>(
    grant: &'a BRegMetadataOperation,
    api: &ExternalId,
) -> Result<&'a BRegMetadataField> {
    grant
        .fields()
        .iter()
        .find(|f| {
            f.api_name() == api.as_str()
                && grant
                    .readable_fields()
                    .iter()
                    .any(|id| id == f.identifier())
        })
        .ok_or(Error::Denied)
}

/// The register decides which fields this caller may compare.
pub(super) fn may_compare(
    grant: &BRegMetadataOperation,
    equals: &BTreeMap<ExternalId, ExternalId>,
    inputs: &Fields,
) -> Checked<()> {
    let query = grant.query().ok_or(Error::Denied)?;
    require(
        grant.read_path().is_none()
            && equals.len() as u64 <= query.maximum_filter_clauses
            && (query.required_filters.is_empty()
                || query.required_filters.iter().any(|alternative| {
                    alternative
                        .fields
                        .iter()
                        .all(|field| equals.keys().any(|api| api.as_str() == field))
                })),
    )?;
    for (api, name) in equals {
        let field = grant
            .fields()
            .iter()
            .find(|f| f.api_name() == api.as_str())
            .ok_or(Error::Denied)?;
        check_field(
            api,
            read::schema_matches(&inputs[name.as_str()], field.schema()),
        )?;
        require(
            query
                .filterable_fields
                .iter()
                .any(|f| f.api_name == api.as_str() && supports_equality(&f.operators)),
        )?;
    }
    Ok(())
}

/// A value is always one quoted literal, so it can never add a clause.
pub(super) fn clauses(equals: &BTreeMap<ExternalId, ExternalId>, values: &Value) -> Result<String> {
    let mut clauses = Vec::new();
    for (api, name) in equals {
        require(
            api.as_str()
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
        )?;
        let literal = match &values[name.as_str()] {
            Value::String(s) if !s.chars().any(char::is_control) => {
                format!("'{}'", s.replace('\'', "''"))
            }
            Value::Bool(v) => v.to_string(),
            Value::Number(v) if v.is_i64() => v.to_string(),
            _ => return Err(Error::Invalid),
        };
        clauses.push(format!("{api} eq {literal}"));
    }
    Ok(clauses.join(" and "))
}

// A selected structured field belongs to its parent record and revision.
// $select cannot narrow its children. Require all approved fields exactly,
// including the stable sibling key, before accepting the whole column.
fn matches_child(field: &Field, schema: &Value) -> bool {
    let Some(items) = &field.items else {
        return false;
    };
    let Some(key) = field.identity.as_deref() else {
        return false;
    };
    let row = &schema["items"];
    let Some(required) = row["required"].as_array() else {
        return false;
    };
    schema["type"] == "array"
        && field
            .maximum_items
            .is_some_and(|n| schema["maxItems"] == n.get())
        && field
            .maximum_bytes
            .is_some_and(|n| schema["x-registry-maxBytes"] == n.get())
        && row["type"] == "object"
        && row["additionalProperties"] == false
        && row.get("patternProperties").is_none()
        && row["properties"]
            .as_object()
            .is_some_and(|m| m.len() == items.len())
        && required.iter().any(|v| v == key)
        && items.iter().all(|(name, child)| {
            let member = &row["properties"][name];
            child.basis == Basis::Confirmed
                && child.optional != required.iter().any(|v| v == name)
                && if child.kind == Type::Collection {
                    matches_child(child, member)
                } else if name == key {
                    // A key within a structured value need only be unique
                    // among siblings. It is not a standalone BReg record ID.
                    child.kind == Type::Reference
                        && member["type"] == "string"
                        && (member["format"] == "uuid"
                            || member["minLength"].as_u64().is_some_and(|n| n >= 1)
                                && member["maxLength"].as_u64().is_some_and(|n| n <= 512))
                } else {
                    read::schema_matches(child, member)
                }
        })
}

fn snapshot_page(pin: &str, observed: &str, cursor: bool, continuation: bool) -> Result<()> {
    require(!pin.is_empty() && observed == pin && cursor == continuation)
}

impl Collection {
    fn selection(&self) -> BTreeSet<&str> {
        self.fields.values().map(ExternalId::as_str).collect()
    }

    pub(super) fn check(&self, op: &Operation, source: &str) -> Result<()> {
        check_status(op, &self.status)?;
        let rows = row_fields(op, self.output.as_str(), self.maximum_items.get())?;
        let out = &op.outputs[self.output.as_str()];
        if out.is_nested() {
            require(
                matches!(
                    self.request,
                    CollectionRequest::Query { snapshot: true, .. }
                ) && out.identity.as_deref() == Some(self.identity.as_str())
                    && registry_flow_core::nested::shape(out, self.output.as_str()).is_ok(),
            )?;
        }
        let mut seen = BTreeSet::new();
        declare(&mut seen, &rows, self.identity.as_str(), Type::Reference)?;
        declare(&mut seen, &rows, self.version.as_str(), Type::Integer)?;
        check_resource(
            &rows[self.identity.as_str()],
            source,
            self.record_type.as_str(),
        )?;
        require(
            !self.fields.is_empty()
                && self.fields.len() == self.selection().len()
                && rows.len() == self.fields.len() + 2,
        )?;
        for name in self.fields.keys() {
            require(
                seen.insert(name.as_str())
                    && rows
                        .get(name.as_str())
                        .is_some_and(|f| f.basis == Basis::Confirmed),
            )?;
        }
        let target = |name: &ExternalId, kind: &str| -> Result<()> {
            let value = op.inputs.get(name.as_str()).ok_or(Error::Invalid)?;
            require(value.kind == Type::Reference && !value.optional)?;
            check_resource(value, source, kind)
        };
        match &self.request {
            CollectionRequest::Batch { ids } => {
                require(
                    ids.len() == op.inputs.len()
                        && !ids.is_empty()
                        && self.maximum_pages.get() == 1
                        && ids.len() <= self.maximum_items.get().min(self.page_size.get()) as usize,
                )?;
                for name in ids {
                    target(name, self.record_type.as_str())?;
                }
            }
            CollectionRequest::Relationship {
                from,
                source_record_type,
                ..
            } => {
                require(op.inputs.len() == 1)?;
                target(from, source_record_type.as_str())?;
            }
            CollectionRequest::Query { equals, .. } => {
                require(
                    equals.values().collect::<BTreeSet<_>>().len() == op.inputs.len()
                        && equals.values().all(|n| {
                            op.inputs.get(n.as_str()).is_some_and(|f| {
                                !f.optional
                                    && matches!(
                                        f.kind,
                                        Type::String
                                            | Type::Code
                                            | Type::Boolean
                                            | Type::Integer
                                            | Type::Reference
                                            | Type::Date
                                    )
                            })
                        }),
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn grant(&self, meta: &BRegMetadata, profile: &str, op: &Operation) -> Checked<()> {
        let collection = self.record_type.as_str();
        let route = self.route.as_str();
        let selected = self.selection();
        let (kind, path, source) = match &self.request {
            CollectionRequest::Batch { .. } => (
                BRegOperationKind::Get,
                format!("/v1/records/{route}/{{record_id}}"),
                collection,
            ),
            CollectionRequest::Query { snapshot: true, .. } => (
                BRegOperationKind::Snapshot,
                format!("/v1/records/{route}:snapshot"),
                collection,
            ),
            CollectionRequest::Query {
                snapshot: false, ..
            } => (
                BRegOperationKind::List,
                format!("/v1/records/{route}"),
                collection,
            ),
            CollectionRequest::Relationship {
                source_record_type,
                source_route,
                route,
                ..
            } => (
                BRegOperationKind::List,
                format!("/v1/records/{source_route}/{{record_id}}/{route}"),
                source_record_type.as_str(),
            ),
        };
        let grant = only_grant(meta, profile, kind, &path, source, collection)?;
        require(meta.record_surface(collection) == Some((route, self.dataset.as_str())))?;
        check_status(op, &self.status)?;
        let rows = row_fields(op, self.output.as_str(), self.maximum_items.get())?;
        for (name, api) in &self.fields {
            let field = readable(grant, api)?;
            let child = &rows[name.as_str()];
            let fits = if child.kind == Type::Collection {
                matches_child(child, field.schema())
            } else {
                read::schema_matches(child, field.schema())
            };
            check_field(api, fits)?;
        }
        if matches!(self.request, CollectionRequest::Batch { .. }) {
            // Batch Get cannot use $select. Require the complete, exact profile.
            require(grant.readable_fields().len() == selected.len())?;
            return Ok(());
        }
        let query = grant.query().ok_or(Error::Denied)?;
        require(
            u64::from(self.page_size.get()) <= query.maximum_page_size
                && query.pagination.exclusive
                && selected
                    .iter()
                    .all(|name| query.selectable_fields.iter().any(|f| f.api_name == *name)),
        )?;
        if let CollectionRequest::Relationship { path, .. } = &self.request {
            require(
                grant
                    .read_path()
                    .is_some_and(|p| p.identifier() == path.as_str())
                    && query.required_filters.is_empty(),
            )?;
        }
        if let CollectionRequest::Query { equals, snapshot } = &self.request {
            require(query.kind == if *snapshot { "snapshot" } else { "list" })?;
            may_compare(grant, equals, &op.inputs)?;
        }
        Ok(())
    }

    pub(super) fn filter(&self, values: &Value) -> Result<Option<String>> {
        let CollectionRequest::Query { equals, .. } = &self.request else {
            return Err(Error::Invalid);
        };
        let clauses = clauses(equals, values)?;
        Ok((!clauses.is_empty()).then_some(clauses))
    }

    pub(super) async fn observe(&self, host: &Register, values: &Value) -> Result<Observation> {
        let mut rows = Rows::new(self, host.config.source.as_str());
        let client = rows.bounded(&host.client)?;
        let route = self.route.as_str();
        let limit = self.page_size.get();
        let mut pin = None;
        let id = |name: &ExternalId| -> Result<&str> {
            let value = values[name.as_str()].as_str().ok_or(Error::Invalid)?;
            check_id(value)?;
            Ok(value)
        };
        let options = read::options(&host.profile, self.selection())?;
        match &self.request {
            CollectionRequest::Batch { ids } => {
                let selected = ids
                    .iter()
                    .map(|name| id(name).map(str::to_owned))
                    .collect::<Result<Vec<_>>>()?;
                require(selected.iter().collect::<BTreeSet<_>>().len() == selected.len())?;
                let records = client
                    .get_records(route, &selected, Some(&host.profile), None)
                    .await
                    .map_err(breg_error)?;
                require(records.value.len() == selected.len())?;
                rows.page(
                    records.value.len(),
                    records.metadata.response_bytes().ok_or(Error::Invalid)?,
                )?;
                for (expected, actual) in selected.iter().zip(records.value) {
                    let BRegBatchGetItem::Record { id, record } = actual else {
                        return Err(Error::Denied);
                    };
                    require(&id == expected && record.data.record_id == id)?;
                    rows.push(&record.meta, &record.data)?;
                }
            }
            CollectionRequest::Query { snapshot: true, .. } => {
                let mut query = BRegSnapshotListRequest::default()
                    .options(options)
                    .limit(limit)
                    .map_err(|_invalid_page_limit| Error::Invalid)?;
                if let Some(filter) = self.filter(values)? {
                    query = query
                        .filter(filter)
                        .map_err(|_invalid_filter| Error::Invalid)?;
                }
                let mut page = client
                    .list_snapshot_records(route, &query)
                    .await
                    .map_err(breg_error)?;
                pin = Some(page.value.snapshot.clone());
                loop {
                    snapshot_page(
                        pin.as_deref().ok_or(Error::Invalid)?,
                        &page.value.snapshot,
                        page.value.value.page_info.next_cursor.is_some(),
                        page.value.continuation.is_some(),
                    )?;
                    rows.absorb(&page.value.value, &page.metadata)?;
                    let Some(next) = page.value.continuation else {
                        break;
                    };
                    page = rows
                        .bounded(&host.client)?
                        .continue_snapshot_list(&next)
                        .await
                        .map_err(breg_error)?;
                }
            }
            CollectionRequest::Query {
                snapshot: false, ..
            } => {
                let mut query = BRegListRequest::default()
                    .options(options)
                    .limit(limit)
                    .map_err(|_invalid_page_limit| Error::Invalid)?;
                if let Some(filter) = self.filter(values)? {
                    query = query
                        .filter(filter)
                        .map_err(|_invalid_filter| Error::Invalid)?;
                }
                let mut page = client
                    .list_records(route, &query)
                    .await
                    .map_err(breg_error)?;
                loop {
                    rows.absorb(&page.value.value, &page.metadata)?;
                    let Some(next) = page.value.continuation else {
                        break;
                    };
                    page = rows
                        .bounded(&host.client)?
                        .continue_list(&next)
                        .await
                        .map_err(breg_error)?;
                }
            }
            CollectionRequest::Relationship {
                source_route,
                route,
                from,
                ..
            } => {
                let query = BRegRelationshipListRequest::default()
                    .options(options)
                    .limit(limit)
                    .map_err(|_invalid_page_limit| Error::Invalid)?;
                let mut page = client
                    .list_relationship_records(
                        source_route.as_str(),
                        id(from)?,
                        route.as_str(),
                        &query,
                    )
                    .await
                    .map_err(breg_error)?;
                loop {
                    rows.absorb(&page.value.value, &page.metadata)?;
                    let Some(next) = page.value.continuation else {
                        break;
                    };
                    page = rows
                        .bounded(&host.client)?
                        .continue_relationship_list(&next)
                        .await
                        .map_err(breg_error)?;
                }
            }
        }
        rows.finish(pin)
    }
}

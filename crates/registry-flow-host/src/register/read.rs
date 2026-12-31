// SPDX-License-Identifier: Apache-2.0
//! Verify the caller-filtered register definition and exact row before
//! projecting any business data. A concealed field is never an empty value.
use super::*;
use registry_breg_client::{
    BRegMetadataOperation, BRegRecordOptions, RegistryRecordRepresentation, RegistryRecordResponse,
    RegistryRecordSingleResponse,
};

impl Filing {
    pub(super) fn system(&self) -> [&str; 4] {
        [
            &self.issuer_field,
            &self.claim_field,
            &self.subject_field,
            &self.first_submitted_at,
        ]
        .map(ExternalId::as_str)
    }

    pub(super) fn descriptor(&self) -> Result<ContentDigest> {
        digest(&json!({"version":1,"fields":self.system()}))
    }

    pub(super) fn identity(
        &self,
        data: &BTreeMap<String, Value>,
    ) -> Result<(HumanIdentity, chrono::DateTime<chrono::Utc>)> {
        let field = |key: &ExternalId| {
            data.get(key.as_str())
                .and_then(Value::as_str)
                .ok_or(Error::Invalid)
        };
        let initiator = HumanIdentity {
            issuer: field(&self.issuer_field)?.to_owned(),
            principal_claim: field(&self.claim_field)?.to_owned(),
            subject: field(&self.subject_field)?.to_owned(),
        };
        initiator.check().map_err(crate::invalid_review)?;
        require(
            initiator.issuer == self.issuer.as_str()
                && initiator.principal_claim == self.principal_claim.as_str(),
        )?;
        let first_submitted_at =
            chrono::DateTime::parse_from_rfc3339(field(&self.first_submitted_at)?)
                .map_err(|_invalid_submission_time| Error::Invalid)?
                .to_utc();
        Ok((initiator, first_submitted_at))
    }

    fn bind(
        &self,
        source: &str,
        record_type: &str,
        id: &str,
        revision: u64,
        data: &BTreeMap<String, Value>,
    ) -> Result<(Submission, Value)> {
        let (initiator, first_submitted_at) = self.identity(data)?;
        let mut facts = json!({});
        for name in &self.subject_fields {
            facts[name.as_str()] = data
                .get(name.as_str())
                .filter(|v| !v.is_null())
                .ok_or(Error::Invalid)?
                .clone();
        }
        let subject = SubjectBinding {
            source: source.to_owned(),
            subject_type: record_type.to_owned(),
            id: id.to_owned(),
            version: revision.to_string(),
            digest: subject_digest(id, revision, &facts)?,
        };
        subject.check().map_err(crate::invalid_review)?;
        Ok((
            Submission {
                subject,
                initiator,
                first_submitted_at,
            },
            facts,
        ))
    }
}

pub(crate) fn subject_digest(id: &str, revision: u64, facts: &Value) -> Result<ContentDigest> {
    let mut document = facts.clone();
    require(
        document.is_object()
            && document.get("recordId").is_none()
            && document.get("revision").is_none(),
    )?;
    document["recordId"] = json!(id);
    document["revision"] = json!(revision);
    digest(&document)
}

pub(super) fn schema_matches(field: &Field, schema: &Value) -> bool {
    let schema = schema["anyOf"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["type"] != "null"))
        .unwrap_or(schema);
    let kind = match field.kind {
        Type::Boolean => "boolean",
        Type::Integer => "integer",
        _ => "string",
    };
    if schema["type"] != kind {
        return false;
    }
    match field.kind {
        Type::Code => schema["enum"].as_array().is_some_and(|codes| {
            codes.len() == field.codes.len()
                && field
                    .codes
                    .iter()
                    .all(|c| codes.iter().any(|v| v == c.as_str()))
        }),
        Type::Date => schema["format"] == "date",
        Type::Instant => schema["format"] == "date-time",
        Type::Reference => schema["format"] == "uuid",
        Type::Decimal => field
            .scale
            .is_some_and(|s| schema["x-registry-decimalScale"] == s.get()),
        Type::String => {
            schema.get("enum").is_none()
                && schema.get("format").is_none()
                && schema.get("x-registry-decimalScale").is_none()
        }
        Type::Integer | Type::Boolean => true,
        #[allow(unreachable_patterns)]
        _ => false,
    }
}

// Revision detail has no $select parameter. Refuse a historical binding
// unless it names every field that would be returned to this caller.
pub(super) fn selection_allowed(historical: bool, selected: usize, readable: usize) -> bool {
    selected > 0 && selected <= readable && (!historical || selected == readable)
}

pub(super) fn permitted_fields<'a>(
    meta: &'a BRegMetadata,
    profile: &str,
    route: &str,
    dataset: &str,
    record_type: &str,
    historical: bool,
    selected: &BTreeSet<&str>,
) -> Result<&'a BRegMetadataOperation> {
    let (kind, path) = if historical {
        (
            BRegOperationKind::Revisions,
            format!("/v1/records/{route}/{{record_id}}/revisions/{{revision}}"),
        )
    } else {
        (
            BRegOperationKind::Get,
            format!("/v1/records/{route}/{{record_id}}"),
        )
    };
    let mut eligible = meta.operations().iter().filter(|op| {
        op.method() == "GET"
            && op.path() == path
            && *op.kind() == kind
            && op.access_profile() == profile
            && op.source_record_type() == record_type
            && op.response_record_type() == record_type
            && op.required_capabilities().is_empty()
            && selected.iter().all(|api| {
                op.fields().iter().any(|field| {
                    field.api_name() == *api
                        && op.readable_fields().iter().any(|n| n == field.identifier())
                })
            })
    });
    let grant = eligible.next().ok_or(Error::Denied)?;
    if !selection_allowed(historical, selected.len(), grant.readable_fields().len())
        || eligible.next().is_some()
        || meta.record_surface(record_type) != Some((route, dataset))
    {
        return Err(Error::Denied);
    }
    Ok(grant)
}

pub(super) fn options(
    profile: &str,
    fields: impl IntoIterator<Item = impl Into<String>>,
) -> Result<BRegRecordOptions> {
    BRegRecordOptions::default()
        .access_profile(profile)
        .and_then(|o| o.select(fields))
        .map_err(|_invalid_read_options| Error::Incompatible)
}

impl Read {
    fn selected(&self) -> BTreeSet<&str> {
        self.fields
            .values()
            .map(ExternalId::as_str)
            .chain(self.filing.iter().flat_map(Filing::system))
            .collect()
    }

    pub(super) fn check(&self, op: &Operation) -> Result<()> {
        let mut inputs = BTreeSet::from([self.record_id.as_str()]);
        require(
            op.inputs
                .get(self.record_id.as_str())
                .is_some_and(|f| f.kind == Type::Reference && !f.optional),
        )?;
        if let Some(key) = &self.revision {
            require(
                inputs.insert(key.as_str())
                    && op
                        .inputs
                        .get(key.as_str())
                        .is_some_and(|f| f.kind == Type::Integer && !f.optional),
            )?;
        }
        require(
            inputs.len() == op.inputs.len()
                && !(self.historical && self.revision.is_none())
                && !self.fields.is_empty()
                && self.proposed.iter().all(|f| self.fields.contains_key(f))
                && self.selected().len()
                    == self.fields.len() + 4 * usize::from(self.filing.is_some()),
        )?;
        let mut outputs = BTreeSet::new();
        for name in self.fields.keys() {
            let field = op.outputs.get(name.as_str()).ok_or(Error::Incompatible)?;
            require(
                outputs.insert(name.as_str())
                    && field.basis
                        == if self.proposed.contains(name) {
                            Basis::Proposed
                        } else {
                            Basis::Confirmed
                        },
            )?;
        }
        for (name, kind) in [
            (self.identity.as_ref(), Type::Reference),
            (self.version.as_ref(), Type::Integer),
        ] {
            if let Some(name) = name {
                declare(&mut outputs, &op.outputs, name.as_str(), kind)?;
            }
        }
        if let Some(status) = &self.status {
            declare(&mut outputs, &op.outputs, "status", Type::Code)?;
            match &self.changed {
                None => check_status(op, status)?,
                Some(changed) => require(
                    status != changed
                        && op.outputs["status"].codes.len() == 2
                        && [status, changed]
                            .iter()
                            .all(|code| op.outputs["status"].accepts(&json!(code)))
                        && !op.outputs["status"].optional
                        && op.outputs.iter().all(|(name, field)| {
                            name == "status"
                                || matches!(field.on.iter().as_slice(), [on] if on == status)
                        }),
                )?,
            }
        }
        require(
            self.changed.is_none()
                || self.status.is_some() && self.revision.is_some() && !self.historical,
        )?;
        if let Some(f) = &self.filing {
            require(
                !self.historical
                    && self.revision.is_some()
                    && !f.subject_fields.is_empty()
                    && f.subject_fields.iter().all(|name| {
                        !matches!(name.as_str(), "recordId" | "revision")
                            && self.fields.values().any(|n| n == name)
                    }),
            )?;
            declare(
                &mut outputs,
                &op.outputs,
                f.subject.as_str(),
                Type::Reference,
            )?;
            declare(
                &mut outputs,
                &op.outputs,
                f.initiator.as_str(),
                Type::Reference,
            )?;
        }
        require(outputs.len() == op.outputs.len())
    }

    pub(super) fn grant(&self, meta: &BRegMetadata, profile: &str, outputs: &Fields) -> Result<()> {
        let grant = permitted_fields(
            meta,
            profile,
            self.route.as_str(),
            self.dataset.as_str(),
            self.record_type.as_str(),
            self.historical,
            &self.selected(),
        )?;
        for (out, api) in &self.fields {
            let descriptor = grant
                .fields()
                .iter()
                .find(|f| f.api_name() == api.as_str())
                .ok_or(Error::Denied)?;
            require(schema_matches(&outputs[out.as_str()], descriptor.schema()))?;
        }
        if let Some(f) = &self.filing {
            let expected = f.descriptor()?;
            if !grant
                .trusted_filing_digests()
                .iter()
                .any(|v| v == expected.as_str())
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    pub(super) fn project(
        &self,
        source: &str,
        id: &str,
        expected: Option<u64>,
        record: &RegistryRecordSingleResponse,
    ) -> Result<Observation> {
        let row = &record.data;
        let revision: u64 = row
            .revision_id
            .parse()
            .map_err(|_invalid_record_revision| Error::Invalid)?;
        check_id(id)?;
        require(
            record.meta.registry_id == source
                && record.meta.dataset_id == self.dataset.as_str()
                && record.meta.record_type_id == self.record_type.as_str()
                && row.record_id == id
                && (1..=MAX_REVISION).contains(&revision)
                && row.revision_id == revision.to_string()
                && expected.is_none_or(|n| n == revision || self.changed.is_some() && n < revision)
                && row
                    .domain_data
                    .keys()
                    .map(String::as_str)
                    .eq(self.selected()),
        )?;
        if let (Some(changed), Some(before)) = (&self.changed, expected) {
            if before < revision {
                // The register answered about this record, and it moved on.
                return Ok(Observation::Confirmed {
                    output: json!({"status":changed}),
                    evidence: json!({"recordId":id,"recordType":self.record_type,"source":source,
                        "revision":revision,"changedSince":before}),
                    completed_at: None,
                });
            }
        }
        let mut evidence = json!({"recordId":id,"recordType":self.record_type,"source":source,"revision":revision,
            "dataset":self.dataset,"route":self.route,"selection":self.fields,"identity":self.identity,
            "historical":self.historical});
        let mut output = json!({});
        for (key, name) in &self.fields {
            let value = &row.domain_data[name.as_str()];
            if !value.is_null() {
                output[key.as_str()] = value.clone();
            }
        }
        if let Some(key) = &self.identity {
            output[key.as_str()] = json!(id);
        }
        if let Some(key) = &self.version {
            output[key.as_str()] = json!(revision);
        }
        if let Some(status) = &self.status {
            output["status"] = json!(status);
        }
        if let Some(f) = &self.filing {
            let (submission, facts) = f.bind(
                source,
                self.record_type.as_str(),
                id,
                revision,
                &row.domain_data,
            )?;
            output[f.subject.as_str()] = json!(digest(&submission)?);
            output[f.initiator.as_str()] = json!(digest(&submission.initiator)?);
            evidence["submission"] = json!(submission);
            evidence["facts"] = facts;
            evidence["filingDigest"] = json!(f.descriptor()?);
        }
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }

    pub(super) async fn observe(&self, host: &Register, values: &Value) -> Result<Observation> {
        let id = values[self.record_id.as_str()]
            .as_str()
            .ok_or(Error::Invalid)?;
        check_id(id)?;
        let revision = self
            .revision
            .as_ref()
            .map(|name| {
                values[name.as_str()]
                    .as_u64()
                    .filter(|n| (1..=MAX_REVISION).contains(n))
                    .ok_or(Error::Invalid)
            })
            .transpose()?;
        let row = if self.historical {
            let options = BRegRecordOptions::default()
                .access_profile(&host.profile)
                .map_err(|_invalid_read_profile| Error::Incompatible)?;
            let raw = host
                .client
                .get_record_revision(
                    self.route.as_str(),
                    id,
                    revision.ok_or(Error::Invalid)?,
                    &options,
                )
                .await
                .map_err(breg_error)?
                .value;
            let RegistryRecordResponse::Single(row) = RegistryRecordResponse::from_slice(
                raw.as_bytes(),
                RegistryRecordRepresentation::Json,
            )
            .map_err(|_invalid_revision_document| Error::Invalid)?
            else {
                return Err(Error::Invalid);
            };
            row
        } else {
            let options = options(&host.profile, self.selected())?;
            host.client
                .get_record(self.route.as_str(), id, &options)
                .await
                .map_err(breg_error)?
                .value
        };
        self.project(host.config.source.as_str(), id, revision, &row)
    }
}

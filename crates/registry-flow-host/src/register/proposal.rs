// SPDX-License-Identifier: Apache-2.0
//! A current Proposal, one retained submission and a set of Proposals for
//! an exact target are separate operations. Each uses only the selected grant.
use super::*;
use registry_breg_client::{
    BRegActionMode, BRegProposal, BRegProposalQuery, BRegProposalSubmission,
};

fn input<'a>(op: &'a Operation, name: &ExternalId, kind: Type) -> Result<&'a Field> {
    op.inputs
        .get(name.as_str())
        .filter(|f| f.kind == kind && !f.optional)
        .ok_or(Error::Incompatible)
}

impl ProposalFiling {
    pub(super) fn descriptor(&self) -> Result<ContentDigest> {
        digest(
            &json!({"version":1,"issuer":self.identity.issuer,"principalClaim":self.identity.principal_claim,
             "input":self.reference,"recordType":self.record_type,"field":self.identity.subject_field}),
        )
    }

    fn selected(&self) -> BTreeSet<&str> {
        self.identity.system().into_iter().collect()
    }

    fn grant(&self, meta: &BRegMetadata, profile: &str) -> Result<()> {
        let surface = read::permitted_fields(
            meta,
            profile,
            self.route.as_str(),
            self.dataset.as_str(),
            self.record_type.as_str(),
            false,
            &self.selected(),
        )?;
        let expected = self.identity.descriptor()?;
        surface
            .trusted_filing_digests()
            .iter()
            .any(|digest| digest == expected.as_str())
            .then_some(())
            .ok_or(Error::Denied)
    }

    fn target<'a>(&self, item: &'a BRegProposal, expected: u32) -> Result<(&'a str, u64)> {
        let (descriptor, revision) = item.verified_owner().ok_or(Error::Denied)?;
        require(
            descriptor == self.descriptor()?.as_str()
                && (1..=MAX_REVISION).contains(&revision)
                && expected > 0
                && item.submission_version() == expected
                && item.acting_for().is_none()
                && item.party_role().is_none()
                && item.submitted_action_revision().is_none()
                && item.state() == registry_breg_client::BRegProposalState::Submitted
                && item.first_submitted_at().is_some()
                && item.effect_digest().is_some(),
        )?;
        let id = item
            .input()
            .and_then(|v| v.get(self.reference.as_str()))
            .and_then(Value::as_str)
            .ok_or(Error::Denied)?;
        check_id(id)?;
        Ok((id, revision))
    }

    pub(super) fn bind(
        &self,
        source: &str,
        item: &BRegProposal,
        expected: u32,
        record: &registry_breg_client::RegistryRecordSingleResponse,
    ) -> Result<Submission> {
        let (id, revision) = self.target(item, expected)?;
        let row = &record.data;
        require(
            record.meta.registry_id == source
                && record.meta.dataset_id == self.dataset.as_str()
                && record.meta.record_type_id == self.record_type.as_str()
                && row.record_id == id
                && row.revision_id == revision.to_string()
                && row
                    .domain_data
                    .keys()
                    .map(String::as_str)
                    .eq(self.selected()),
        )?;
        let (initiator, recorded) = self.identity.identity(&row.domain_data)?;
        let first_submitted_at =
            chrono::DateTime::parse_from_rfc3339(item.first_submitted_at().ok_or(Error::Invalid)?)
                .map_err(|_invalid_submission_time| Error::Invalid)?
                .to_utc();
        require(recorded <= first_submitted_at)?;
        let subject = SubjectBinding {
            source: source.to_owned(),
            subject_type: "proposal".to_owned(),
            id: item.id().to_owned(),
            version: expected.to_string(),
            digest: ContentDigest::parse(item.effect_digest().ok_or(Error::Invalid)?)
                .map_err(crate::invalid_review)?,
        };
        subject.check().map_err(crate::invalid_review)?;
        Ok(Submission {
            subject,
            initiator,
            first_submitted_at,
        })
    }
}

impl Proposal {
    pub(super) fn check(&self, op: &Operation, source: &str) -> Result<()> {
        check_status(op, &self.status)?;
        let rows;
        let outputs = if let ProposalRequest::ForTarget {
            output,
            maximum_items,
            ..
        } = &self.request
        {
            rows = collection::row_fields(op, output.as_str(), maximum_items.get())?;
            &rows
        } else {
            &op.outputs
        };
        let mut seen = BTreeSet::new();
        if !matches!(self.request, ProposalRequest::ForTarget { .. }) {
            seen.insert("status");
        }
        declare(&mut seen, outputs, self.identity.as_str(), Type::Reference)?;
        declare(&mut seen, outputs, self.submission.as_str(), Type::Integer)?;
        let check_pin = |field: &Field| -> Result<()> {
            if let Some(resource) = serde_json::to_value(field)?.get("resource") {
                require(
                    resource["source"] == source
                        && resource["kind"] == "proposal"
                        && resource["name"] == self.action.as_str(),
                )?;
            }
            Ok(())
        };
        check_pin(&outputs[self.identity.as_str()])?;
        match &self.request {
            ProposalRequest::Current {
                proposal_id,
                revision,
                version,
                state,
                fields,
                filing,
            } => {
                require(
                    op.inputs.len()
                        == 1 + usize::from(revision.is_some()) + usize::from(filing.is_some()),
                )?;
                if let Some(f) = filing {
                    require(
                        revision.is_some()
                            && revision.as_ref() != Some(&f.submission_version)
                            && f.identity.subject_fields.is_empty()
                            && f.selected().len() == 4,
                    )?;
                    input(op, &f.submission_version, Type::Integer)?;
                    let (key, _) = fields
                        .iter()
                        .find(|(_, api)| *api == &f.reference)
                        .ok_or(Error::Incompatible)?;
                    let field = outputs.get(key.as_str()).ok_or(Error::Incompatible)?;
                    require(field.kind == Type::Reference && !field.optional)?;
                    check_resource(field, source, f.record_type.as_str())?;
                    declare(&mut seen, outputs, f.target_id.as_str(), Type::Reference)?;
                    check_resource(
                        &outputs[f.target_id.as_str()],
                        source,
                        f.record_type.as_str(),
                    )?;
                    declare(
                        &mut seen,
                        outputs,
                        f.target_revision.as_str(),
                        Type::Integer,
                    )?;
                    declare(
                        &mut seen,
                        outputs,
                        f.identity.subject.as_str(),
                        Type::Reference,
                    )?;
                    declare(
                        &mut seen,
                        outputs,
                        f.identity.initiator.as_str(),
                        Type::Reference,
                    )?;
                }
                check_pin(input(op, proposal_id, Type::Reference)?)?;
                if let Some(pin) = revision {
                    input(op, pin, Type::Integer)?;
                }
                declare(&mut seen, outputs, version.as_str(), Type::Integer)?;
                declare(&mut seen, outputs, state.as_str(), Type::Code)?;
                require(fields.values().collect::<BTreeSet<_>>().len() == fields.len())?;
                for name in fields.keys() {
                    require(
                        seen.insert(name.as_str())
                            && outputs
                                .get(name.as_str())
                                .is_some_and(|field| field.basis == Basis::Proposed),
                    )?;
                }
            }
            ProposalRequest::Retained {
                proposal_id,
                submission_version,
                current,
                effect,
                review,
                application,
            } => {
                require(op.inputs.len() == 2)?;
                check_pin(input(op, proposal_id, Type::Reference)?)?;
                input(op, submission_version, Type::Integer)?;
                declare(&mut seen, outputs, current.as_str(), Type::Boolean)?;
                declare(&mut seen, outputs, effect.as_str(), Type::Reference)?;
                for name in review.iter().chain(application) {
                    declare(&mut seen, outputs, name.as_str(), Type::Code)?;
                }
            }
            ProposalRequest::ForTarget {
                target,
                record_type,
                version,
                state,
                ..
            } => {
                require(op.inputs.len() == 1)?;
                check_resource(
                    input(op, target, Type::Reference)?,
                    source,
                    record_type.as_str(),
                )?;
                declare(&mut seen, outputs, version.as_str(), Type::Integer)?;
                declare(&mut seen, outputs, state.as_str(), Type::Code)?;
            }
        }
        require(seen.len() == outputs.len())
    }

    pub(super) fn grant(&self, meta: &BRegMetadata, profile: &str, op: &Operation) -> Checked<()> {
        let mut inventory = meta.proposal_actions().iter().filter(|a| {
            a.action_identifier() == self.action.as_str()
                && a.access_profile() == profile
                && a.party().is_none()
        });
        let access = inventory.next().ok_or(Error::Denied)?;
        require(
            inventory.next().is_none() && access.operations().iter().any(|name| name == "get"),
        )?;
        let action = meta
            .actions()
            .iter()
            .find(|a| a.identifier() == self.action.as_str() && a.access_profile() == profile)
            .ok_or(Error::Denied)?;
        if action.definition_revision() != self.definition_revision.as_str() {
            return Err(Unfit::changed(Changed::Action(self.action.to_string())));
        }
        require(action.mode() == BRegActionMode::Proposal)?;
        match &self.request {
            ProposalRequest::Current { fields, filing, .. } => {
                if let Some(f) = filing {
                    require(
                        access.owner_binding_digest() == Some(f.descriptor()?.as_str())
                            && action.reference_inputs().iter().any(|r| {
                                r.api_name() == f.reference.as_str()
                                    && r.target_record_type() == f.record_type.as_str()
                            }),
                    )?;
                    f.grant(meta, profile)?;
                } else {
                    require(access.owner_binding_digest().is_none())?;
                }
                meta.select_proposal_get(profile)
                    .map_err(crate::no_register_grant)?;
                require(fields.len() == access.readable_inputs().len())?;
                for (out, name) in fields {
                    let input = action
                        .inputs()
                        .iter()
                        .find(|f| {
                            f.api_name() == name.as_str()
                                && access
                                    .readable_inputs()
                                    .iter()
                                    .any(|id| id == f.identifier())
                        })
                        .ok_or(Error::Denied)?;
                    require(read::schema_matches(
                        &op.outputs[out.as_str()],
                        input.schema(),
                    ))?;
                }
            }
            ProposalRequest::Retained { .. } => {
                meta.select_proposal_get(profile)
                    .map_err(crate::no_register_grant)?;
            }
            ProposalRequest::ForTarget {
                record_type,
                reference,
                ..
            } => {
                meta.select_proposals(profile)
                    .map_err(crate::no_register_grant)?;
                require(
                    access.operations().iter().any(|name| name == "list")
                        && access.readable_inputs().len() == 1
                        && action.reference_inputs().iter().any(|r| {
                            r.api_name() == reference.as_str()
                                && r.target_record_type() == record_type.as_str()
                                && access.readable_inputs()[0] == r.input_identifier()
                        }),
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn current(&self, item: &BRegProposal, pin: Option<u64>) -> Result<Value> {
        check_id(item.id())?;
        require(
            item.acting_for().is_none()
                && item.action_id() == self.action.as_str()
                && item.action_revision() == self.definition_revision.as_str()
                && item
                    .submitted_action_revision()
                    .is_none_or(|d| d == self.definition_revision.as_str())
                && (1..=MAX_REVISION).contains(&item.revision())
                && pin.is_none_or(|n| n == item.revision()),
        )?;
        let mut output = json!({(self.identity.as_str()):item.id(),(self.submission.as_str()):item.submission_version()});
        let (version, state) = match &self.request {
            ProposalRequest::Current {
                version,
                state,
                fields,
                ..
            } => {
                require(item.input().map_or(0, Map::len) == fields.len())?;
                for (key, name) in fields {
                    output[key.as_str()] = item
                        .input()
                        .and_then(|map| map.get(name.as_str()))
                        .filter(|value| !value.is_null())
                        .ok_or(Error::Invalid)?
                        .clone();
                }
                (version, state)
            }
            ProposalRequest::ForTarget { version, state, .. } => (version, state),
            _ => return Err(Error::Invalid),
        };
        output[version.as_str()] = json!(item.revision());
        output[state.as_str()] = json!(item.state());
        Ok(output)
    }

    pub(super) fn retained(
        &self,
        item: &BRegProposalSubmission,
        id: &str,
        version: u32,
    ) -> Result<Value> {
        let ProposalRequest::Retained {
            review,
            application,
            current,
            effect,
            ..
        } = &self.request
        else {
            return Err(Error::Invalid);
        };
        check_id(id)?;
        require(
            item.id == id
                && item.submission_version == version
                && version > 0
                && item.action_id == self.action.as_str()
                && item.acting_for.is_none()
                && ContentDigest::parse(&item.effect_digest).is_ok(),
        )?;
        let mut output = json!({(self.identity.as_str()):id,(self.submission.as_str()):version,
            (current.as_str()):item.current,(effect.as_str()):item.effect_digest});
        if let (Some(key), Some(value)) = (review, &item.review) {
            output[key.as_str()] = json!(value.state);
        }
        if let (Some(key), Some(value)) = (application, &item.application) {
            output[key.as_str()] = json!(value.state);
        }
        Ok(output)
    }

    pub(super) async fn observe(&self, host: &Register, values: &Value) -> Result<Observation> {
        let meta = host.metadata(&host.client, &host.profile).await?;
        self.grant(&meta, &host.profile, &host.export)?;
        let mut remaining = u64::from(self.maximum_bytes.get());
        let client = host
            .client
            .with_maximum_response_bytes(remaining)
            .map_err(|_invalid_response_limit| Error::Invalid)?;
        let source = &host.config.source;
        let observed = |field: &ExternalId| -> Result<&str> {
            let value = values[field.as_str()].as_str().ok_or(Error::Invalid)?;
            check_id(value)?;
            Ok(value)
        };
        let (mut output, mut evidence) = match &self.request {
            ProposalRequest::Current {
                proposal_id,
                revision,
                filing,
                ..
            } => {
                let get = meta
                    .select_proposal_get(&host.profile)
                    .map_err(crate::no_register_grant)?;
                let id = observed(proposal_id)?;
                let pin = revision
                    .as_ref()
                    .map(|name| values[name.as_str()].as_u64().ok_or(Error::Invalid))
                    .transpose()?;
                let response = client.get_proposal(&get, id).await.map_err(breg_error)?;
                let item = response.value;
                require(item.id() == id)?;
                let mut out = self.current(&item, pin)?;
                let mut proof = json!({"proposalId":id,"revision":item.revision(),
                    "submissionVersion":item.submission_version(),"effectDigest":item.effect_digest()});
                if let Some(f) = filing {
                    let expected = values[f.submission_version.as_str()]
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or(Error::Invalid)?;
                    let (target, revision) = f.target(&item, expected)?;
                    let remaining = remaining
                        .checked_sub(
                            response.metadata.response_bytes().ok_or(Error::Invalid)? as u64
                        )
                        .filter(|n| *n > 0)
                        .ok_or(Error::Invalid)?;
                    let options = read::options(&host.profile, f.selected())?;
                    let record = client
                        .with_maximum_response_bytes(remaining)
                        .map_err(|_invalid_response_limit| Error::Invalid)?
                        .get_record(f.route.as_str(), target, &options)
                        .await
                        .map_err(breg_error)?
                        .value;
                    let submission = f.bind(source.as_str(), &item, expected, &record)?;
                    out[f.target_id.as_str()] = json!(target);
                    out[f.target_revision.as_str()] = json!(revision);
                    out[f.identity.subject.as_str()] = json!(digest(&submission)?);
                    out[f.identity.initiator.as_str()] = json!(digest(&submission.initiator)?);
                    proof["submission"] = json!(submission);
                    proof["targetId"] = json!(target);
                    proof["targetRevision"] = json!(revision);
                    proof["filingDigest"] = json!(f.descriptor()?);
                } else {
                    require(item.verified_owner().is_none())?;
                }
                (out, proof)
            }
            ProposalRequest::Retained {
                proposal_id,
                submission_version,
                ..
            } => {
                let get = meta
                    .select_proposal_get(&host.profile)
                    .map_err(crate::no_register_grant)?;
                let id = observed(proposal_id)?;
                let version = values[submission_version.as_str()]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|v| *v != 0)
                    .ok_or(Error::Invalid)?;
                let item = client
                    .read_proposal_submission_by_id(&get, self.action.as_str(), id, version)
                    .await
                    .map_err(breg_error)?
                    .value;
                (
                    self.retained(&item, id, version)?,
                    json!({"proposalId":id,"submissionVersion":version,
                    "effectDigest":item.effect_digest,"current":item.current}),
                )
            }
            ProposalRequest::ForTarget {
                target,
                reference,
                record_type,
                output,
                page_size,
                maximum_pages,
                maximum_items,
                ..
            } => {
                let list = meta
                    .select_proposals(&host.profile)
                    .map_err(crate::no_register_grant)?;
                let target = observed(target)?;
                // Avoid include=targets. The exact reference is disclosed by
                // this grant, and unrelated Record titles are never needed.
                let mut query = BRegProposalQuery {
                    action: Some(self.action.to_string()),
                    target: Some(target.to_owned()),
                    limit: Some(page_size.get()),
                    ..Default::default()
                };
                let mut rows = BTreeMap::new();
                let mut seen = BTreeSet::new();
                let mut pages = 0;
                loop {
                    require(
                        pages < maximum_pages.get()
                            && remaining > 0
                            && rows.len() < maximum_items.get() as usize,
                    )?;
                    let page = client
                        .with_maximum_response_bytes(remaining)
                        .map_err(|_invalid_response_limit| Error::Invalid)?
                        .list_proposals(&list, &query)
                        .await
                        .map_err(breg_error)?;
                    remaining = remaining
                        .checked_sub(page.metadata.response_bytes().ok_or(Error::Invalid)? as u64)
                        .ok_or(Error::Invalid)?;
                    pages += 1;
                    require(
                        page.value.not_found.is_none()
                            && rows.len() + page.value.items.len() <= maximum_items.get() as usize,
                    )?;
                    for item in page.value.items {
                        let input = item.input().ok_or(Error::Denied)?;
                        require(
                            input.len() == 1
                                && input.get(reference.as_str()).and_then(Value::as_str)
                                    == Some(target),
                        )?;
                        let identity = json!({"proposalId":item.id(),"revision":item.revision(),"submissionVersion":item.submission_version()});
                        require(
                            rows.insert(
                                item.id().to_owned(),
                                (identity, self.current(&item, None)?),
                            )
                            .is_none(),
                        )?;
                    }
                    let Some(cursor) = page.value.next_cursor else {
                        break;
                    };
                    require(seen.insert(cursor.clone()))?;
                    query.cursor = Some(cursor);
                }
                let (members, items): (Vec<_>, Vec<_>) = rows.into_values().unzip();
                (
                    json!({(output.as_str()):items}),
                    json!({"targetId":target,"recordType":record_type,"members":members,"pages":pages}),
                )
            }
        };
        output["status"] = json!(self.status);
        evidence["source"] = json!(source);
        evidence["action"] = json!(self.action);
        evidence["actionRevision"] = json!(self.definition_revision);
        evidence["projectionDigest"] = json!(digest(&output)?);
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }
}

// SPDX-License-Identifier: Apache-2.0
//! A predicted record. The owner names the record to read and the facts it
//! holds. The simulator still checks that the reply is the requested record.
use super::{
    fields, insert, invalid, lines, verify, Clock, Prediction, RevisionSample, RevisionStatus,
    Timeout, Values, CORRECTION_OVERDUE_EXIT, DEADLINE_RESULT,
};
use crate::{
    authoring::planner::{
        record_read::{RecordRead, DOMAIN_DATA, NEXT_EXIT, REQUESTED},
        InstalledOffer,
    },
    contracts::{first_violation, Violation},
    definition::compile_schema,
    CoordinatorError, Result,
};
use chrono::{DateTime, SecondsFormat};
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};

// The service's own rules come first. Every fact is also one readable line.
fn misfit(
    output: &Values,
    role: &Value,
    read: &RecordRead,
    revision: Option<&RevisionSample>,
) -> Result<Option<Violation>> {
    let validator = compile_schema(role)?;
    let mut checked = json!(output);
    if let (Some(rev_cfg), Some(rev_sample)) = (&read.revision, revision) {
        if let Some(status @ (RevisionStatus::Draft | RevisionStatus::Withdrawn)) =
            rev_sample.status
        {
            let status_path = format!("{DOMAIN_DATA}{}", rev_cfg.status_field.0);
            if let Some(fact) = read.field(&status_path) {
                let code = status.code(&rev_cfg.statuses).ok_or_else(invalid)?;
                if output.get(fact).map(String::as_str) != Some(code) {
                    return Ok(Some(Violation {
                        path: format!("/{fact}"),
                        expected: format!("\"{code}\""),
                    }));
                }
                checked[fact] = json!(rev_cfg.statuses.submitted);
            }
        }
    }
    if let Err(violation) = first_violation(&validator, &checked) {
        return Ok(Some(violation));
    }
    let unreadable = output.iter().find(|(name, value)| {
        let fact = Values::from([((*name).clone(), (*value).clone())]);
        lines(&fact, "").is_err()
    });
    Ok(unreadable.map(|(name, _)| Violation {
        path: format!("/{name}"),
        expected: "one nonblank line of at most 256 bytes".into(),
    }))
}

impl Prediction {
    /// The register's synthetic reply. Its surrounding metadata is fixed,
    /// because no later step can use it.
    pub(super) fn record(&self, installed: &InstalledOffer, read: &RecordRead) -> Result<Value> {
        self.one_of(&[NEXT_EXIT], Some(installed))?;
        self.only(&[])?;
        self.build_record(installed, read, None)
    }

    fn build_record(
        &self,
        installed: &InstalledOffer,
        read: &RecordRead,
        revision: Option<&RevisionSample>,
    ) -> Result<Value> {
        verify(self.query()?, &[REQUESTED], "/query")?;
        let output = self.output.as_ref().ok_or_else(invalid)?;
        let role = installed.service.role(&read.produces)?;
        verify(output, &fields(role).ok_or_else(invalid)?, "/output")?;
        if misfit(output, role, read, revision)?.is_some() {
            return Err(invalid());
        }
        let record_type = read.record_type.as_deref().unwrap_or("synthetic");
        let mut reply = json!({"data":{"domainData":{}},"meta":{"registryId":"synthetic",
            "datasetId":read.collection,"recordTypeId":record_type}});
        for (name, path) in &read.facts {
            insert(&mut reply, &path.0, json!(output[&name.0]))?;
        }
        Ok(reply)
    }

    /// Build the synthetic reply and observation timestamp for a repeated
    /// correction read after a changes-requested decision.
    pub(super) fn revision_reply(
        &self,
        installed: &InstalledOffer,
        read: &RecordRead,
        rev_sample: &RevisionSample,
        (clock, decision_elapsed): (&Clock, u64),
    ) -> Result<(Value, String)> {
        self.one_of(
            &[NEXT_EXIT, CORRECTION_OVERDUE_EXIT, DEADLINE_RESULT],
            Some(installed),
        )?;
        self.only(&["revision"])?;
        if rev_sample
            .observed_after_seconds
            .is_some_and(|obs| obs.get() < rev_sample.after_seconds.get())
        {
            return Err(invalid());
        }
        let rev_cfg = read.revision.as_ref().ok_or_else(invalid)?;
        let mut reply = self.build_record(installed, read, Some(rev_sample))?;
        let format_time = |seconds: u64| -> Result<String> {
            let instant = clock.at(seconds)?;
            Ok(instant.to_rfc3339_opts(SecondsFormat::Secs, true))
        };
        let status_path = format!("{DOMAIN_DATA}{}", rev_cfg.status_field.0);
        let status_in_facts = read.field(&status_path).is_some();
        if let Some(status) = rev_sample.status {
            let code = status.code(&rev_cfg.statuses).ok_or_else(invalid)?;
            if status_in_facts {
                if reply["data"]["domainData"][&rev_cfg.status_field.0] != json!(code) {
                    return Err(invalid());
                }
            } else {
                reply["data"]["domainData"][&rev_cfg.status_field.0] = json!(code);
            }
            if status == RevisionStatus::Submitted {
                let submitted =
                    format_time(decision_elapsed + u64::from(rev_sample.after_seconds.get()))?;
                reply["data"]["domainData"][&rev_cfg.submitted_at_field.0] = json!(submitted);
            }
        }
        let observed_after = rev_sample
            .observed_after_seconds
            .unwrap_or(rev_sample.after_seconds)
            .get();
        let observed = format_time(decision_elapsed + u64::from(observed_after))?;
        Ok((reply, observed))
    }

    /// Refuse a predicted fact that the service could not supply, at its own
    /// field. Later steps may never use the record, so none of them would.
    pub(super) fn facts(
        &self,
        index: usize,
        installed: &InstalledOffer,
        read: &RecordRead,
    ) -> Result<()> {
        let role = installed.service.role(&read.produces)?;
        let names = fields(role).ok_or_else(invalid)?;
        self.supplies(Some(&names))?;
        let output = self.output.as_ref().ok_or_else(invalid)?;
        let Some(Violation { path, expected }) =
            misfit(output, role, read, self.revision.as_ref())?
        else {
            return Ok(());
        };
        let subject = match path.strip_prefix('/') {
            Some(field) => {
                let title = role["properties"][field]["title"].as_str();
                format!("Predicted fact {}", title.unwrap_or(field))
            }
            None => "Predicted record".to_owned(),
        };
        Err(CoordinatorError::new(
            "scenario.expectation",
            format!("{subject}: expected {expected}."),
        )
        .at(
            "example.json",
            format!("/expect/reads/{index}/output{path}"),
        )
        .suggest("Predict a record that the service can supply."))
    }

    /// Compare the predicted record with the request the procedure prepares.
    pub(super) fn requests(&self, index: usize, request: &Value) -> Result<()> {
        if request[REQUESTED] == json!(self.query()?[REQUESTED]) {
            return Ok(());
        }
        Err(CoordinatorError::new(
            "scenario.expectation",
            "The procedure asks the register for a different record.",
        )
        .at(
            "example.json",
            format!("/expect/reads/{index}/query/{REQUESTED}"),
        )
        .suggest("Check which record this step reads here, and the earlier result or start that supplies it."))
    }

    /// Read a prediction back from the reply kept in a fixture.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn recorded(
        id: LocalId,
        visit: usize,
        result: &str,
        fixture: &Value,
        installed: &InstalledOffer,
        read: &RecordRead,
        request: &Value,
        (clock, decision_elapsed): (&Clock, u64),
    ) -> Result<(Self, Option<u64>)> {
        let entry = &fixture["replies"][id.as_str()][visit];
        let reply = &entry["value"];
        let text = |value: &Value| value.as_str().map(str::to_owned).ok_or_else(invalid);
        let mut output = Values::new();
        for (name, path) in &read.facts {
            let value = reply.pointer(&path.0).ok_or_else(invalid)?;
            output.insert(name.0.clone(), text(value)?);
        }
        if visit == 0 {
            let predicted = Self {
                id,
                query: Some(Values::from([(
                    REQUESTED.to_owned(),
                    text(&request[REQUESTED])?,
                )])),
                result: LocalId::new(NEXT_EXIT).map_err(|_| invalid())?,
                output: Some(output),
                refusal_code: None,
                echo: None,
                pending: None,
                observations: None,
                response: None,
                reminder: None,
                lost_reply: false,
                revision: None,
            };
            predicted.record(installed, read)?;
            return Ok((predicted, None));
        }
        let rev_cfg = read.revision.as_ref().ok_or_else(invalid)?;
        let base = clock.at(decision_elapsed)?;
        let parse_offset = |raw: &Value| -> Result<Timeout> {
            let instant = raw
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .ok_or_else(invalid)?;
            let seconds = (instant.to_utc() - base).num_seconds();
            u32::try_from(seconds)
                .ok()
                .and_then(|s| Timeout::new(s).ok())
                .ok_or_else(invalid)
        };
        let observed_after = parse_offset(&entry["at"])?;
        let domain = &reply["data"]["domainData"];
        let shows = |status: RevisionStatus| {
            let code = status.code(&rev_cfg.statuses);
            code.is_some() && domain[&rev_cfg.status_field.0].as_str() == code
        };
        let revision = if let Some(submitted_at) = domain.get(&rev_cfg.submitted_at_field.0) {
            let after_seconds = parse_offset(submitted_at)?;
            RevisionSample {
                status: Some(RevisionStatus::Submitted),
                after_seconds,
                observed_after_seconds: (observed_after.get() != after_seconds.get())
                    .then_some(observed_after),
            }
        } else {
            RevisionSample {
                status: [RevisionStatus::Draft, RevisionStatus::Withdrawn]
                    .into_iter()
                    .find(|status| shows(*status)),
                after_seconds: observed_after,
                observed_after_seconds: None,
            }
        };
        let predicted = Self {
            id,
            query: Some(Values::from([(
                REQUESTED.to_owned(),
                text(&request[REQUESTED])?,
            )])),
            result: LocalId::new(result).map_err(|_| invalid())?,
            output: Some(output),
            refusal_code: None,
            echo: None,
            pending: None,
            observations: None,
            response: None,
            reminder: None,
            lost_reply: false,
            revision: Some(revision.clone()),
        };
        predicted.revision_reply(installed, read, &revision, (clock, decision_elapsed))?;
        Ok((
            predicted,
            Some(decision_elapsed + u64::from(observed_after.get())),
        ))
    }
}

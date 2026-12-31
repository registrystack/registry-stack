// SPDX-License-Identifier: Apache-2.0
use super::*;

fn output_accepts(field: &Field, source: &Value) -> bool {
    if let Some(value) = source.get("const") {
        return field.accepts(value);
    }
    if let Some(values) = source.get("enum") {
        return values
            .as_array()
            .is_some_and(|v| !v.is_empty() && v.iter().all(|item| field.accepts(item)));
    }
    match (source["type"].as_str(), field.kind) {
        (Some("integer"), Type::Integer) => {
            field.accepts_integer_range(&source["minimum"], &source["maximum"])
        }
        (Some("boolean"), Type::Boolean) => true,
        (Some("string"), Type::Date) => source["format"] == "date",
        (Some("string"), Type::Instant) => source["format"] == "date-time",
        (Some("string"), Type::String) => {
            let Some(max) = source["maxLength"].as_u64() else {
                return false;
            };
            !field.nonblank_without_controls
                && source["minLength"].as_u64().unwrap_or_default()
                    >= u64::from(field.minimum_chars())
                && field
                    .maximum_length
                    .is_some_and(|n| max <= u64::from(n.get()))
                && field
                    .maximum_utf8_bytes
                    .is_none_or(|n| max <= u64::from(n.get()) / 4)
        }
        _ => false,
    }
}

fn display_accepts(schema: &Value, field: &Field) -> bool {
    match (schema["type"].as_str(), field.kind) {
        (Some("array"), Type::Collection) => {
            let Some(mut approved) =
                registry_flow_core::export::display_collection(schema, field.basis)
            else {
                return false;
            };
            // Presence of a top-level property is checked by check_policy.
            approved.optional = field.optional;
            json!(approved) == json!(field)
        }
        (Some("string"), Type::String) => {
            schema.get("enum").is_none()
                && schema.get("format").is_none()
                && schema["minLength"].as_u64().unwrap_or_default()
                    <= u64::from(field.minimum_chars())
                && schema["maxLength"].as_u64().is_none_or(|n| {
                    field
                        .maximum_length
                        .is_some_and(|v| u64::from(v.get()) <= n)
                })
        }
        (Some("string"), Type::Code) => field.codes.iter().all(|v| {
            schema["enum"]
                .as_array()
                .is_some_and(|e| e.iter().any(|k| k == v.as_str()))
        }),
        (Some("string"), Type::Date) => schema["format"] == "date",
        (Some("string"), Type::Instant) => schema["format"] == "date-time",
        (Some("string"), Type::Decimal) => schema.get("enum").is_none(),
        (Some("boolean"), Type::Boolean) => true,
        (Some("integer"), Type::Integer) => {
            schema["minimum"]
                .as_i64()
                .is_none_or(|n| field.minimum.is_some_and(|v| v >= n))
                && schema["maximum"]
                    .as_i64()
                    .is_none_or(|n| field.maximum.is_some_and(|v| v <= n))
        }
        _ => false,
    }
}

impl Config {
    /// A return opens the next round of a filed record. Without that record
    /// changes-requested ends the case like every other outcome.
    pub(super) fn formal_return(&self) -> bool {
        self.subject.is_some()
            && self
                .outcomes
                .values()
                .any(|o| o.settlement == Settlement::ChangesRequested)
    }

    /// The step and the settings name the same filed record, or neither names
    /// one. Every answer the office checks again is a required finding.
    pub(crate) fn check_case(&self, op: &Operation) -> Result<()> {
        let subject = self
            .filed()?
            .map(|f| {
                op.origins
                    .get(f.subject.as_str())
                    .ok_or(Error::Incompatible)
            })
            .transpose()?;
        let same = match (subject, &op.initiator) {
            (Some(subject), Some(initiator)) => subject.group == initiator.group,
            (None, None) => true,
            _ => false,
        };
        if !same
            || self
                .answers
                .values()
                .any(|group| !op.requires.iter().any(|o| o.group == *group))
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    fn check_return(&self, op: &Operation) -> Result<()> {
        let by_key = op.recovery.settlement == Some(registry_flow_core::Settlement::ByKey);
        let returns = self.formal_return();
        if !returns && !by_key {
            return Ok(());
        }
        if self.outcomes.values().any(|o| {
            (o.settlement == Settlement::ChangesRequested)
                != (o.code.as_str() == Settlement::RETURN_CODE)
        }) {
            return Err(Error::Incompatible);
        }
        if !returns {
            return Ok(());
        }
        let active = |f: &Field| {
            f.on.is_empty() || f.on.iter().any(|c| c.as_str() == Settlement::RETURN_CODE)
        };
        let required = |key: &Option<ExternalId>, kind| {
            key.as_ref()
                .and_then(|k| op.outputs.get(k.as_str()))
                .is_some_and(|f| f.kind == kind && !f.optional && active(f))
        };
        // The returned result remains protected. Its public release consists
        // only of the checked settlement, outcome, time and selected reason.
        if !by_key
            || op.activity != Activity::RequestDecision
            || self.approval_form
            || !self.answers.is_empty()
            || !self.shown_files.is_empty()
            || !self.file_versions.is_empty()
            || !self.results.is_empty()
            || !required(&self.completed_at, Type::Instant)
            || !required(&self.outcome, Type::Code)
            || self
                .receipt
                .iter()
                .map(|k| k.as_str())
                .chain(op.correlates.keys().map(String::as_str))
                .any(|k| op.outputs.get(k).is_some_and(active))
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    pub(crate) fn check_operation(&self, op: &Operation) -> Result<()> {
        self.check_return(op)?;
        let binding = self.binding()?;
        let answer = op.activity == Activity::AskAnOffice;
        let filed = self.filed()?;
        let mut inputs = filed
            .iter()
            .map(|f| f.subject.as_str())
            .collect::<BTreeSet<_>>();
        let mut outputs = BTreeSet::from(["status"]);
        let incompatible = || Error::Incompatible;
        let field = |key: &str| op.outputs.get(key).ok_or_else(incompatible);
        if op.settings.get("policy") != Some(&binding.id)
            || op.settings.get("version") != Some(&binding.version)
            || match &filed {
                Some(filed) => op.inputs.get(filed.subject.as_str()).is_none_or(|f| {
                    f.kind != Type::Reference || f.basis != Basis::Confirmed || f.optional
                }),
                // Casework checks an earlier answer against the filed record.
                None => !self.answers.is_empty(),
            }
            || self.display.values().any(|v| !inputs.insert(v.as_str()))
            || self.shown_files.iter().any(|(target, shown)| {
                self.display.contains_key(target)
                    || !self.answers.contains_key(&shown.role)
                    || !inputs.insert(shown.input.as_str())
                    || op
                        .inputs
                        .get(shown.input.as_str())
                        .is_none_or(|f| f.kind != Type::Reference || f.basis != Basis::Confirmed)
            })
            || inputs != op.inputs.keys().map(String::as_str).collect()
            || self.outcomes.is_empty()
            || field("status")?.kind != Type::Code
            || self.outcomes.iter().any(|(id, outcome)| {
                (outcome.settlement == Settlement::Answered) != answer
                    || !op.outputs["status"].codes.contains(&outcome.code)
                    || self.outcome.as_ref().is_some_and(|k| {
                        !op.outputs
                            .get(k.as_str())
                            .is_some_and(|f| f.accepts(&json!(id)))
                    })
            })
            || op.outputs["status"].codes.iter().any(|c| {
                !self.outcomes.values().any(|o| o.code == *c)
                    && !matches!(c.as_str(), "superseded" | "cancelled")
            })
            || self.answers.values().collect::<BTreeSet<_>>().len() != self.answers.len()
            || (answer && (self.receipt.is_some() || self.approval_form))
            || self.file_versions.keys().any(|name| {
                op.outputs
                    .get(name.as_str())
                    .is_none_or(|field| field.kind != Type::Reference)
            })
        {
            return Err(Error::Incompatible);
        }
        for name in self
            .results
            .values()
            .chain(self.file_versions.keys())
            .chain(self.outcome.iter())
            .chain(self.completed_at.iter())
            .chain(self.public_reason.iter())
            .chain(self.receipt.iter())
            .map(|v| v.as_str())
            .chain(op.correlates.keys().map(String::as_str))
        {
            if !outputs.insert(name) {
                return Err(Error::Incompatible);
            }
        }
        if outputs != op.outputs.keys().map(String::as_str).collect()
            || op.outputs.values().any(|f| f.basis != Basis::Confirmed)
            || self
                .completed_at
                .as_ref()
                .is_some_and(|k| op.outputs[k.as_str()].kind != Type::Instant)
            || self
                .public_reason
                .as_ref()
                .is_some_and(|k| op.outputs[k.as_str()].kind != Type::String)
        {
            return Err(Error::Incompatible);
        }
        // The conventional receipt slot cannot double as an ordinary result.
        // Only the configured field may project an authenticated approval.
        if op.outputs.contains_key("receipt")
            && self
                .receipt
                .as_ref()
                .is_none_or(|name| name.as_str() != "receipt")
        {
            return Err(Error::Incompatible);
        }
        if let Some(name) = &self.receipt {
            let receipt = field(name.as_str())?;
            if receipt.kind != Type::Reference
                || receipt.optional
                || receipt.on.is_empty()
                || receipt.on.iter().any(|code| {
                    !self
                        .outcomes
                        .values()
                        .any(|o| o.code == *code && o.settlement == Settlement::Approved)
                })
                || self
                    .outcomes
                    .values()
                    .any(|o| receipt.on.contains(&o.code) != (o.settlement == Settlement::Approved))
            {
                return Err(Error::Incompatible);
            }
        }
        Ok(())
    }

    pub(super) fn project<S: Copy + Into<TimedReviewResultStatus>>(
        &self,
        result: &ReviewResult<S>,
        outputs: &registry_flow_core::Fields,
    ) -> Result<Value> {
        let status = result.status.into();
        let mut output = json!({});
        if let Some(name) = &self.completed_at {
            output[name.as_str()] = json!(result.completed_at);
        }
        let Some(outcome) = &result.outcome else {
            output["status"] = match status {
                TimedReviewResultStatus::Review(ReviewResultStatus::Superseded) => {
                    json!("superseded")
                }
                TimedReviewResultStatus::Review(ReviewResultStatus::Cancelled) => {
                    json!("cancelled")
                }
                _ => return Err(Error::Invalid),
            };
            return Ok(output);
        };
        let mapped = self
            .outcomes
            .get(&LocalId::new(outcome).map_err(|_invalid_outcome_id| Error::Invalid)?)
            .ok_or(Error::Invalid)?;
        require(status == mapped.settlement.status())?;
        output["status"] = json!(mapped.code);
        if let Some(name) = &self.outcome {
            output[name.as_str()] = json!(outcome)
        }
        if let (Some(name), Some(reason)) = (&self.public_reason, &result.public_reason) {
            output[name.as_str()] = json!(reason)
        }
        if status == ReviewResultStatus::ChangesRequested {
            require(mapped.code.as_str() == Settlement::RETURN_CODE)?;
            if self.formal_return() {
                return Ok(output);
            }
        }
        if status == ReviewResultStatus::Approved {
            if let Some(name) = &self.receipt {
                output[name.as_str()] = json!(result.result_id)
            }
        }
        for (property, name) in &self.results {
            if let Some(value) = result
                .result
                .as_ref()
                .and_then(|v| v.get(property.as_str()))
            {
                let field = outputs.get(name.as_str()).ok_or(Error::Incompatible)?;
                output[name.as_str()] = if field.kind == Type::Instant {
                    crate::register::project_instant(value)?
                } else {
                    value.clone()
                };
            }
        }
        if let Some(data) = &result.result {
            for (name, slot) in &self.file_versions {
                if let Some((_, file)) = slot.select(data)? {
                    output[name.as_str()] = json!(file.version_id);
                }
            }
        }
        Ok(output)
    }
}

impl Office {
    pub(super) fn check_policy(&self, policy: &ReviewPolicyClosure) -> Result<()> {
        let conf = &self.config;
        let filed = conf.filed()?;
        let purpose = if self.operation.activity == Activity::AskAnOffice {
            ReviewPurpose::Answer
        } else {
            ReviewPurpose::Approval
        };
        if policy.binding() != conf.binding()?
            || conf.formal_return() != policy.formal_return().is_some()
            || (conf.formal_return() && self.group.is_some())
            || policy.purpose != purpose
            || policy.context != ReviewContextPolicy::Submitted
            || policy.stages.is_empty()
            || policy
                .stages
                .iter()
                .any(|s| s.exclude_initiator != filed.is_some())
            || !policy.dependencies.trusted_producers.iter().any(|p| {
                p.id == conf.producer_id.as_str()
                    && p.profile == self.profile
                    && p.source_namespaces
                        .iter()
                        .any(|name| name == conf.source.as_str())
                    && filed.as_ref().is_none_or(|filed| {
                        p.trusted_initiator_issuer.as_deref() == Some(filed.issuer.as_str())
                            && p.trusted_initiator_principal_claim.as_deref()
                                == Some(filed.claim.as_str())
                    })
                    && p.review_policies.contains(&policy.identity.id)
                    && self.binding.receipt_seconds
                        <= i64::from(p.retention.receipt_retention_days) * 86400
            })
            || self.binding.receipt_seconds
                > i64::from(policy.retention.terminal_retention_days) * 86400
        {
            return Err(Error::Denied);
        }
        require(
            policy
                .required_answers
                .keys()
                .map(String::as_str)
                .eq(conf.answers.keys().map(|k| k.as_str())),
        )?;
        match &self.group {
            Some(group::Group::Decision(roles)) => {
                require(json!(roles) == json!(policy.answer_roles))?
            }
            _ => require(policy.answer_roles.is_empty())?,
        }
        for (role, requirement) in &policy.required_answers {
            if let Some(source) = &requirement.from {
                let key = LocalId::new(role).map_err(|_invalid_role_id| Error::Invalid)?;
                let group = conf.answers.get(&key).ok_or(Error::Invalid)?;
                let (step, _) = self.groups.get(group.as_str()).ok_or(Error::Invalid)?;
                require(source.procedure.as_str() == self.process && source.step.as_str() == step)?;
            }
        }
        let display = &policy.display_schema;
        let fields = display["properties"].as_object().ok_or(Error::Invalid)?;
        require(
            display["additionalProperties"] == false && display.get("patternProperties").is_none(),
        )?;
        for (key, name) in &conf.display {
            let input = &self.operation.inputs[name.as_str()];
            require(
                fields
                    .get(key.as_str())
                    .is_some_and(|schema| display_accepts(schema, input)),
            )?;
        }
        for key in conf.shown_files.keys() {
            require(
                fields
                    .get(key.as_str())
                    .is_some_and(|field| field.get("x-registry-file").is_some()),
            )?;
        }
        for required in display["required"].as_array().into_iter().flatten() {
            require(
                conf.display.iter().any(|(key, name)| {
                    required == key.as_str() && !self.operation.inputs[name.as_str()].optional
                }) || conf.shown_files.iter().any(|(key, shown)| {
                    required == key.as_str()
                        && !self.operation.inputs[shown.input.as_str()].optional
                }),
            )?;
        }
        let schema = policy.result_schema.as_ref();
        for (key, name) in &conf.results {
            let output = &self.operation.outputs[name.as_str()];
            let result = schema.ok_or(Error::Invalid)?;
            require(
                result["additionalProperties"] == false
                    && result.get("patternProperties").is_none()
                    && output_accepts(output, &result["properties"][key.as_str()])
                    && (output.optional
                        || result["required"]
                            .as_array()
                            .is_some_and(|keys| keys.iter().any(|v| v == key.as_str()))),
            )?;
        }
        for (name, slot) in &conf.file_versions {
            let result = schema.ok_or(Error::Invalid)?;
            let prop = &result["properties"][slot.field.as_str()];
            let field = &self.operation.outputs[name.as_str()];
            if let Some(index) = &slot.index {
                require(
                    prop["type"] == "array"
                        && prop["items"].get("x-registry-file").is_some()
                        && prop["maxItems"]
                            .as_u64()
                            .is_some_and(|n| u64::from(index.get()) < n)
                        && (field.optional
                            || prop["minItems"]
                                .as_u64()
                                .is_some_and(|n| u64::from(index.get()) < n)),
                )?;
            } else {
                require(prop.get("x-registry-file").is_some())?;
            }
            require(
                field.optional
                    || result["required"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|item| item == slot.field.as_str())),
            )?;
        }
        let mut form = false;
        let final_stage = policy.stages.last().ok_or(Error::Invalid)?;
        for rule in &policy.outcomes {
            let id = LocalId::new(&rule.id).map_err(|_invalid_outcome_id| Error::Invalid)?;
            let settlement = serde_json::to_value(rule.settlement)?;
            if settlement == "approved"
                && !final_stage.offers_outcome(&rule.id)
                && !conf.outcomes.contains_key(&id)
            {
                continue;
            }
            let mapping = conf.outcomes.get(&id).ok_or(Error::Invalid)?;
            require(serde_json::to_value(mapping.settlement)? == settlement)?;
            form |= settlement == "approved" && rule.result_required;
            for name in conf.results.values().chain(conf.file_versions.keys()) {
                let field = &self.operation.outputs[name.as_str()];
                require(
                    field.optional
                        || rule.result_required
                        || !(field.on.is_empty() || field.on.contains(&mapping.code)),
                )?;
            }
            if let Some(name) = &conf.public_reason {
                let field = &self.operation.outputs[name.as_str()];
                if field.on.is_empty() || field.on.contains(&mapping.code) {
                    let reason = serde_json::to_value(rule.public_reason)?;
                    let maximum = rule.maximum_public_reason_length.unwrap_or(2000);
                    require(
                        (field.optional || reason == "required")
                            && field.maximum_length.is_some_and(|n| n.get() >= maximum)
                            && field
                                .maximum_utf8_bytes
                                .is_none_or(|n| n.get() >= 2000.min(maximum * 4)),
                    )?;
                }
            }
        }
        require(form == conf.approval_form)?;
        require(
            conf.outcomes
                .keys()
                .all(|id| policy.outcomes.iter().any(|o| o.id == id.as_str())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn office_answers_fit_numeric_code_and_text_bounds() {
        let field = |value| serde_json::from_value::<Field>(value).unwrap();
        let capacity = field(json!({"type":"integer","minimum":0,"maximum":10000}));
        for (min, max, fits) in [(0, 10000, true), (-1, 90, false), (0, 10001, false)] {
            let schema = json!({"type":"integer","minimum":min,"maximum":max});
            assert_eq!(output_accepts(&capacity, &schema), fits);
        }
        let narrower = field(json!({"type":"integer","minimum":0,"maximum":9999}));
        assert!(!output_accepts(
            &narrower,
            &json!({"type":"integer","minimum":0,"maximum":10000})
        ));
        assert!(!output_accepts(
            &capacity,
            &json!({"type":"integer","minimum":0})
        ));
        let price = field(json!({"type":"decimal","scale":2}));
        for output in [&capacity, &price] {
            assert!(!output_accepts(
                output,
                &json!({"type":"number","minimum":0,"maximum":10000})
            ));
        }
        assert!(output_accepts(&price, &json!({"enum":["1.20","2.30"]})));
        assert!(!output_accepts(&price, &json!({"enum":["1.20","2.3"]})));
        let access = field(json!({"type":"code","codes":["clear","blocked"]}));
        assert!(output_accepts(&access, &json!({"enum":["blocked"]})));
        assert!(!output_accepts(
            &access,
            &json!({"enum":["clear","unknown"]})
        ));
        let text = field(
            json!({"type":"string","allowEmpty":false,"maximumLength":200,"maximumUtf8Bytes":8}),
        );
        for (min, max, fits) in [(0, 2, false), (1, 2, true), (1, 3, false), (1, 201, false)] {
            assert_eq!(
                output_accepts(
                    &text,
                    &json!({"type":"string","minLength":min,"maxLength":max})
                ),
                fits
            );
        }
        let reason = field(json!({"type":"string","maximumLength":2000,"maximumUtf8Bytes":2000}));
        assert!(reason.accepts(&json!("😀".repeat(500))));
        assert!(!reason.accepts(&json!("😀".repeat(501))));
    }

    #[test]
    fn stepped_returns_need_evidence_for_the_interior() {
        let slots: Field = serde_json::from_value(json!({
            "type":"integer", "minimum":5, "maximum":35, "step":15, "origin":5
        }))
        .unwrap();
        assert!(!output_accepts(
            &slots,
            &json!({"type":"integer","minimum":5,"maximum":35})
        ));
        assert!(output_accepts(&slots, &json!({"enum":[5,20,35]})));
        assert!(!output_accepts(&slots, &json!({"enum":[5,15,35]})));
    }
}

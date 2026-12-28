// SPDX-License-Identifier: Apache-2.0
//! A script is a checked local operation. Only the mapped arguments enter the
//! interpreter. Keep the saved result in the private, package-pinned occurrence.
use super::Script;
use crate::{execute::project, local::Local, problem, Basis, Checked, Fields, Index, Plan, Step};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::Digest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Never include this private record in a published result or activity input.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ResultRecord {
    pub script: String,
    pub input_digest: Digest,
    pub output: Value,
}

impl std::fmt::Debug for ResultRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultRecord")
            .field("script", &self.script)
            .finish_non_exhaustive()
    }
}

/// A missing record on recovery is a failure, never an instruction to run.
pub enum Run<'a> {
    New,
    Recover(Option<&'a ResultRecord>),
}

impl Script {
    /// An omitted result basis inherits the weakest permitted input and can
    /// never be stronger than derived. Explicit claims are checked by compile.
    pub(crate) fn infer_outputs(&mut self) {
        let basis = self
            .inputs
            .values()
            .fold(Basis::Derived, |b, f| b.weakest(f.basis));
        for output in self.outputs.values_mut() {
            if output.basis == Basis::Unclassified {
                output.basis = basis;
            }
            for field in output.items.iter_mut().flat_map(|m| m.values_mut()) {
                if field.basis == Basis::Unclassified {
                    field.basis = output.basis;
                }
            }
        }
    }
}

impl Plan {
    pub(crate) fn script_outputs(
        &self,
        name: &str,
        step: &Step,
        inputs: &Fields,
    ) -> Checked<Fields> {
        let script = self
            .composition
            .as_ref()
            .and_then(|c| c.scripts.get(name))
            .ok_or_else(|| crate::execute::invalid(&step.id))?;
        let mismatch = |name: &str| {
            problem(
                "script.mapping",
                &format!("{}.{name}", step.id),
                "A script input is missing, unexpected or incompatible with its source.",
                "Check the declared type, bounds, optionality and resource. Accept proposed inputs explicitly.",
            )
        };
        for (key, declared) in &script.inputs {
            if inputs
                .get(key)
                .is_none_or(|f| f.basis == Basis::Unclassified || !declared.accepts_type(f))
            {
                return Err(mismatch(key));
            }
        }
        if let Some(extra) = inputs.keys().find(|k| !script.inputs.contains_key(*k)) {
            return Err(mismatch(extra));
        }
        Ok(script.outputs.clone())
    }

    /// The caller binds a private record to this exact occurrence and approved
    /// package. Never accept one from a business input or external event.
    pub fn script_result(
        &self,
        step: &Step,
        observed: &Index<Value>,
        run: Run<'_>,
    ) -> Checked<ResultRecord> {
        let fail = || {
            problem(
                "script.recovery",
                &step.id,
                "The calculation or its validated result is missing or inconsistent.",
                "Check the approved package and the original private occurrence record.",
            )
        };
        let Some(Local::Script(name)) = &step.local else {
            return Err(fail());
        };
        let composition = self.composition.as_ref().ok_or_else(fail)?;
        let script = composition.scripts.get(name).ok_or_else(fail)?;
        let limits = composition.script_pins.get(name).ok_or_else(fail)?.limits;
        let input = json!(project(step, observed, None)?);
        let canonical = script.checked_input(&input, limits)?;
        let input_digest =
            Digest::new(sha256_uri(&canonical)).map_err(|_invalid_input_digest| fail())?;
        match run {
            Run::New => {
                let compiled = composition.compiled_scripts.get(name).ok_or_else(fail)?;
                let output = compiled.evaluate_checked(&input)?;
                Ok(ResultRecord {
                    script: name.clone(),
                    input_digest,
                    output,
                })
            }
            Run::Recover(Some(saved))
                if saved.script == *name && saved.input_digest == input_digest =>
            {
                script.check_result(&saved.output, limits)?;
                Ok(saved.clone())
            }
            Run::Recover(_) => Err(fail()),
        }
    }
}

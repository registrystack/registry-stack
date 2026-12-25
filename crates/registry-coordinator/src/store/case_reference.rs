// SPDX-License-Identifier: Apache-2.0
//! The reference of a case in the protected state: sealed like the input it
//! comes from, and beside it a keyed value that only finds the exact same one.

use serde_json::Value;
use uuid::Uuid;

use super::{unavailable, Store};
use crate::{
    case_reference::{CaseReference, CaseReferenceValue},
    definition::Workflow,
    Result,
};

/// The two columns of a run. Both are empty for a case without a reference.
#[derive(Default)]
pub(super) struct StoredReference {
    pub(super) sealed: Option<Value>,
    pub(super) key: Option<String>,
}

impl Store {
    /// Read the reference from the input that starts a case. Nothing reads it
    /// again, and no later answer changes it.
    pub(super) fn case_reference_of(
        &self,
        run: Uuid,
        workflow: &Workflow,
        input: &Value,
    ) -> Result<StoredReference> {
        let field = workflow.case_reference.as_ref();
        let Some(value) = field.and_then(|field| field.read(input)) else {
            return Ok(StoredReference::default());
        };
        Ok(StoredReference {
            key: Some(self.case_reference_key(&workflow.id, &value)),
            sealed: Some(self.seal(run, "case-reference", "", &value)?),
        })
    }

    /// The keyed value that a search compares. It names the workflow, so the
    /// same reference in two workflows has two values that show no relation.
    pub(super) fn case_reference_key(&self, workflow: &str, value: &CaseReferenceValue) -> String {
        self.security.keys.commitment(
            "case-reference",
            &[
                self.security.database_id.as_bytes(),
                workflow.as_bytes(),
                value.as_str().as_bytes(),
            ],
        )
    }

    /// What an operator sees. Without a label the workflow named no field, or
    /// retention erased the payload. A value that cannot be opened is logged
    /// and leaves the reference out, because `value: null` would say that the
    /// start had none.
    pub(super) fn shown_case_reference(
        &self,
        run: Uuid,
        label: Option<String>,
        sealed: Option<&Value>,
    ) -> Option<CaseReference> {
        let label = label?;
        let opened = sealed.map(|sealed| {
            let text: String = self.open_value(run, "case-reference", "", sealed)?;
            CaseReferenceValue::parse(&text)
                .ok_or_else(|| unavailable("the sealed reference does not have its form"))
        });
        match opened.transpose() {
            Ok(value) => Some(CaseReference { label, value }),
            Err(error) => {
                tracing::warn!(
                    run = %run,
                    code = %error.code,
                    "the run's case reference could not be read, so its status carries none"
                );
                None
            }
        }
    }
}

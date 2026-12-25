// SPDX-License-Identifier: Apache-2.0
//! A start looks for its key before and after the check of its input. The second
//! look is in the transaction that saves the start. It decides, together with the
//! holds and the active packages.
use super::*;
use crate::event_trigger::EventTrigger;

/// The input of a start that fits the schema of its workflow. Only the check
/// makes one, so no start is saved without it.
pub(super) struct CheckedStart {
    input: Value,
    first_wait: Result<Option<DateTime<Utc>>>,
}

impl CheckedStart {
    /// Check the input, or the event and the input that it maps to.
    pub(super) fn check(
        definition: &Definition,
        input: &Value,
        trigger: Option<&EventTrigger>,
    ) -> Result<Self> {
        in_lane(|| {
            let input = match trigger {
                Some(trigger) => trigger.map(definition, input)?,
                None => {
                    definition.validate_input(input)?;
                    input.clone()
                }
            };
            Ok(Self {
                first_wait: definition.first_wait(&input),
                input,
            })
        })
    }

    pub(super) fn input(&self) -> &Value {
        &self.input
    }

    /// When a first step `wait-until` is due for a start at `now`.
    pub(super) fn initial_due(self, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
        Ok(self.first_wait?.map(|due| due.max(now)))
    }
}

impl Store {
    /// Check a start that has no case yet. `None` leaves it to the lookup under
    /// the lock: a known key gets its case without a check, because its schema
    /// or mapping may have changed, and other refusals come before the check.
    /// The refusal of the check is kept for its place in their order.
    #[expect(
        clippy::too_many_arguments,
        reason = "The key of a start binds caller, workflow, input and party independently"
    )]
    pub(super) async fn check_unknown_start(
        &self,
        definition: &Definition,
        input: &Value,
        producer: &str,
        pair: Option<&ActingForPair>,
        key: &str,
        expected_revision: &str,
        trigger: Option<&EventTrigger>,
    ) -> Result<Option<Result<CheckedStart>>> {
        let Ok((identity, _)) = Self::admission_identity(
            &self.security.keys,
            &self.security.database_id,
            &definition.workflow.id,
            producer,
            key,
            input,
            pair,
        ) else {
            return Ok(None);
        };
        if expected_revision != definition.digest
            || ActingForPair::validate_admission(&definition.workflow, pair).is_err()
        {
            return Ok(None);
        }
        let known = {
            let client = self.client().await.map_err(unavailable)?;
            let row = client
                .query_opt(
                    &format!(
                        "SELECT FROM {}.runs WHERE start_identity=$1",
                        self.namespace
                    ),
                    &[&identity],
                )
                .await
                .map_err(unavailable)?;
            row.is_some()
        };
        if known {
            return Ok(None);
        }
        Ok(Some(CheckedStart::check(definition, input, trigger)))
    }
}

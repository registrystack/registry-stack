// SPDX-License-Identifier: Apache-2.0
//! What the mark of a command remembers: when it was first sent, as whom, and
//! from which database. A step in doubt goes out again only as the caller of
//! the first send, and only from the database that marked it.

use chrono::{DateTime, TimeDelta, Utc};
use registry_platform_crypto::domain_separated_sha256;
use registry_platform_dispatch::{postgres::Fence, DispatchError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

use super::{refused, unavailable, FrozenCommand, Store};
use crate::{protocol::Operation, Result};

/// The step is in doubt, and nobody knows when or as whom it was sent.
const RECORD_MISSING: &str = "send-record-missing";
/// The record is damaged, or a later version wrote it.
pub(crate) const RECORD_UNREADABLE: &str = "send-record-unreadable";
/// Another caller would send. To the product the key is then unused.
const CALLER_CHANGED: &str = "caller-changed";
/// Another database marked the send, so later marks can be missing in this one.
const DATABASE_CHANGED: &str = "database-changed";
/// The product may have forgotten the key.
const REPEAT_TOO_LATE: &str = "repeat-too-late";

/// The reasons that keep a command from going again until a person decides, in
/// the order of the checks. A person who names one has looked at the receiver,
/// so the name covers the checks after it too, and none before it. Nothing
/// covers `RECORD_UNREADABLE`: the name is saved in the record.
pub(crate) const REFUSALS: [&str; 5] = [
    RECORD_UNREADABLE,
    RECORD_MISSING,
    CALLER_CHANGED,
    DATABASE_CHANGED,
    REPEAT_TOO_LATE,
];

/// PostgreSQL did not say which database this is, so nothing was marked or
/// sent. The next attempt asks again.
pub(crate) const DATABASE_UNREAD: &str = "database-unread";

const DATABASE_DOMAIN: &[u8] = b"registry-coordinator/sending-database/v1";

/// The code of a held send, or nothing for any other text.
pub(super) fn held_send(code: &str) -> Option<&'static str> {
    REFUSALS.into_iter().find(|refusal| *refusal == code)
}

fn covers(named: &str, refusal: &str) -> bool {
    first_of(named, Some(refusal)) == Some(named)
}

/// The one of these two that is checked first.
fn first_of(named: &str, refusal: Option<&str>) -> Option<&'static str> {
    REFUSALS
        .into_iter()
        .find(|code| *code == named || Some(*code) == refusal)
}

/// The version of the record. It changes only together with `SCHEMA_VERSION`:
/// a build that does not know a member holds the command, and no name lets go.
const VERSION: u32 = 1;
/// Casework forgets a used key one day after the review ended at the earliest,
/// and it is the first of the products to do so.
const REPEATS_FOR: TimeDelta = TimeDelta::days(1);

/// The call that the mark is for.
#[derive(Clone, Copy)]
pub(crate) struct Sending {
    pub(crate) operation: Operation,
    /// Nothing when the credential does not say who signed in.
    pub(crate) caller: Option<[u8; 32]>,
}

/// The sealed column `sent` of a job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SentRecord {
    version: u32,
    /// The clock of the database at the first mark. No later send changes it.
    first_sent_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller: Option<String>,
    /// The digest of `Store::this_database` at the latest mark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    database: Option<String>,
    /// What a person named with `retry-same`. The next send uses it up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    named: Option<Named>,
}

/// A refusal that a person named, and the generation that their `retry-same`
/// began. It counts only there. A later `retry-same` can come from somebody who
/// did not look at the receiver, and the service can have another identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Named {
    code: String,
    generation: i64,
}

impl SentRecord {
    /// The record for this send, or the reason why it must not go. `saved` is
    /// `Some(None)` for a record that cannot be read. A Proposal submit that
    /// `left_a_draft` had an effect although it is not in doubt. `database` is
    /// nothing when PostgreSQL did not say which one this is.
    fn next(
        saved: Option<Option<Self>>,
        uncertain: bool,
        left_a_draft: bool,
        sending: Sending,
        generation: i64,
        database: Option<String>,
        now: DateTime<Utc>,
    ) -> std::result::Result<Self, &'static str> {
        let first = Self {
            version: VERSION,
            first_sent_at: now,
            caller: sending.caller.map(hex::encode),
            database: database.clone(),
            named: None,
        };
        // A second withdrawal closes nothing more, so nothing keeps it back.
        if sending.operation == Operation::CancelReviewRequest {
            return Ok(Self {
                database,
                ..saved.flatten().unwrap_or(first)
            });
        }
        if database.is_none() {
            return Err(DATABASE_UNREAD);
        }
        let had_an_effect = uncertain || left_a_draft;
        let saved = match saved {
            Some(Some(saved)) => saved,
            Some(None) => return Err(RECORD_UNREADABLE),
            None if had_an_effect => return Err(RECORD_MISSING),
            None => return Ok(first),
        };
        let refusal = if !had_an_effect {
            None
        } else if saved.caller.is_some() && saved.caller != first.caller {
            Some(CALLER_CHANGED)
        } else if saved.database != database {
            Some(DATABASE_CHANGED)
        } else if uncertain
            && sending.operation.keeps_spent_key()
            && now - saved.first_sent_at > REPEATS_FOR
        {
            Some(REPEAT_TOO_LATE)
        } else {
            None
        };
        let refusal = match &saved.named {
            Some(named) if named.generation == generation => {
                refusal.filter(|refusal| !covers(&named.code, refusal))
            }
            // That retry ended before it sent anything, so nobody has decided
            // about this one. A record without a caller would let any pass.
            Some(named) if had_an_effect => {
                Some(first_of(&named.code, refusal).unwrap_or(RECORD_UNREADABLE))
            }
            _ => refusal,
        };
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        // The present caller takes over when no send before had an effect, or
        // when a person says so.
        let caller = if had_an_effect && saved.named.is_none() {
            saved.caller
        } else {
            first.caller
        };
        Ok(Self {
            caller,
            database,
            named: None,
            ..saved
        })
    }
}

impl Store {
    /// The sealed record for the mark of this send, or the reason why it must
    /// not go. `row` begins with the columns `sent`, `uncertain` and `command`
    /// of the job and the clock of the database.
    pub(super) fn next_sent(
        &self,
        fence: Fence<'_>,
        row: &Row,
        sending: Sending,
        database: Option<String>,
    ) -> Result<std::result::Result<Value, &'static str>> {
        let saved = self.open_sent(fence.id, fence.part, row);
        let left_a_draft = match row.get::<_, Option<Value>>(2) {
            Some(sealed) if sending.operation == Operation::SubmitProposal => self
                .open_value::<FrozenCommand>(fence.id, "command", fence.part, &sealed)?
                .left_a_draft(),
            _ => false,
        };
        SentRecord::next(
            saved,
            row.get(1),
            left_a_draft,
            sending,
            fence.generation,
            database,
            row.get(3),
        )
        .map(|record| self.seal(fence.id, "sent", fence.part, &record))
        .map_or_else(|refusal| Ok(Err(refusal)), |sealed| sealed.map(Ok))
    }

    /// Names this database by one digest, which only a restore from a whole
    /// dump, a copy inside the server, a switch to a standby or a recovery from
    /// an archive changes. The timeline comes from the position in the log: on a
    /// promoted standby the control file keeps the old one until the next
    /// checkpoint. A database made with `TEMPLATE` keeps the object numbers of
    /// its tables and has a number of its own. A copy of the files, a snapshot
    /// or a dump of the data alone looks like the same database.
    pub(crate) async fn read_database(
        &self,
        tx: &Transaction<'_>,
    ) -> std::result::Result<String, tokio_postgres::Error> {
        let row = tx
            .query_one(
                &format!(
                    "SELECT concat_ws(':',
                        (SELECT system_identifier FROM pg_catalog.pg_control_system()),
                        substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()),1,8),
                        (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()),
                        '{}.control'::pg_catalog.regclass::pg_catalog.oid)",
                    self.namespace
                ),
                &[],
            )
            .await?;
        let facts: &str = row.get(0);
        let digest = domain_separated_sha256(DATABASE_DOMAIN, facts.as_bytes());
        Ok(hex::encode(digest))
    }

    /// `read_database` without harm to `tx` when PostgreSQL refuses it. The
    /// step then shows `DATABASE_UNREAD`.
    pub(super) async fn this_database(
        &self,
        tx: &mut Transaction<'_>,
    ) -> std::result::Result<Option<String>, tokio_postgres::Error> {
        let point = tx.savepoint("this_database").await?;
        if let Ok(database) = self.read_database(&point).await {
            point.commit().await?;
            return Ok(Some(database));
        }
        point.rollback().await?;
        Ok(None)
    }

    /// Whether the newest saved send came from another database, or nothing
    /// when that is not known. The next marked send ends it.
    pub(super) async fn sent_from_another_database(
        &self,
        tx: &mut Transaction<'_>,
    ) -> std::result::Result<Option<bool>, tokio_postgres::Error> {
        let newest = tx
            .query_opt(
                &format!(
                    "SELECT sent,run_id,step FROM {}.jobs WHERE sent IS NOT NULL ORDER BY updated_at DESC LIMIT 1",
                    self.namespace
                ),
                &[],
            )
            .await?;
        let Some(row) = newest else {
            return Ok(Some(false));
        };
        let record = self.open_sent(row.get(1), row.get(2), &row).flatten();
        let sent_from = record.and_then(|record| record.database);
        let here = self.this_database(tx).await?;
        Ok(sent_from.zip(here).map(|(then, now)| then != now))
    }

    /// One line at the start of the service when the newest send came from
    /// another database. The start goes on in any case: `doctor` tells whether
    /// the answer is known.
    ///
    /// While the restore hold stands, the hold is the one thing that a person
    /// has to end. It is said first, and another database is then expected. The
    /// hold on new runs can stand longer, and nothing else in the log names it.
    pub async fn warn_of_another_database(&self) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let mut tx = client.transaction().await.map_err(unavailable)?;
        let holds = tx
            .query_one(&self.restore_hold_stands(), &[])
            .await
            .map_err(unavailable)?;
        let held: bool = holds.get(0);
        let elsewhere = self.sent_from_another_database(&mut tx).await;
        tx.commit().await.map_err(unavailable)?;
        if held {
            tracing::warn!(
                "The restore hold stands in the database. No process on it starts or continues a case. An ordinary start does not end the hold. A person releases it with `coordinatorctl release-restore-hold`, and lets new cases in with `coordinatorctl release-admission-hold`. Follow the restore page of Coordinator."
            );
        } else if holds.get(1) {
            tracing::warn!(
                "The hold on new cases stands in the database. Every new case is refused, and `/ready` answers 503. Cases that are open go on. A person lets new cases in with `coordinatorctl release-admission-hold`, and only when the complete history of accepted cases is known."
            );
        }
        if elsewhere.map_err(unavailable)? != Some(true) {
            return Ok(());
        }
        if held {
            tracing::info!(
                "The last command was sent from another database. This is expected after a restore, and the restore hold covers it."
            );
        } else {
            tracing::warn!(
                "The last command was sent from another database. After a planned switch this is expected. After a restore, stop Coordinator, place the restore hold and follow the restore page."
            );
        }
        Ok(())
    }

    /// The record in the first column of `row`, `Some(None)` when it cannot be
    /// read.
    fn open_sent(&self, run: Uuid, step: &str, row: &Row) -> Option<Option<SentRecord>> {
        let sealed = row.get::<_, Option<Value>>(0)?;
        let record = self.open_value::<SentRecord>(run, "sent", step, &sealed);
        Some(record.ok().filter(|record| record.version == VERSION))
    }

    /// Whether `retry-same` may go on, given the code that holds the step and
    /// the code that the person named. The answer is what to save for the next
    /// send, which decides under the lock of the job.
    pub(super) fn named_refusal(
        held_by: Option<&str>,
        named: Option<&str>,
    ) -> Result<Option<&'static str>> {
        if named.is_some() && named != held_by {
            return Err(refused(
                "retry-refused",
                "inspect the current failure code before retrying",
            ));
        }
        match held_by.and_then(held_send) {
            Some(RECORD_UNREADABLE) => Err(refused(
                "retry-refused",
                "the record of the first send cannot be read, so nothing is sent again; look at the receiver",
            )),
            Some(_) if named.is_none() => Err(refused(
                "retry-refused",
                "look at the receiver, then name the current failure code to send the command again",
            )),
            code => Ok(code),
        }
    }

    /// Save the refusal that a person named, for the next send of this step in
    /// the `generation` that their retry begins.
    /// Without a record nobody knows the first send. It cannot be before the
    /// run was admitted, so that is its time.
    pub(super) async fn name_refusal(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        named: &str,
        generation: i64,
    ) -> std::result::Result<(), DispatchError> {
        let row = tx
            .query_one(
                &format!(
                    "SELECT j.sent,r.admitted_at FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id WHERE j.run_id=$1 AND j.step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
        let record = match self.open_sent(run, step, &row) {
            Some(Some(record)) => record,
            Some(None) => return Err(DispatchError::Unavailable),
            None => SentRecord {
                version: VERSION,
                first_sent_at: row.get(1),
                caller: None,
                database: None,
                named: None,
            },
        };
        let record = SentRecord {
            named: Some(Named {
                code: named.to_owned(),
                generation,
            }),
            ..record
        };
        let sealed = self
            .seal(run, "sent", step, &record)
            .map_err(|_| DispatchError::Unavailable)?;
        tx.execute(
            &format!(
                "UPDATE {}.jobs SET sent=$3 WHERE run_id=$1 AND step=$2",
                self.namespace
            ),
            &[&run, &step, &sealed],
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: Option<[u8; 32]> = Some([1; 32]);
    const OTHER: Option<[u8; 32]> = Some([2; 32]);

    fn at(hours: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + TimeDelta::hours(hours)
    }

    fn record(caller: Option<[u8; 32]>) -> SentRecord {
        SentRecord {
            version: VERSION,
            first_sent_at: at(0),
            caller: caller.map(hex::encode),
            database: here(),
            named: None,
        }
    }

    /// A person named this code with the retry that began generation 2.
    fn named(code: &str, caller: Option<[u8; 32]>) -> SentRecord {
        SentRecord {
            named: Some(Named {
                code: code.to_owned(),
                generation: 2,
            }),
            ..record(caller)
        }
    }

    fn here() -> Option<String> {
        Some("this one".into())
    }

    /// One line for each row of the rule. The first send is at hour 0.
    #[test]
    fn a_command_goes_again_only_as_its_first_caller_and_within_a_day() {
        let known = || Some(Some(record(ONE)));
        let opaque = || Some(Some(record(None)));
        let first = |hour, caller| {
            Ok(SentRecord {
                first_sent_at: at(hour),
                ..record(caller)
            })
        };
        let cases = [
            (
                "first send",
                None,
                false,
                false,
                Operation::SubmitMessage,
                ONE,
                5,
                first(5, ONE),
            ),
            (
                "no record, in doubt",
                None,
                true,
                false,
                Operation::SubmitMessage,
                ONE,
                5,
                Err(RECORD_MISSING),
            ),
            (
                "no record, a draft",
                None,
                false,
                true,
                Operation::SubmitProposal,
                ONE,
                5,
                Err(RECORD_MISSING),
            ),
            (
                "unreadable",
                Some(None),
                false,
                false,
                Operation::SubmitMessage,
                ONE,
                5,
                Err(RECORD_UNREADABLE),
            ),
            (
                "unreadable, in doubt",
                Some(None),
                true,
                false,
                Operation::SubmitMessage,
                ONE,
                5,
                Err(RECORD_UNREADABLE),
            ),
            (
                "refused before, other caller",
                known(),
                false,
                false,
                Operation::SubmitMessage,
                OTHER,
                5,
                first(0, OTHER),
            ),
            (
                "refused before, days later",
                known(),
                false,
                false,
                Operation::SubmitMessage,
                ONE,
                90,
                first(0, ONE),
            ),
            (
                "in doubt, same caller",
                known(),
                true,
                false,
                Operation::SubmitMessage,
                ONE,
                23,
                first(0, ONE),
            ),
            (
                "in doubt, other caller",
                known(),
                true,
                false,
                Operation::SubmitMessage,
                OTHER,
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "in doubt, caller unknown now",
                known(),
                true,
                false,
                Operation::SubmitMessage,
                None,
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "a draft, same caller",
                known(),
                false,
                true,
                Operation::SubmitProposal,
                ONE,
                90,
                first(0, ONE),
            ),
            (
                "a draft, other caller",
                known(),
                false,
                true,
                Operation::SubmitProposal,
                OTHER,
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "first caller unknown",
                opaque(),
                true,
                false,
                Operation::SubmitMessage,
                ONE,
                5,
                first(0, None),
            ),
            (
                "exactly a day",
                known(),
                true,
                false,
                Operation::SubmitMessage,
                ONE,
                24,
                first(0, ONE),
            ),
            (
                "more than a day",
                known(),
                true,
                false,
                Operation::SubmitMessage,
                ONE,
                25,
                Err(REPEAT_TOO_LATE),
            ),
            (
                "other caller after a day",
                known(),
                true,
                false,
                Operation::SubmitMessage,
                OTHER,
                25,
                Err(CALLER_CHANGED),
            ),
            (
                "outside command after a day",
                known(),
                true,
                false,
                Operation::ExternalCommand,
                ONE,
                25,
                first(0, ONE),
            ),
            (
                "outside command, other caller",
                known(),
                true,
                false,
                Operation::ExternalCommand,
                OTHER,
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "payout, other caller",
                known(),
                true,
                false,
                Operation::RequestDisbursement,
                OTHER,
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "withdrawal, other caller",
                known(),
                true,
                false,
                Operation::CancelReviewRequest,
                OTHER,
                90,
                first(0, ONE),
            ),
            (
                "withdrawal, unreadable",
                Some(None),
                true,
                false,
                Operation::CancelReviewRequest,
                ONE,
                5,
                first(5, ONE),
            ),
            (
                "withdrawal, no record",
                None,
                true,
                false,
                Operation::CancelReviewRequest,
                ONE,
                5,
                first(5, ONE),
            ),
        ];
        for (name, saved, uncertain, left_a_draft, operation, caller, hour, expected) in cases {
            let sending = Sending { operation, caller };
            let next =
                SentRecord::next(saved, uncertain, left_a_draft, sending, 1, here(), at(hour));
            assert_eq!(next, expected, "{name}");
        }
    }

    /// A name covers its own check and those after it, for one send. The time of
    /// the first send stays.
    #[test]
    fn a_person_names_the_refusal_that_the_next_send_passes() {
        let cases = [
            (CALLER_CHANGED, ONE, OTHER, 5, Ok(record(OTHER))),
            (CALLER_CHANGED, ONE, OTHER, 25, Ok(record(OTHER))),
            (CALLER_CHANGED, ONE, None, 5, Ok(record(None))),
            // The identity is restored. The person still said to send.
            (CALLER_CHANGED, ONE, ONE, 25, Ok(record(ONE))),
            (REPEAT_TOO_LATE, ONE, ONE, 25, Ok(record(ONE))),
            (REPEAT_TOO_LATE, ONE, OTHER, 25, Err(CALLER_CHANGED)),
            (RECORD_MISSING, None, OTHER, 25, Ok(record(OTHER))),
            ("lease-lapsed", ONE, OTHER, 5, Err(CALLER_CHANGED)),
        ];
        for (code, first, caller, hour, expected) in cases {
            let sending = Sending {
                operation: Operation::SubmitMessage,
                caller,
            };
            let saved = Some(Some(named(code, first)));
            let next = SentRecord::next(saved, true, false, sending, 2, here(), at(hour));
            assert_eq!(next, expected, "{code} {hour}");
        }
    }

    /// The retry that a person named a code for ended before it sent. The next
    /// one is held under the same code, or under one that is checked earlier.
    #[test]
    fn a_name_of_an_earlier_retry_holds_the_command_again() {
        let cases = [
            (CALLER_CHANGED, ONE, OTHER, 5, CALLER_CHANGED),
            (CALLER_CHANGED, ONE, ONE, 5, CALLER_CHANGED),
            (REPEAT_TOO_LATE, ONE, OTHER, 25, CALLER_CHANGED),
            (REPEAT_TOO_LATE, ONE, ONE, 25, REPEAT_TOO_LATE),
            (DATABASE_CHANGED, ONE, ONE, 5, DATABASE_CHANGED),
            (DATABASE_CHANGED, ONE, OTHER, 5, CALLER_CHANGED),
            (RECORD_MISSING, None, OTHER, 25, RECORD_MISSING),
            ("lease-lapsed", ONE, ONE, 5, RECORD_UNREADABLE),
        ];
        for (code, first, caller, hour, expected) in cases {
            let sending = Sending {
                operation: Operation::SubmitMessage,
                caller,
            };
            let next = |uncertain| {
                let saved = Some(Some(named(code, first)));
                SentRecord::next(saved, uncertain, false, sending, 3, here(), at(hour))
            };
            assert_eq!(next(true), Err(expected), "{code} {hour}");
            // Without an effect there is nothing to look at.
            assert_eq!(next(false), Ok(record(caller)), "{code} {hour}");
        }
    }

    /// The first send came from another database at hour 0.
    #[test]
    fn a_command_goes_again_only_from_the_database_that_marked_it() {
        let elsewhere = || Some("another one".to_owned());
        let saved = |code: Option<&str>| {
            let record = code.map_or_else(|| record(ONE), |code| named(code, ONE));
            Some(Some(SentRecord {
                database: elsewhere(),
                ..record
            }))
        };
        let goes = Ok(record(ONE));
        let changed = Err(DATABASE_CHANGED);
        let cases = [
            (
                "in doubt",
                saved(None),
                true,
                false,
                ONE,
                here(),
                5,
                changed.clone(),
            ),
            (
                "a draft",
                saved(None),
                false,
                true,
                ONE,
                here(),
                5,
                changed.clone(),
            ),
            (
                "both differ",
                saved(None),
                true,
                false,
                OTHER,
                here(),
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "after a day",
                saved(None),
                true,
                false,
                ONE,
                here(),
                25,
                changed.clone(),
            ),
            (
                "refused before",
                saved(None),
                false,
                false,
                ONE,
                here(),
                5,
                goes.clone(),
            ),
            (
                "named",
                saved(Some(DATABASE_CHANGED)),
                true,
                false,
                ONE,
                here(),
                25,
                goes.clone(),
            ),
            (
                "named, both differ",
                saved(Some(DATABASE_CHANGED)),
                true,
                false,
                OTHER,
                here(),
                5,
                Err(CALLER_CHANGED),
            ),
            (
                "caller named, both differ",
                saved(Some(CALLER_CHANGED)),
                true,
                false,
                OTHER,
                here(),
                5,
                Ok(record(OTHER)),
            ),
            (
                "too late named",
                saved(Some(REPEAT_TOO_LATE)),
                true,
                false,
                ONE,
                here(),
                25,
                changed,
            ),
            (
                "unread",
                saved(None),
                true,
                false,
                ONE,
                None,
                5,
                Err(DATABASE_UNREAD),
            ),
            (
                "unread is never the same",
                Some(Some(SentRecord {
                    database: None,
                    ..record(ONE)
                })),
                true,
                false,
                ONE,
                None,
                5,
                Err(DATABASE_UNREAD),
            ),
            (
                "unread, first send",
                None,
                false,
                false,
                ONE,
                None,
                5,
                Err(DATABASE_UNREAD),
            ),
        ];
        for (name, saved, uncertain, left_a_draft, caller, database, hour, expected) in cases {
            let operation = Operation::SubmitProposal;
            let sending = Sending { operation, caller };
            let next = SentRecord::next(
                saved,
                uncertain,
                left_a_draft,
                sending,
                2,
                database,
                at(hour),
            );
            assert_eq!(next, expected, "{name}");
        }
        // A withdrawal goes out from any database, and says from which one.
        let sending = Sending {
            operation: Operation::CancelReviewRequest,
            caller: ONE,
        };
        for database in [here(), None] {
            let next = SentRecord::next(
                saved(None),
                true,
                false,
                sending,
                2,
                database.clone(),
                at(5),
            );
            assert_eq!(next.unwrap().database, database);
        }
    }

    #[test]
    fn a_held_send_is_retried_only_by_its_name() {
        let answer = |held_by, named| Store::named_refusal(held_by, named).map_err(|e| e.code);
        let refused = || Err("retry-refused".to_owned());
        for code in [
            RECORD_MISSING,
            CALLER_CHANGED,
            DATABASE_CHANGED,
            REPEAT_TOO_LATE,
        ] {
            assert_eq!(answer(Some(code), None), refused());
            assert_eq!(answer(Some(code), Some("lease-lapsed")), refused());
            assert_eq!(answer(Some(code), Some(code)), Ok(Some(code)));
        }
        for named in [None, Some(RECORD_UNREADABLE)] {
            assert_eq!(answer(Some(RECORD_UNREADABLE), named), refused());
        }
        for free in ["lease-lapsed", DATABASE_UNREAD] {
            assert_eq!(answer(Some(free), None), Ok(None));
        }
        assert_eq!(answer(Some("lease-lapsed"), Some("lease-lapsed")), Ok(None));
        assert_eq!(answer(None, Some(CALLER_CHANGED)), refused());
        assert_eq!(answer(None, None), Ok(None));
    }

    /// Two builds with one schema version can serve one database. If only one of
    /// them knows a member, the other holds good commands as unreadable. When
    /// this fails after a release, change the record, its version and the schema
    /// version together.
    #[test]
    fn the_record_and_the_schema_version_change_together() {
        let record = serde_json::json!(named(CALLER_CHANGED, ONE));
        let members = |value: &Value| {
            let members = value.as_object().unwrap().keys().cloned();
            let mut members: Vec<_> = members.collect();
            members.sort();
            members.join(",")
        };
        assert_eq!(
            (
                super::super::SCHEMA_VERSION,
                VERSION,
                members(&record).as_str(),
                members(&record["named"]).as_str(),
            ),
            (
                12,
                1,
                "caller,database,firstSentAt,named,version",
                "code,generation"
            ),
        );
    }

    #[test]
    fn a_record_of_a_later_version_is_not_read_as_this_one() {
        let later = serde_json::json!({"version": 2, "firstSentAt": at(0), "promise": "P1D"});
        assert!(serde_json::from_value::<SentRecord>(later).is_err());
        for code in REFUSALS.into_iter().chain([DATABASE_UNREAD]) {
            assert_eq!(crate::operations::failure_code(code), Some(code));
        }
    }
}

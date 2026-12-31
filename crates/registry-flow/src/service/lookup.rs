// SPDX-License-Identifier: Apache-2.0
//! Reference history is a live list. Each request gets a fresh read snapshot.
use super::{disclose, select, status};
use crate::{
    schedule::PAGE, Error, Flow, LookupPage, OwnRun, OwnRuns, Permission, Principal, Reference,
    Result, Status, MAX_JSON_BYTES, MAX_LOOKUP_CURSOR,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use tokio_postgres::{types::ToSql, IsolationLevel};
use uuid::Uuid;

// The existing status projection runs over at most PAGE admitted rows. Its
// output slot is a constant. Only the separate, authorized result read below
// touches the stored column. The lookahead never contributes effect details.
pub(crate) fn lookup_sql(all: bool) -> String {
    let own = if all { "" } else { "AND source_key=$4" };
    let limit = PAGE + 1;
    let summary = select(false);
    format!(
        "WITH candidates AS MATERIALIZED (
        SELECT run_id,activation_id,revision,state,reason,outcome,last_step,admitted_at,
               checked_at,check_expected_at,due_at,terminal_receipt,source_key,generation,
               interrupted,quiet_from,quiet_for_stop,quiet_to,stopping,interpreter_version
          FROM registry_flow.flow_runs
         WHERE reference_key=$1 {own}
           AND (admitted_at,run_id) > (coalesce($2::timestamptz,'-infinity'),$3)
         ORDER BY admitted_at,run_id LIMIT {limit}
    ), flow_runs AS (
        SELECT *, NULL::jsonb AS output FROM candidates ORDER BY admitted_at,run_id LIMIT {PAGE}
    )
    SELECT s.*, EXISTS (SELECT FROM candidates OFFSET {PAGE}) AS more
      FROM ({summary}) s ORDER BY s.admitted_at,s.run_id"
    )
}

/// Values already disclosed on the last item are carried in an opaque token.
/// The tag binds them to this ledger, this list and its reader.
struct Cursor<'a> {
    flow: &'a Flow,
    class: &'static str,
    scope: String,
}

impl Cursor<'_> {
    fn encode(&self, at: DateTime<Utc>, run: Uuid) -> Result<String> {
        let time = at.timestamp_micros();
        let tag = self
            .flow
            .pseudonym(self.class, &format!("{}/{time}/{run}", self.scope))?;
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(time, run, tag))?))
    }

    fn decode(&self, token: &str) -> Result<(DateTime<Utc>, Uuid)> {
        if token.len() > MAX_LOOKUP_CURSOR {
            return Err(Error::Invalid);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_invalid_cursor| Error::Invalid)?;
        let (time, run, _tag): (i64, Uuid, String) = serde_json::from_slice(&bytes)?;
        let at = DateTime::from_timestamp_micros(time).ok_or(Error::Invalid)?;
        if !registry_platform_crypto::constant_time_eq(
            token.as_bytes(),
            self.encode(at, run)?.as_bytes(),
        ) {
            return Err(Error::Invalid);
        }
        Ok((at, run))
    }
}

impl Flow {
    /// One case that this caller started, with its result.
    pub(crate) async fn own_run(&self, caller: &Principal, run: Uuid) -> Result<OwnRun> {
        // The status decides whether the caller may see the case at all.
        let status = self.status(caller, run).await?;
        let row = self
            .db
            .client()
            .await?
            .query_opt("SELECT trigger_id FROM flow_runs WHERE run_id=$1", &[&run])
            .await?
            .ok_or(Error::Missing)?;
        Ok(OwnRun::new(row.get("trigger_id"), status))
    }

    /// The cases that this caller started, newest first and without results.
    pub(crate) async fn own_runs(
        &self,
        caller: &Principal,
        cursor: Option<&str>,
    ) -> Result<OwnRuns> {
        let actor = self.pseudonym("principal", &caller.subject)?;
        self.before("list", &actor).await?;
        caller.require(Permission::ReadOwn)?;
        let continuation = Cursor {
            flow: self,
            class: "own-cursor-v1",
            scope: actor.clone(),
        };
        let (before, run) = match cursor {
            Some(token) => {
                let (at, run) = continuation.decode(token)?;
                (Some(at), run)
            }
            None => (None, Uuid::nil()),
        };
        let limit = PAGE + 1;
        let mut rows = self
            .db
            .client()
            .await?
            .query(
                &format!(
                    "SELECT r.run_id,r.trigger_id,p.version,r.state,r.stopping,r.outcome,r.admitted_at
                       FROM flow_runs r JOIN flow_packages p USING (activation_id)
                      WHERE r.source_key=$1
                        AND (r.admitted_at,r.run_id) < (coalesce($2::timestamptz,'infinity'),$3)
                      ORDER BY r.admitted_at DESC,r.run_id DESC LIMIT {limit}"
                ),
                &[&actor, &before, &run],
            )
            .await?;
        let more = rows.len() > PAGE;
        rows.truncate(PAGE);
        let items: Vec<_> = rows
            .iter()
            .map(|row| OwnRun {
                run: row.get("run_id"),
                flow: row.get("trigger_id"),
                version: row.get("version"),
                state: row.get("state"),
                stopping: row.get("stopping"),
                outcome: row.get("outcome"),
                output: None,
                admitted_at: row.get("admitted_at"),
                status_link: format!("/v1/runs/{}", row.get::<_, Uuid>("run_id")),
            })
            .collect();
        let next_cursor = items
            .last()
            .filter(|_| more)
            .map(|last| continuation.encode(last.admitted_at, last.run))
            .transpose()?;
        Ok(OwnRuns { items, next_cursor })
    }

    /// Complete legacy response, including results only with separate permission.
    pub async fn lookup(&self, caller: &Principal, reference: &Reference) -> Result<Vec<Status>> {
        Ok(self
            .lookup_visible(caller, reference, false, None)
            .await?
            .items)
    }

    /// Return one page of status summaries. A continuation grants no access.
    pub async fn lookup_page(
        &self,
        caller: &Principal,
        reference: &Reference,
        cursor: Option<&str>,
    ) -> Result<LookupPage> {
        self.lookup_visible(caller, reference, true, cursor).await
    }

    async fn lookup_visible(
        &self,
        caller: &Principal,
        reference: &Reference,
        paged: bool,
        cursor: Option<&str>,
    ) -> Result<LookupPage> {
        let actor = self.pseudonym("principal", &caller.subject)?;
        self.before("lookup", &actor).await?;
        let all = caller.require(Permission::ReadAll).is_ok();
        if !all {
            caller.require(Permission::ReadOwn)?;
        }
        let reference = self.reference_key(reference)?;
        let continuation = Cursor {
            flow: self,
            class: "lookup-cursor-v1",
            scope: format!("{actor}/{all}/{reference}"),
        };
        let (after, run) = match cursor {
            Some(token) => {
                let (at, run) = continuation.decode(token)?;
                (Some(at), run)
            }
            None => (None, Uuid::nil()),
        };
        let mut client = self.db.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        let mut params: Vec<&(dyn ToSql + Sync)> = vec![&reference, &after, &run];
        if !all {
            params.push(&actor);
        }
        let rows = tx.query(&lookup_sql(all), &params).await?;
        let more = rows.first().is_some_and(|row| row.get("more"));
        if !paged && more {
            return Err(Error::PageRequired);
        }
        let mut items = rows
            .iter()
            .map(|row| Ok(disclose(self.guided(row, status(row))?, caller)))
            .collect::<Result<Vec<_>>>()?;
        if !paged && !items.is_empty() && caller.require(Permission::ReadResult).is_ok() {
            let ids: Vec<_> = items.iter().map(|s| s.run).collect();
            // PostgreSQL prints a space after commas and colons in jsonb.
            // Removing these pairs even inside strings gives a lower bound,
            // never a reason to reject a compact result that actually fits.
            // No more than twice that many bytes can cross the connection.
            let minimum: i64 = tx
                .query_one(
                    "SELECT coalesce(sum(
                        octet_length(replace(replace(output::text, ', ', ','), ': ', ':'))
                        + octet_length(',\"output\":')),0)
                     FROM flow_runs WHERE run_id=ANY($1) AND output IS NOT NULL",
                    &[&ids],
                )
                .await?
                .get(0);
            let remaining = MAX_JSON_BYTES.saturating_sub(serde_json::to_vec(&items)?.len());
            if minimum > remaining as i64 {
                return Err(Error::PageRequired);
            }
            if minimum > 0 {
                let outputs = tx
                    .query(
                        "SELECT output FROM flow_runs WHERE run_id=ANY($1) ORDER BY admitted_at,run_id",
                        &[&ids],
                    )
                    .await?;
                for (item, row) in items.iter_mut().zip(outputs) {
                    item.output = row.get("output");
                }
            }
        }
        tx.commit().await?;
        let mut page = LookupPage {
            items,
            next_cursor: None,
        };
        if !paged {
            if serde_json::to_vec(&page.items)?.len() > MAX_JSON_BYTES {
                return Err(Error::PageRequired);
            }
            return Ok(page);
        }
        let mut has_next = more;
        loop {
            if has_next {
                let last = page.items.last().ok_or(Error::Unavailable)?;
                page.next_cursor = Some(continuation.encode(last.admitted_at, last.run)?);
            }
            if serde_json::to_vec(&page)?.len() <= MAX_JSON_BYTES {
                return Ok(page);
            }
            page.items.pop();
            has_next = true;
        }
    }
}

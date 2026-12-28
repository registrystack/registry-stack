// SPDX-License-Identifier: Apache-2.0
//! The activation lock protects both the active package and the installed
//! targets. There is no dependency on worker start order.

use crate::{Error, InstalledPlan, Package, Result};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::Transaction;
use uuid::Uuid;

pub(crate) async fn reserve(
    tx: &Transaction<'_>,
    id: Uuid,
    plan: &InstalledPlan,
    closed: bool,
) -> Result<()> {
    claims(tx, id, plan, closed, true).await
}

async fn claims(
    tx: &Transaction<'_>,
    id: Uuid,
    plan: &InstalledPlan,
    closed: bool,
    events: bool,
) -> Result<()> {
    let mut scopes = BTreeMap::<&str, BTreeSet<String>>::new();
    if events {
        let mut unique = BTreeSet::new();
        for (trigger, source, event) in plan.subscriptions()? {
            if !unique.insert((source, event)) {
                return Err(Error::Conflict);
            }
            let known = scopes.entry(trigger).or_default();
            for row in tx.query("SELECT DISTINCT admission_scope FROM flow_event_scopes WHERE source=$1 AND event_name=$2",&[&source,&event]).await? {
                known.insert(row.get(0));
            }
            if known.len() > 1 {
                return Err(Error::Conflict);
            }
        }
    }
    for claim in plan.exclusive_targets() {
        let known = scopes.entry(&claim.trigger).or_default();
        for row in tx
            .query(
                "SELECT DISTINCT admission_scope FROM flow_exclusive_targets
             WHERE action=$1 AND (provider=$2 OR destination=$3)",
                &[&claim.action, &claim.provider, &claim.destination],
            )
            .await?
        {
            known.insert(row.get(0));
        }
        // Combining two historically independent subscribers requires
        // explicit reconciliation of their receipts before activation.
        if known.len() > 1 {
            return Err(Error::Conflict);
        }
    }
    if events {
        for (trigger, source, event) in plan.subscriptions()? {
            let scope = scopes[trigger].first().map_or(trigger, String::as_str);
            tx.execute(
                "INSERT INTO flow_event_scopes VALUES ($1,$2,$3,$4,$5)",
                &[&id, &trigger, &source, &event, &scope],
            )
            .await?;
        }
    }
    for claim in plan.exclusive_targets() {
        let scope = scopes[claim.trigger.as_str()]
            .first()
            .unwrap_or(&claim.trigger);
        if tx.execute(
            "INSERT INTO flow_exclusive_targets
             (activation_id,trigger_id,admission_scope,provider,action,destination,business_key,released_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,CASE WHEN $8 THEN clock_timestamp() END)
             ON CONFLICT DO NOTHING",
            &[&id,&claim.trigger,scope,&claim.provider,&claim.action,&claim.destination,&claim.business_key,&closed]
        ).await? != 1 {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

pub(crate) async fn backfill(tx: &Transaction<'_>) -> Result<()> {
    backfill_scopes(tx, false).await
}

pub(crate) async fn backfill_events(tx: &Transaction<'_>) -> Result<()> {
    backfill_scopes(tx, true).await
}

async fn backfill_scopes(tx: &Transaction<'_>, events: bool) -> Result<()> {
    // Upgrade from the one-subscriber ledger without discarding prior
    // admission keys. Refuse missing or inconsistent deployment bytes.
    for row in tx
        .query(
            "SELECT p.*,a.package_digest FROM flow_packages p
         JOIN flow_activations a USING (activation_id) ORDER BY a.apply_order",
            &[],
        )
        .await?
    {
        let package = Package {
            institution: row.get("institution"),
            project: row.get("project"),
            version: row.get("version"),
            package_digest: row.get("package_digest"),
            bytes: row.get("package"),
            bindings: serde_json::from_value(row.get("bindings"))?,
        };
        if package.binding_revision()? != row.get::<_, String>("binding_revision") {
            return Err(Error::Incompatible);
        }
        let plan = InstalledPlan::restore(&package)?;
        let id: Uuid = row.get("activation_id");
        if events {
            // Preserve each previous subscriber exactly, even when two
            // historic subscribers would make a future rename ambiguous.
            for (trigger, source, event) in plan.subscriptions()? {
                tx.execute(
                    "INSERT INTO flow_event_scopes VALUES ($1,$2,$3,$4,
                   COALESCE((SELECT DISTINCT admission_scope FROM flow_exclusive_targets
                     WHERE activation_id=$1 AND trigger_id=$2),$2))",
                    &[&id, &trigger, &source, &event],
                )
                .await?;
            }
        } else {
            claims(tx, id, &plan, row.get("closed"), false).await?;
        }
    }
    Ok(())
}

/// Read the complete ownership set before serving any admission. A missing
/// claim cannot quietly reset a subscriber to its current process ID.
pub(crate) async fn read(
    db: &crate::Database,
    id: Uuid,
    package: &Package,
) -> Result<BTreeMap<String, String>> {
    let plan = InstalledPlan::restore(package)?;
    let expected = plan.exclusive_targets();
    let rows = db
        .client()
        .await?
        .query(
            "SELECT * FROM flow_exclusive_targets WHERE activation_id=$1 AND released_at IS NULL",
            &[&id],
        )
        .await?;
    if rows.len() != expected.len() {
        return Err(Error::Incompatible);
    }
    let mut scopes = BTreeMap::new();
    for row in rows {
        let claim = crate::ExclusiveTarget {
            trigger: row.get("trigger_id"),
            provider: row.get("provider"),
            action: row.get("action"),
            destination: row.get("destination"),
            business_key: row.get("business_key"),
        };
        let scope: String = row.get("admission_scope");
        if !expected.contains(&claim)
            || scope.is_empty()
            || scopes
                .insert(claim.trigger, scope.clone())
                .is_some_and(|old| old != scope)
        {
            return Err(Error::Incompatible);
        }
    }
    let subscriptions = plan.subscriptions()?;
    let events = db
        .client()
        .await?
        .query(
            "SELECT * FROM flow_event_scopes WHERE activation_id=$1",
            &[&id],
        )
        .await?;
    if events.len() != subscriptions.len() {
        return Err(Error::Incompatible);
    }
    for event in events {
        let trigger: &str = event.get("trigger_id");
        let scope: String = event.get("admission_scope");
        if !subscriptions.contains(&(trigger, event.get("source"), event.get("event_name")))
            || scope.is_empty()
            || scopes
                .insert(trigger.to_owned(), scope.clone())
                .is_some_and(|s| s != scope)
        {
            return Err(Error::Incompatible);
        }
    }
    Ok(scopes)
}

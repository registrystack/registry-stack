// SPDX-License-Identifier: Apache-2.0

//! A disposable TLS attachment can outlive its supervisor's filesystem.
//! The controller fences generations and looks up only the native run ID.
//! Keep the plan under the administrator's authority and use the same
//! ownership lock, name derivation and cleanup as local recovery.

use super::*;
use tokio_postgres::{types::ToSql, Row};

const CREATE: &str = "CREATE TABLE IF NOT EXISTS public.rstack_dev_recovery_v1 (
    slot text PRIMARY KEY, run_id text UNIQUE NOT NULL, inventory text NOT NULL
)";

// Never insert into or adopt from an existing relation supplied by another
// role. Check column grants as well as table grants, including default ACLs.
const PRIVATE_TABLE: &str = "SELECT EXISTS (
    SELECT FROM pg_catalog.pg_class c
     WHERE c.oid = 'public.rstack_dev_recovery_v1'::pg_catalog.regclass
       AND c.relkind = 'r' AND c.relpersistence = 'p'
       AND pg_catalog.pg_get_userbyid(c.relowner) = current_user
       AND NOT (c.relhastriggers OR c.relhasrules OR c.relrowsecurity)
       AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(c.relacl)
                        WHERE grantee <> c.relowner)
       AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute a,
                                   pg_catalog.aclexplode(a.attacl)
                        WHERE a.attrelid = c.oid AND grantee <> c.relowner)
)";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    identity: RecoveryIdentity,
    plan: Vec<RunDatabase>,
}

fn names(run_id: &str, plan: &[RunDatabase]) -> Result<Vec<String>> {
    let mut names = BTreeSet::new();
    for planned in plan {
        for name in run_object_names(run_id, planned)? {
            ensure!(names.insert(name), "the recovery plan repeats an object");
        }
    }
    Ok(names.into_iter().collect())
}

impl Database {
    fn require_fresh_attachment(&self, slot: &str) -> Result<()> {
        ensure!(
            validate_run_id(slot).is_ok(),
            "the recovery slot must be exactly 32 lowercase hexadecimal characters"
        );
        ensure!(
            self.endpoint.transport == DatabaseTransport::VerifiedTls
                && self.project_key.is_none()
                && self.recovery_slot.is_none()
                && self.acquisitions.is_empty(),
            "recorded recovery requires a fresh, disposable verified TLS attachment"
        );
        Ok(())
    }

    fn journal_row(
        &mut self,
        create: bool,
        statement: &str,
        params: &[&(dyn ToSql + Sync)],
        deadline: Instant,
    ) -> Result<Option<Row>> {
        let result = self.runtime.block_on(bounded_operation(
            "recovery journal",
            async {
                let tx = self.client.transaction().await?;
                if create {
                    tx.batch_execute(CREATE).await?;
                }
                if !tx.query_one(PRIVATE_TABLE, &[]).await?.get::<_, bool>(0) {
                    return Ok(None);
                }
                let row = tx.query_opt(statement, params).await?;
                tx.commit().await?;
                Ok(Some(row))
            },
            remaining_timeout(deadline, OPERATION_TIMEOUT)?,
        ));
        if result
            .as_ref()
            .is_err_and(OperationFailure::effect_is_unconfirmed)
        {
            self.retire_admin_session();
        }
        result
            .map_err(|error| anyhow!("{}", cleanup_error_detail(&error.into())))?
            .context("the PostgreSQL recovery table must be private to the administrator")
    }

    /// Under the run lock, reserve only names which do not already exist.
    /// A lost supervisor can have executed any prefix of the provisioning plan.
    pub(crate) fn record_recovery(&mut self, slot: &str, plan: &[RunDatabase]) -> Result<()> {
        self.require_fresh_attachment(slot)?;
        let objects = names(&self.run_id, plan)?;
        let inventory = serde_json::to_string(&Inventory {
            identity: self.recovery_identity.clone(),
            plan: plan.to_vec(),
        })?;
        ensure!(
            inventory.len() as u64 <= crate::MAXIMUM_CAPTURED_INPUT_BYTES,
            "the PostgreSQL recovery record exceeds the development plan size limit"
        );
        let run_id = self.run_id.clone();
        let deadline = Instant::now() + CLEANUP_ATTEMPT_TIMEOUT;
        self.ensure_admin_connection(deadline)?;
        self.journal_row(
            true,
            "INSERT INTO public.rstack_dev_recovery_v1 (slot, run_id, inventory)
             SELECT $1, $2, $3
             WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = ANY($4::text[]))
               AND NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname = ANY($4::text[]))
             ON CONFLICT DO NOTHING RETURNING run_id",
            &[&slot, &run_id, &inventory, &objects],
            deadline,
        )?
        .context("a recovery slot, run ID or planned PostgreSQL object is already in use")?;
        self.recovery_slot = Some(slot.to_owned());
        Ok(())
    }

    fn read_inventory(&mut self, slot: &str, deadline: Instant) -> Result<Inventory> {
        let run_id = self.run_id.clone();
        let row = self
            .journal_row(
                false,
                "SELECT inventory FROM ONLY public.rstack_dev_recovery_v1
              WHERE slot = $1 AND run_id = $2 AND pg_catalog.octet_length(inventory) <= $3::bigint",
                &[
                    &slot,
                    &run_id,
                    &(crate::MAXIMUM_CAPTURED_INPUT_BYTES as i64),
                ],
                deadline,
            )?
            .context("no matching PostgreSQL recovery record for this run and slot")?;
        let inventory: Inventory = serde_json::from_str(row.try_get(0)?)
            .map_err(|_may_quote_inventory| anyhow!("invalid PostgreSQL recovery record"))?;
        require_recovery_identity(&inventory.identity, &self.recovery_identity)?;
        names(&run_id, &inventory.plan)?;
        Ok(inventory)
    }

    /// Another holder can finish recovery while the first session is gone.
    /// Reacquiring the advisory lock alone does not restore the reservation.
    pub(super) fn check_reconnected_run(&mut self, deadline: Instant) -> Result<()> {
        if let Some(slot) = self.recovery_slot.clone() {
            self.read_inventory(&slot, deadline)?;
        }
        Ok(())
    }

    /// Require both the controller's slot and this session's locked run ID.
    /// Validate the entire stored plan before adopting even its first object.
    pub(crate) fn recover_recorded(&mut self, slot: &str) -> Result<Vec<String>> {
        self.require_fresh_attachment(slot)?;
        let deadline = Instant::now() + CLEANUP_ATTEMPT_TIMEOUT;
        self.ensure_admin_connection(deadline)?;
        let inventory = self.read_inventory(slot, deadline)?;
        for planned in &inventory.plan {
            self.adopt(planned)?;
        }
        self.recovery_slot = Some(slot.to_owned());
        let dropped = self.pending_names();
        self.cleanup_until(deadline)?;
        Ok(dropped)
    }

    /// Local directory removal can be interrupted after native cleanup.
    /// Only a caller holding that directory and its recorded cluster identity
    /// can confirm an already-completed release. Never adopt names on a retry.
    pub(crate) fn recover_local(
        &mut self,
        slot: &str,
        plan: &[RunDatabase],
    ) -> Result<Vec<String>> {
        self.require_fresh_attachment(slot)?;
        let deadline = Instant::now() + CLEANUP_ATTEMPT_TIMEOUT;
        self.ensure_admin_connection(deadline)?;
        let objects = names(&self.run_id, plan)?;
        let run_id = self.run_id.clone();
        let released = self.journal_row(
            // Local identity is durable before the first reservation.
            true,
            "SELECT 1 WHERE NOT EXISTS (SELECT FROM ONLY public.rstack_dev_recovery_v1
                                      WHERE slot = $1 OR run_id = $2)
               AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = ANY($3::text[]))
               AND NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname = ANY($3::text[]))",
            &[&slot, &run_id, &objects],
            deadline,
        )?;
        if released.is_some() {
            return Ok(Vec::new());
        }
        self.recover_recorded(slot)
    }

    pub(super) fn clear_recovery(&mut self, deadline: Instant) -> Result<()> {
        let Some(slot) = self.recovery_slot.clone() else {
            return Ok(());
        };
        let run_id = self.run_id.clone();
        self.ensure_admin_connection(deadline)?;
        self.journal_row(
            false,
            "DELETE FROM ONLY public.rstack_dev_recovery_v1
              WHERE slot = $1 AND run_id = $2 RETURNING run_id",
            &[&slot, &run_id],
            deadline,
        )?
        .context("cannot clear the matching PostgreSQL recovery record")?;
        self.recovery_slot = None;
        Ok(())
    }
}

/// Each invocation gets its own maintenance database and non-superuser
/// administrator from the disposable PostgreSQL test fixture.
#[cfg(all(test, feature = "postgres-test"))]
pub(super) fn exercise_recovery(url: &str, ca: &[u8], id: &str, slot: &str) {
    let connect = |id| Database::connect(url, Some(ca), id).unwrap();
    let plan = [
        RunDatabase {
            label: "p111111111111".to_owned(),
            spatial: false,
            access_profiles: Some(BTreeSet::from(["clerk".to_owned()])),
        },
        RunDatabase::without_policy_roles(SESSION_LABEL),
    ];
    let mut run = connect(id);
    assert!(run.record_recovery("invalid", &plan).is_err());
    run.set_project_key(Some(slot.to_owned()));
    assert!(run.record_recovery(slot, &plan).is_err());
    run.set_project_key(None);
    // A lost worker might have saved the local cluster identity but never
    // created the first reservation. Only local recovery can confirm this.
    assert!(run.recover_recorded(slot).is_err());
    assert!(run.recover_local(slot, &plan).unwrap().is_empty());
    let existing = Names::new(id, SESSION_LABEL).database;
    run.execute_admin(&format!("CREATE DATABASE {}", quote_identifier(&existing)))
        .unwrap();
    assert!(run.record_recovery(slot, &plan).is_err());
    run.execute_admin(&format!("DROP DATABASE {}", quote_identifier(&existing)))
        .unwrap();
    // A collision even on a derived policy role must refuse the entire
    // reservation, before a cleanup caller can adopt the unrelated object.
    let policy = run_object_names(id, &plan[0]).unwrap()[2].clone();
    run.execute_admin(&format!("CREATE ROLE {}", quote_identifier(&policy)))
        .unwrap();
    assert!(run.record_recovery(slot, &plan).is_err());
    run.execute_admin(&format!("DROP ROLE {}", quote_identifier(&policy)))
        .unwrap();
    run.record_recovery(slot, &plan).unwrap();
    let recorded_id = |db: &Database| {
        db.runtime
            .block_on(db.client.query_opt(
                "SELECT run_id FROM public.rstack_dev_recovery_v1 WHERE slot = $1",
                &[&slot],
            ))
            .unwrap()
            .map(|row| row.get::<_, String>(0))
    };
    assert_eq!(recorded_id(&run).as_deref(), Some(id));
    let mut wrong_run = connect(slot);
    assert!(wrong_run.record_recovery(slot, &plan).is_err());
    assert!(wrong_run.recover_recorded(slot).is_err());
    run.provision_breg(
        &plan[0].label,
        false,
        plan[0].access_profiles.as_ref().unwrap(),
    )
    .unwrap();
    // Lose the supervisor after provisioning only the first database.
    drop(run);
    let mut recovery = connect(id);
    assert!(recovery.recover_recorded(id).is_err());
    recovery.recovery_identity.system_identifier ^= 1;
    let mismatch = recovery.recover_recorded(slot).unwrap_err();
    assert!(mismatch
        .to_string()
        .contains("different PostgreSQL cluster"));
    recovery.recovery_identity.system_identifier ^= 1;
    recovery
        .execute_admin("GRANT SELECT(slot) ON public.rstack_dev_recovery_v1 TO PUBLIC")
        .unwrap();
    assert!(recovery.recover_recorded(slot).is_err());
    recovery
        .execute_admin("REVOKE SELECT(slot) ON public.rstack_dev_recovery_v1 FROM PUBLIC")
        .unwrap();
    assert!(recovery.pending_names().is_empty());
    // Hold an actual dependency on a generated role to make one DROP fail.
    recovery
        .execute_admin(&format!(
            "CREATE TABLE canary (id int); GRANT SELECT ON canary TO {}",
            quote_identifier(&policy)
        ))
        .unwrap();
    assert!(recovery.recover_recorded(slot).is_err());
    assert_eq!(recorded_id(&recovery).as_deref(), Some(id));
    assert_eq!(recovery.pending_names(), std::slice::from_ref(&policy));
    recovery.execute_admin("DROP TABLE canary").unwrap();
    drop(recovery);
    let mut retry = connect(id);
    let dropped = retry.recover_recorded(slot).unwrap();
    assert!(dropped.contains(&policy));
    assert!(recorded_id(&retry).is_none());
    assert!(retry
        .runtime
        .block_on(retry.client.query_opt(
            "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1",
            &[&policy]
        ))
        .unwrap()
        .is_none());
    assert!(retry.recover_recorded(slot).is_err());
    // A local cleanup retry after the row was cleared has the original
    // run directory. It must never adopt any recreated object by name.
    assert!(retry.recover_local(slot, &plan).unwrap().is_empty());
    retry
        .execute_admin(&format!("CREATE ROLE {}", quote_identifier(&policy)))
        .unwrap();
    assert!(retry.recover_local(slot, &plan).is_err());
    retry
        .execute_admin(&format!("DROP ROLE {}", quote_identifier(&policy)))
        .unwrap();
    // Normal stop must clear the same row after it drops its acquisitions.
    retry.record_recovery(slot, &plan[1..]).unwrap();
    retry.retire_admin_session();
    retry.provision(SESSION_LABEL, false, false).unwrap();
    retry.cleanup().unwrap();
    assert!(recorded_id(&retry).is_none());

    // A second supervisor can finish recovery while the first loses its
    // session. Reacquiring the lock must not revive a finished generation.
    retry.record_recovery(slot, &plan[1..]).unwrap();
    retry.retire_admin_session();
    // Drive the current-thread runtime until it releases the session lock.
    let _ = retry.runtime.block_on(&mut retry._connection_task);
    connect(id).recover_recorded(slot).unwrap();
    assert!(retry
        .ensure_admin_connection(Instant::now() + OPERATION_TIMEOUT)
        .is_err());
    assert!(retry.provision(SESSION_LABEL, false, false).is_err());
    assert!(retry.pending_names().is_empty());
}

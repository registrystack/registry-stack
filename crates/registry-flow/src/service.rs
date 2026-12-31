// SPDX-License-Identifier: Apache-2.0

use crate::{
    db::{audit, intent},
    engine::{OFTEN, RESTARTS},
    model::{digest, identity},
    worker::execution::{returns, RETURN_UNPROVEN},
    *,
};
use chrono::{DateTime, Utc};
use registry_platform_audit::{AuditEntry, AuditKeyHasher, AuditWriter};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{atomic::AtomicU64, Arc, Mutex},
    time::Instant,
};
use tokio_postgres::Row;
use uuid::Uuid;

pub(crate) mod lookup;

const SCHEMA: &str = "registry.flow.audit/v1";

/// The next action for a correction that only the office can explain.
const ASK_OFFICE: &str = "contact-casework";

#[derive(Clone)]
pub struct Flow {
    pub(crate) db: Database,
    pub(crate) plans: Arc<HashMap<Uuid, Arc<dyn Plan>>>,
    pub(crate) owner: Arc<dyn Owner>,
    pub(crate) connections: Arc<worker::Connections>,
    pub(crate) active: Uuid,
    /// Checks that started later than the permitted delay.
    pub(crate) late: Arc<AtomicU64>,
    /// The last completed recovery sweep. Before the first one, the time is
    /// that of the start.
    pub(crate) swept: Arc<Mutex<(Instant, engine::Sweep)>>,
    scopes: BTreeMap<String, String>,
    journal: AuditWriter,
    hasher: AuditKeyHasher,
}

/// One already authorized projection under a locked active package.
/// A calendar start has a database observation time and no caller or hook.
pub(crate) struct AuthorizedStart<'a> {
    pub trigger: &'a str,
    pub scoped: &'a str,
    pub request: &'a str,
    pub actor: &'a str,
    pub role: &'a str,
    pub input: &'a Value,
    pub reference: Option<&'a Reference>,
    pub producer: Option<admission::Producer>,
    /// Keyed reference of the proven person, for the audit trail.
    pub person: Option<&'a str>,
    /// Why a named person is not kept, for the audit trail.
    pub passed_over: Option<&'static str>,
    pub admitted_at: Option<DateTime<Utc>>,
}

impl Flow {
    /// All loaded projects have been checked from the approved artifacts.
    /// Keeping old packages loaded allows in-flight work to retain its plan.
    pub async fn open(
        db: Database,
        database_id: &str,
        current: Arc<dyn Plan>,
        prior: Vec<Arc<dyn Plan>>,
        owner: Arc<dyn Owner>,
        journal: AuditWriter,
        hasher: AuditKeyHasher,
    ) -> Result<Self> {
        if !engine::supported(ENGINE_VERSION, current.interpreter_version()) {
            return Err(Error::Incompatible);
        }
        db.refuse_retired_history().await?;
        let active = db.verify(current.package(), database_id).await?;
        let scopes = ownership::read(&db, active, current.package()).await?;
        let mut client = db.client().await?;
        let tx = client.transaction().await?;
        let plans = db::upgrade::startup(&tx, active, current, &prior).await?;
        tx.commit().await?;
        let connections = worker::Connections::new(
            plans
                .values()
                .flat_map(|plan| plan.package().bindings.keys().map(String::as_str)),
        );
        Ok(Self {
            db,
            plans: Arc::new(plans),
            owner,
            connections: Arc::new(connections),
            active,
            late: Arc::default(),
            swept: Arc::new(Mutex::new((Instant::now(), engine::Sweep::default()))),
            scopes,
            journal,
            hasher,
        })
    }

    pub fn package(&self) -> &Package {
        self.plans[&self.active].package()
    }

    /// The HTTP readiness probe observes the worker's own authority and
    /// active package without admitting work or contacting an owner.
    pub(crate) async fn ready(&self) -> Result<()> {
        if !self.journal.ready().await {
            return Err(Error::Unavailable);
        }
        let client = self.db.protected_session().await?;
        client
            .query_one(
                "SELECT 1 FROM flow_packages JOIN flow_activations USING (activation_id)
                 WHERE activation_id=$1 AND NOT closed AND package_digest=$2
                   AND NOT current_setting('transaction_read_only')::boolean",
                &[&self.active, &self.package().package_digest],
            )
            .await?;
        Ok(())
    }

    pub(crate) fn interpreter_version(&self) -> &'static str {
        self.plans[&self.active].interpreter_version()
    }

    pub(crate) fn pseudonym(&self, class: &str, value: &str) -> Result<String> {
        let active = self.plans[&self.active].package();
        self.hasher
            .audit_reference_hash(
                class,
                &format!("{}/{}", active.institution, active.project),
                value,
            )
            .map_err(|_invalid_pseudonym_input| Error::Invalid)
    }

    pub(crate) async fn before(&self, action: &str, actor: &str) -> Result<()> {
        self.journal
            .append(AuditEntry::request(
                SCHEMA,
                Uuid::new_v4().to_string(),
                json!({"action":action,"principal":actor}),
            ))
            .await
            .map_err(Error::audit_unavailable)
    }

    /// The post-commit exporter can be replayed independently of product I/O.
    /// Event IDs let downstream storage deduplicate an uncertain writer ack.
    pub async fn export_audit(&self) -> Result<usize> {
        let client = self.db.client().await?;
        let pending = client
            .query(
                "SELECT * FROM flow_audit_intents WHERE exported_at IS NULL
            ORDER BY recorded_at LIMIT 100",
                &[],
            )
            .await?;
        for row in &pending {
            let id: Uuid = row.get("event_id");
            let run: Uuid = row.get("run_id");
            self.journal.append(AuditEntry::response(SCHEMA,id.to_string(),json!({
                "action":row.get::<_,String>("action"), "actor":row.get::<_,String>("actor_key"),
                "run":self.pseudonym("run",&run.to_string())?, "detail":row.get::<_,Value>("detail")
            }))).await.map_err(Error::audit_unavailable)?;
            client
                .execute(
                    "UPDATE flow_audit_intents SET exported_at=clock_timestamp()
                WHERE event_id=$1 AND exported_at IS NULL",
                    &[&id],
                )
                .await?;
        }
        Ok(pending.len())
    }

    pub async fn admit(
        &self,
        caller: &Principal,
        trigger: &str,
        key: &str,
        input: Value,
        reference: Option<&Reference>,
    ) -> Result<Admission> {
        let evidence = admission::Evidence::none();
        self.admit_projected(caller, trigger, key, input, reference, evidence)
            .await
    }

    /// Which declared field of a refused start is at fault. Only a caller who
    /// may start this process learns the name.
    pub(crate) fn refused_input_field(
        &self,
        caller: &Principal,
        page_roles: Option<&[String]>,
        trigger: &str,
        input: &Value,
    ) -> Option<String> {
        let current = &self.plans[&self.active];
        caller.require(Permission::Start).ok()?;
        self.admits(caller, page_roles, trigger).ok()?;
        current.refused_input_field(trigger, input)
    }

    /// Whether this caller may start the flow: a person on a page by the roles
    /// that Session proved, and everybody else by the role of the principal.
    fn admits(
        &self,
        caller: &Principal,
        page_roles: Option<&[String]>,
        trigger: &str,
    ) -> Result<()> {
        let current = &self.plans[&self.active];
        let Some(held) = page_roles else {
            return current.authorize(trigger, &caller.role);
        };
        match &current.page(trigger).ok_or(Error::Denied)?.roles {
            Some(named) if !named.iter().any(|r| held.iter().any(|h| h == r.as_str())) => {
                Err(Error::RoleRequired)
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn admit_projected(
        &self,
        caller: &Principal,
        trigger: &str,
        key: &str,
        input: Value,
        reference: Option<&Reference>,
        evidence: admission::Evidence,
    ) -> Result<Admission> {
        let admission::Evidence {
            producer,
            applicant,
            page,
        } = evidence;
        let page_roles = page.as_ref().map(|page| page.roles.as_slice());
        caller.require(Permission::Start)?;
        if key.is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
            return Err(Error::Malformed);
        }
        let actor = self.pseudonym("principal", &caller.subject)?;
        self.before("admit", &actor).await?;
        let current = &self.plans[&self.active];
        let p = current.package();
        let stable = self.scopes.get(trigger).map_or(trigger, String::as_str);
        let scoped = identity(
            b"flow-admission-v1",
            &[&p.institution, &p.project, stable, &actor, key],
        );
        let person = match &producer {
            Some(admission::Producer::Machine {
                person: Some(person),
                ..
            }) => Some(self.pseudonym("person", &digest(&serde_json::to_value(person)?)?)?),
            _ => None,
        };
        // The person belongs to the request. The keyed reference stays when
        // the content is erased, so another person cannot take over this key.
        let request = match (&producer, &person) {
            (Some(admission::Producer::Hook { event }), _) => event.digest.clone(),
            (_, Some(person)) => digest(&json!({"input":input,"person":person}))?,
            _ => digest(&input)?,
        };
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&scoped],
        )
        .await?;
        let prior = tx
            .query_opt(
                "SELECT r.run_id,r.admission_receipt,r.request_digest,p.version
            FROM flow_runs r JOIN flow_packages p USING (activation_id) WHERE r.admission_key=$1",
                &[&scoped],
            )
            .await?;
        if let Some(row) = prior {
            // Validate current permission before revealing even an old receipt.
            self.admits(caller, page_roles, trigger)?;
            if row.get::<_, String>("request_digest") != request {
                return Err(Error::Conflict);
            }
            return Ok(admission(row.get(0), row.get(1), row.get(3)));
        }
        self.admits(caller, page_roles, trigger)?;
        if current.needs_person(trigger) {
            applicant.require()?;
        }
        if page.is_some() {
            current.validate_input(trigger, &input)?;
        } else {
            current.validate_admission(trigger, &caller.role, &input)?;
        }
        if tx
            .query_opt(
                "SELECT 1 FROM flow_packages WHERE activation_id=$1 AND NOT closed
            AND binding_revision=$2 FOR SHARE",
                &[&self.active, &p.binding_revision()?],
            )
            .await?
            .is_none()
        {
            return Err(Error::Conflict);
        }
        if let (Some(admission::Producer::Hook { event }), Some(compiled)) =
            (&producer, current.execution())
        {
            if event.event_type == "proposal.submitted" {
                use crate::worker::execution::proposal::{self, Correlation};
                let process = &compiled.processes[trigger];
                let (alias, _) = process.steps[&process.start]
                    .reference
                    .split_once('.')
                    .ok_or(Error::Incompatible)?;
                let provider = &compiled.contracts[alias];
                let mut purposes = provider
                    .operations
                    .values()
                    .flatten()
                    .filter(|op| {
                        proposal::selected(op)
                            && op.settings.get("action") == event.action_id.as_ref()
                    })
                    .map(|op| op.purpose.as_str());
                if let Some(purpose) = purposes.next() {
                    if purposes.any(|p| p != purpose) {
                        return Err(Error::Incompatible);
                    }
                    match proposal::correlate(&tx, p, event, &provider.provider, purpose, &scoped)
                        .await?
                    {
                        Correlation::None => {}
                        Correlation::Pending => {
                            tx.commit().await?;
                            return Err(Error::Unavailable);
                        }
                        Correlation::Proven(accepted) => {
                            tx.commit().await?;
                            return Ok(accepted);
                        }
                    }
                }
            }
        }
        let context = match (&page, &applicant) {
            (Some(page), _) => Some(&page.context),
            (None, admission::Applicant::Proven { context, .. }) => Some(context),
            _ => None,
        };
        if let Some(context) = context {
            // A concurrent start waits here. It goes on only when this one
            // does not commit.
            if tx
                .execute(
                    "INSERT INTO flow_used_contexts(trust_domain,context_id,expires_at)
                     VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
                    &[&context.trust_domain, &context.id, &context.expires_at],
                )
                .await?
                == 0
            {
                return Err(Error::ContextUsed);
            }
        }
        let accepted = self
            .insert_run(
                &tx,
                AuthorizedStart {
                    trigger,
                    scoped: &scoped,
                    request: &request,
                    actor: &actor,
                    role: &caller.role,
                    input: &input,
                    reference,
                    producer,
                    person: person.as_deref(),
                    passed_over: applicant.passed_over(),
                    admitted_at: None,
                },
            )
            .await?;
        tx.commit().await?;
        Ok(accepted)
    }

    pub(crate) async fn insert_run(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        start: AuthorizedStart<'_>,
    ) -> Result<Admission> {
        let AuthorizedStart {
            trigger,
            scoped,
            request,
            actor,
            role,
            input,
            reference,
            producer,
            person,
            passed_over,
            admitted_at,
        } = start;
        let current = &self.plans[&self.active];
        let p = current.package();
        if let Some(origin) = &producer {
            origin.protect(input, &mut json!({}), current.uses_legacy_document_start())?;
        }
        let producer = producer.map(serde_json::to_value).transpose()?;
        let input_digest = admission::protected_digest(input, producer.as_ref())?;
        let reference = reference.map(|r| self.reference_key(r)).transpose()?;
        let run = Uuid::new_v4();
        let receipt = Uuid::new_v4();
        tx.execute("INSERT INTO flow_runs (run_id,admission_key,request_digest,admission_receipt,
            activation_id,trigger_id,source_key,reference_key,input,engine_version,interpreter_version,input_digest,producer,admitted_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,coalesce($14::timestamptz,clock_timestamp()))",
            &[&run,&scoped,&request,&receipt,&self.active,&trigger,&actor,&reference,input,&ENGINE_VERSION,
              &current.interpreter_version(),&input_digest,&producer,&admitted_at]).await?;
        if let Some(compiled) = current.execution() {
            worker::execution::admit(tx, run, compiled, trigger, input).await?;
        }
        intent(tx, run, "start:1").await?;
        let mut detail = json!({"version":p.version,"role":role});
        if let Some(person) = person {
            detail["person"] = person.into();
        }
        if let Some(reason) = passed_over {
            detail["personNotKept"] = reason.into();
        }
        audit(tx, run, "admitted", actor, detail).await?;
        Ok(admission(run, receipt, p.version.clone()))
    }

    fn reference_key(&self, r: &Reference) -> Result<String> {
        if [&r.source, &r.object_type, &r.reference]
            .iter()
            .any(|s| s.is_empty() || s.len() > 256)
        {
            return Err(Error::Invalid);
        }
        self.pseudonym("reference", &digest(&serde_json::to_value(r)?)?)
    }

    fn visible(&self, caller: &Principal, actor: &str, row: &Row) -> Result<()> {
        if caller.require(Permission::ReadAll).is_ok()
            || (caller.require(Permission::ReadOwn).is_ok()
                && row.get::<_, String>("source_key") == actor)
        {
            Ok(())
        } else {
            Err(Error::Missing)
        }
    }

    pub async fn status(&self, caller: &Principal, run: Uuid) -> Result<Status> {
        let actor = self.pseudonym("principal", &caller.subject)?;
        self.before("status", &actor).await?;
        let inspect = caller.require(Permission::ReadAll).is_ok();
        let row = self
            .db
            .client()
            .await?
            .query_opt(&format!("{} WHERE r.run_id=$1", select(inspect)), &[&run])
            .await?
            .ok_or(Error::Missing)?;
        self.visible(caller, &actor, &row)?;
        let mut result = self.guided(&row, visible_status(&row, caller))?;
        if inspect && row.get::<_, &str>("interpreter_version") == INTERPRETER_VERSION_V2 {
            result.occurrences = Some(self.occurrences(&row, caller)?);
        }
        Ok(result)
    }

    fn occurrences(&self, row: &Row, caller: &Principal) -> Result<OccurrenceSummary> {
        let run: Uuid = row.get("run_id");
        let installed = self.plans.get(&row.get::<_, Uuid>("activation_id"));
        let plan = installed.and_then(|p| p.execution());
        let package = installed.map(|p| p.package());
        let effects: Vec<EffectView> = serde_json::from_value(row.get("effects"))?;
        let mut summary = OccurrenceSummary::default();
        for effect in effects {
            // Return a name only from this activation's checked definition.
            // After erasure, the correlation and disposition remain available.
            let checked = effect.checked(plan);
            let step = checked.map(|step| step.id.clone());
            let correlation =
                self.pseudonym("occurrence-status-v1", &format!("{run}/{}", effect.key))?;
            let connection = step
                .as_ref()
                .and(effect.operation.as_ref())
                .and_then(|operation| operation.split_once('.'));
            if let (Some(since), Some((connection, _))) = (effect.unanswered, connection) {
                let since = chrono::DateTime::from_timestamp(since, 0).ok_or(Error::Invalid)?;
                let first = summary.unanswered.entry(connection.into()).or_insert(since);
                *first = since.min(*first);
            }
            let operation = checked.and_then(|step| plan?.operation(step));
            let activity = operation.map(|op| op.activity);
            let stores = activity == Some(registry_flow_core::Activity::StoreDocument);
            let gives_access = activity == Some(registry_flow_core::Activity::GrantDocumentAccess);
            let send_again = connection.and_then(|(connection, _)| {
                let binding = package?.bindings.get(effect.operation.as_ref()?)?;
                Some(SendAgain {
                    risk: effect.risk(row, operation?, binding.receipt_seconds)?,
                    connection: connection.into(),
                    first_sent_at: effect.first,
                })
            });
            let next_action = effect.next_action(
                row,
                caller.require(Permission::Reconcile).is_ok(),
                operation,
            );
            let entry = OccurrenceStatus {
                step,
                round: checked.and_then(|_| effect.round(plan?, row.get("trigger_id"))),
                state: effect.state,
                disposition: effect.disposition,
                action_from: effect.action_from(next_action, operation),
                next_action,
                limit: effect.limit(row),
                document: effect.document.filter(|_| stores),
                access: effect.access.filter(|_| gives_access),
                cutoff: effect.disposition.is_none().then_some(effect.cutoff),
                send_again,
            };
            *summary.by_state.entry(entry.state).or_default() += 1;
            if let Some(disposition) = entry.disposition {
                *summary.by_disposition.entry(disposition).or_default() += 1;
            }
            if summary.details.insert(correlation, entry).is_some() {
                return Err(Error::Conflict);
            }
        }
        Ok(summary)
    }

    /// Name the command that brings a held run on, and from when it does.
    fn guided(&self, row: &Row, mut result: Status) -> Result<Status> {
        let office = result.next_action.as_deref() == Some(ASK_OFFICE);
        if !office && result.next_action.as_deref() != Some("operator-reconcile")
            || row.get::<_, &str>("interpreter_version") != INTERPRETER_VERSION_V2
            || row.get::<_, bool>("interrupted")
        {
            return Ok(result);
        }
        let plan = self
            .plans
            .get(&row.get::<_, Uuid>("activation_id"))
            .and_then(|p| p.execution());
        let effects: Vec<EffectView> = serde_json::from_value(row.get("effects"))?;
        let mut from = None;
        let mut cancel = result
            .reason
            .as_deref()
            .is_some_and(worker::execution::damage);
        for effect in &effects {
            let operation = effect.checked(plan).and_then(|step| plan?.operation(step));
            match effect.next_action(row, true, operation) {
                Some(OccurrenceAction::Reconcile) => {
                    result.next_action = Some("operator-reconcile".into());
                    return Ok(result);
                }
                Some(action @ OccurrenceAction::CloseUnverified) => {
                    let at = effect.action_from(Some(action), operation);
                    from = Some(from.map_or(at, |earlier: Option<_>| earlier.min(at)));
                }
                Some(OccurrenceAction::Cancel) => cancel = true,
                _ => {}
            }
        }
        if let Some(from) = from {
            result.next_action = Some("operator-close-unverified".into());
            result.action_from = from;
        } else if cancel && !office {
            // Only the office knows more about a correction without a proof.
            result.next_action = Some("operator-cancel".into());
        }
        Ok(result)
    }

    /// A verified completion hint grants no authority. The next activity
    /// reads the bound result through the product client.
    pub async fn wake(&self, caller: &Principal, run: Uuid, event_id: &str) -> Result<()> {
        caller.require(Permission::Wake)?;
        let actor = self.pseudonym("principal", &caller.subject)?;
        self.before("wake", &actor).await?;
        let key = identity(b"flow-wake-v1", &[&actor, event_id]);
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT generation,ended_at IS NULL FROM flow_runs WHERE run_id=$1 FOR UPDATE",
                &[&run],
            )
            .await?
            .ok_or(Error::Missing)?;
        if row.get::<_, bool>(1)
            && tx
                .execute(
                    "INSERT INTO flow_signals VALUES ($1,$2) ON CONFLICT DO NOTHING",
                    &[&run, &key],
                )
                .await?
                == 1
        {
            // The verified hint advances an eligible lookup only. The run
            // lock and signal identity make duplicate hints inert. Never
            // shorten a retry, reset a cutoff or bypass an operator hold.
            worker::advance_checks(&tx, run).await?;
            // A check that runs now can have read the state before the hint.
            // Record an appointment, so that its successor asks once more.
            tx.execute(
                "UPDATE flow_runs SET check_expected_at=clock_timestamp(),wait_revision=NULL
                WHERE run_id=$1 AND EXISTS(SELECT 1 FROM flow_effects WHERE run_id=$1
                  AND occurrence_id IS NOT NULL AND disposition IS NULL
                  AND leased_until IS NOT NULL)",
                &[&run],
            )
            .await?;
            intent(
                &tx,
                run,
                &format!("wake:{}:{}", row.get::<_, i64>(0), Uuid::new_v4()),
            )
            .await?;
            audit(&tx, run, "wake", &actor, json!({})).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The run lock serializes this decision with both dispatch and a late owner reply.
    /// Preserve the original reservation and never feed a report to the evaluator.
    async fn record_exception(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        row: &Row,
        caller: &Principal,
        report: &OfficerReport,
    ) -> Result<()> {
        use registry_flow_core::{Activity, Method, Protection, Settlement};
        let run: Uuid = row.get("run_id");
        let plan = self
            .plans
            .get(&row.get::<_, Uuid>("activation_id"))
            .ok_or(Error::Incompatible)?;
        for effect in tx
            .query(
                "SELECT e.*,(EXISTS (SELECT 1 FROM flow_effect_conflicts c
                    WHERE c.run_id=e.run_id AND c.step=e.step)
                    AND e.disposition IS DISTINCT FROM 'unverified'
                    OR e.disposition IS NULL AND coalesce(e.reason='evidence-conflict',false)) AS contradicted
                 FROM flow_effects e WHERE run_id=$1 AND occurrence_id IS NOT NULL
                 AND first_handed_at IS NOT NULL FOR UPDATE",
                &[&run],
            )
            .await?
        {
            let key: &str = effect.get("step");
            if self.pseudonym("occurrence-status-v1", &format!("{run}/{key}"))?
                != report.occurrence.as_str()
            {
                continue;
            }
            let open = effect.get::<_, Option<&str>>("disposition").is_none();
            let contradicted = effect.get::<_, bool>("contradicted");
            // The identity of the step is enough to end it. A damaged request
            // can neither be repeated nor closed at its owner.
            let request = worker::execution::checked_request(&effect, run).ok();
            let op = request.as_ref().and_then(|r| r.selected(plan.as_ref()));
            let stopping = row.get::<_, Option<&str>>("stopping").is_some();
            let damaged = row.get::<_, &str>("state") == "blocked"
                && row
                    .get::<_, Option<&str>>("reason")
                    .is_some_and(worker::execution::damage);
            let closed = effect
                .get::<_, Option<&str>>("reason")
                .is_some_and(|r| r.starts_with("settling"));
            let unclosable = op.is_some_and(|op| {
                op.recovery.settlement != Some(Settlement::Manual) && !worker::execution::closes(op)
            });
            if contradicted || open && stopping && (closed || damaged || unclosable) {
                if effect.get::<_, &str>("kind") == "read" && !contradicted {
                    return Err(Error::Conflict);
                }
                if let Some(role) = request
                    .as_ref()
                    .and_then(|r| self.owner.reconciliation_role(r))
                {
                    if role != caller.role {
                        return Err(Error::Denied);
                    }
                }
                let recovery = op.map_or(0, |op| i64::from(op.recovery.window_seconds.get()));
                return self
                    .end_unverified(tx, row, key, report, recovery, damaged)
                    .await;
            }
            let (Some(request), Some(op)) = (request, op) else {
                return Err(Error::Conflict);
            };
            if !open
                || effect.get::<_, &str>("kind") != "other"
                || !matches!(effect.get::<_, &str>("phase"), "unknown" | "reserved")
                || effect.get::<_, i16>("attempts") != 1
                || effect.get::<_, Option<Value>>("acceptance").is_some()
                || effect.get::<_, Option<Value>>("evidence").is_some()
            {
                continue;
            }
            if !matches!(op.activity, Activity::HttpRequest | Activity::CallExternal)
                || op.recovery.method != Method::Reconcile
                || op.recovery.protection != Protection::None
                || op.recovery.settlement != Some(Settlement::Manual)
                || op.recovery.maximum_attempts.get() != 1
                || request.binding_revision != plan.package().binding_revision()?
                || self.owner.reconciliation_role(&request) != Some(caller.role.as_str())
            {
                return Err(Error::Denied);
            }
            let n = tx
                .execute(
                    "UPDATE flow_effects e SET phase='closed',disposition='unverified',
                evidence=$3,reason=NULL,next_check=NULL,leased_until=NULL,lease_epoch=lease_epoch+1,
                settled_revision=(SELECT revision+1 FROM flow_runs WHERE run_id=$1)
                WHERE run_id=$1 AND step=$2 AND recovery_until <= clock_timestamp()
                AND (leased_until IS NULL OR leased_until <= clock_timestamp())
                AND NOT EXISTS (SELECT 1 FROM flow_effect_conflicts c
                                WHERE c.run_id=e.run_id AND c.step=e.step)",
                    &[&run, &key, &serde_json::to_value(report)?],
                )
                .await?;
            if n == 1 {
                return Ok(());
            }
        }
        Err(Error::Conflict)
    }

    /// End a step after its owner could not settle it, or after its answers
    /// contradicted each other. The business key stays used, and everything
    /// that is known stays beside the report.
    async fn end_unverified(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        row: &Row,
        key: &str,
        report: &OfficerReport,
        recovery_seconds: i64,
        damaged: bool,
    ) -> Result<()> {
        let run: Uuid = row.get("run_id");
        // A request that may still be on its way must not take effect in a run
        // that has ended.
        let ended = tx
            .execute(
                "UPDATE flow_effects SET phase='closed',disposition='unverified',
                evidence=jsonb_build_object('report',$3::jsonb,'disposition',disposition,'evidence',evidence),
                reason=NULL,next_check=NULL,leased_until=NULL,lease_epoch=lease_epoch+1,
                settled_revision=(SELECT revision+1 FROM flow_runs WHERE run_id=$1)
                WHERE run_id=$1 AND step=$2
                AND (leased_until IS NULL OR leased_until<=clock_timestamp())
                AND (disposition IS NOT NULL OR least(recovery_until,
                    first_handed_at+$4::bigint*interval '1 second')<=clock_timestamp())",
                &[&run, &key, &serde_json::to_value(report)?, &recovery_seconds],
            )
            .await?;
        if ended != 1 {
            return Err(Error::Conflict);
        }
        let readable = worker::execution::release(tx, run, key).await?;
        if damaged || !readable {
            // The next turn of the run would stop at the damage again.
            if worker::finish_damaged(tx, run).await?.is_some() {
                // The engine learns the end from the receipt.
                let part = format!("retire:{}", row.get::<_, i64>("generation"));
                intent(tx, run, &part).await?;
            }
        }
        Ok(())
    }

    pub async fn command(
        &self,
        caller: &Principal,
        run: Uuid,
        command: &Command,
    ) -> Result<Status> {
        caller.require(match command.action {
            Action::Withdraw => Permission::Withdraw,
            Action::Cancel => Permission::Cancel,
            Action::Reconcile | Action::CloseUnverified => Permission::Reconcile,
        })?;
        if (command.action == Action::CloseUnverified) != command.report.is_some()
            || command.send_again && command.action != Action::Reconcile
            || command.even_if_changed
                && !matches!(command.action, Action::Cancel | Action::Withdraw)
        {
            return Err(Error::Invalid);
        }
        if !matches!(
            command.reason_code.as_str(),
            "requested" | "incident" | "receiver-recovered" | "superseded"
        ) {
            return Err(Error::Invalid);
        }
        let actor = self.pseudonym("principal", &caller.subject)?;
        self.before("command", &actor).await?;
        let hash = digest(&serde_json::to_value(command)?)?;
        let key = identity(
            b"flow-command-v1",
            &[&actor, &command.command_id.to_string()],
        );
        let mut late: Option<late::LateEvidence> = None;
        loop {
            let mut client = self.db.client().await?;
            let tx = client.transaction().await?;
            let select = format!("{} WHERE r.run_id=$1 FOR UPDATE OF r", select(false));
            let row = tx
                .query_opt(&select, &[&run])
                .await?
                .ok_or(Error::Missing)?;
            self.visible(caller, &actor, &row)?;
            if let Some(repeat) = tx
                .query_opt(
                    "SELECT request_digest,result FROM flow_commands
            WHERE run_id=$1 AND command_key=$2",
                    &[&run, &key],
                )
                .await?
            {
                if repeat.get::<_, String>(0) != hash {
                    return Err(Error::Conflict);
                }
                let mut saved: Status = serde_json::from_value(repeat.get(1))?;
                // Earlier v2 command receipts could include an internal
                // occurrence address. Reapply today's disclosure boundary.
                saved.occurrences = None;
                if row.get::<_, &str>("interpreter_version") != INTERPRETER_VERSION {
                    saved.last_confirmed_step = None;
                }
                return Ok(disclose(saved, caller));
            }
            let before = self.guided(&row, status(&row))?;
            let mut reconciled = None;
            let mut changed = None;
            let mut generation: i64 = row.get("generation");
            let action = match command.action {
                Action::Withdraw => "withdraw",
                Action::Cancel => "cancel",
                Action::Reconcile => "reconcile",
                Action::CloseUnverified => "close-unverified",
            };
            if let Some(report) = &command.report {
                if before.receipt.is_none() && !current(&row, command) {
                    return Err(Error::Changed);
                }
                if before.receipt.is_some()
                    || row.get::<_, bool>("upgrade_hold")
                    || row.get::<_, &str>("interpreter_version") != INTERPRETER_VERSION_V2
                {
                    return Err(Error::Conflict);
                }
                self.record_exception(&tx, &row, caller, report).await?;
            }
            if command.send_again && before.receipt.is_some() {
                return Err(Error::Conflict);
            }
            if before.state == "cancelled"
                && before.reason.as_deref() == Some("delivery-unknown")
                && command.action == Action::Reconcile
            {
                // No check goes on in an ended run, so only this very revision
                // counts, also when the evidence comes.
                if before.revision != command.expected_revision {
                    return Err(Error::Changed);
                }
                if let Some(found) = late.take() {
                    found.attach(&tx, &actor).await?;
                } else {
                    let lookup = late::Lookup::read(self, &tx, run, &actor).await?;
                    tx.commit().await?;
                    drop(client);
                    late = Some(lookup.observe(self).await?);
                    // Check idempotency and the observed revision again under
                    // the same lock before attaching any new evidence.
                    continue;
                }
            } else if before.receipt.is_none() {
                let v2 = row.get::<_, &str>("interpreter_version") == INTERPRETER_VERSION_V2;
                if !current(&row, command) {
                    // Nobody has read a revision that the run did not have.
                    let read = (1..=before.revision).contains(&command.expected_revision);
                    if !(command.even_if_changed && v2 && read) {
                        return Err(Error::Changed);
                    }
                    changed =
                        Some(changed_since(&tx, run, command.expected_revision, &before).await?);
                }
                let held = row.get::<_, bool>("upgrade_hold");
                if held {
                    db::upgrade::exit(&tx, run, command.action, self.active, &actor, &self.plans)
                        .await?;
                }
                let interrupted = row.get::<_, bool>("interrupted");
                let interrupted_v2 = v2 && interrupted;
                // A wake cannot reach an interrupted orchestration. Fence it
                // and enqueue the replacement start in this same transaction.
                let start = interrupted
                    && (command.action == Action::Reconcile
                        || !held && (!v2 || command.action == Action::Cancel));
                if start {
                    generation += 1;
                }
                match command.action {
                    // The damaged run has already ended with its last step.
                    Action::CloseUnverified if ended(&tx, run).await? => {}
                    Action::CloseUnverified => {
                        tx.execute("UPDATE flow_runs SET stopping=coalesce(stopping,'cancel'),
                            revision=revision+1, state=CASE WHEN interrupted THEN 'blocked' ELSE 'waiting' END,
                            reason='withdrawal-pending' WHERE run_id=$1",&[&run]).await?;
                    }
                    Action::Cancel if held => {}
                    Action::Reconcile => {
                        if !v2 && before.reason.as_deref() == Some(INACTIVE_DELIVERY) {
                            return Err(Error::Conflict);
                        }
                        if command.send_again && !v2 {
                            return Err(Error::Conflict);
                        }
                        if command.send_again && past_sending(&row) {
                            return Err(Error::NothingToSend);
                        }
                        if v2 {
                            // The saved state does not fit together, so no turn
                            // of this run reaches an owner. A held step can
                            // have the reason binding-invalid too.
                            if let Some(reason) = before.reason.clone().filter(|r| {
                                before.state == "blocked"
                                    && r != "binding-invalid"
                                    && worker::execution::damage(r)
                            }) {
                                let steps = Vec::new();
                                return Err(Error::NothingToAsk(vec![NotAsked { reason, steps }]));
                            }
                            let plan = self
                                .plans
                                .get(&row.get::<_, Uuid>("activation_id"))
                                .ok_or(Error::Incompatible)?;
                            let checks = worker::execution::mark_rechecks(
                                &tx,
                                run,
                                plan.as_ref(),
                                row.get::<_, Option<&str>>("stopping").is_some(),
                                interrupted_v2,
                                command.send_again.then_some(actor.as_str()),
                            )
                            .await?;
                            let mut not_asked: Vec<_> = checks
                                .left
                                .into_iter()
                                .map(|(reason, steps)| NotAsked {
                                    reason,
                                    steps: steps.into_iter().collect(),
                                })
                                .collect();
                            // A run that found its business key taken tries
                            // again as a whole. A run that lost its execution
                            // often goes on without its pause. Every other
                            // command that asks nobody would change nothing.
                            let whole = before.state == "blocked" && not_asked.is_empty();
                            let again = match before.reason.as_deref() {
                                Some("duplicate-business-key") => whole,
                                reason => reason == Some(RESTARTED_OFTEN),
                            };
                            if checks.asked == 0 && !start && !again {
                                if let (true, Some(reason)) = (whole, before.reason) {
                                    let steps = Vec::new();
                                    not_asked.push(NotAsked { reason, steps });
                                }
                                return Err(Error::NothingToAsk(shown_to(not_asked, caller)));
                            }
                            for (key, attempts) in checks.read_again {
                                let detail = json!({"key":key,"attempts":attempts});
                                audit(&tx, run, "read-again", &actor, detail).await?;
                            }
                            reconciled = Some(Reconciled {
                                asked: checks.asked,
                                not_asked,
                                note: checks.last_try.then(|| LAST_TRY.to_owned()),
                            });
                        }
                        // A v2 command already marked its entire eligible set,
                        // including when every check coalesced with a live lease.
                        // Reserve the legacy signal for unmaterialized commands.
                        let reason = if v2 { "rechecking" } else { "reconciling" };
                        tx.execute(
                            "UPDATE flow_runs SET generation=$2,interrupted=false,
                        started_at=CASE WHEN $3 THEN NULL ELSE started_at END,revision=revision+1,
                        check_expected_at=NULL,wait_revision=NULL,state='running',reason=$4
                        WHERE run_id=$1",
                            &[&run, &generation, &start, &reason],
                        )
                        .await?;
                    }
                    Action::Cancel | Action::Withdraw => {
                        // The checked end and its output may already have been
                        // committed by the preceding activity. A stop cannot
                        // relabel that result between advance and finalize.
                        if v2
                            && tx
                                .query_opt(
                                    "SELECT 1 FROM flow_execution WHERE run_id=$1
                                     AND state #>> '{progress,end}' IS NOT NULL",
                                    &[&run],
                                )
                                .await?
                                .is_some()
                        {
                            return Err(Error::EndReached);
                        }
                        let legacy =
                            row.get::<_, &str>("interpreter_version") == INTERPRETER_VERSION;
                        if legacy
                            && command.action == Action::Cancel
                            && before.state != "blocked"
                            && !row.get::<_, bool>("closed")
                        {
                            return Err(Error::Conflict);
                        }
                        // Withdrawal cannot undo an issued decision. An operator
                        // can stop remaining work after a confirmed write, but
                        // cannot abandon a write whose result is still unknown.
                        let irrevocable = tx
                            .query_opt(
                                "SELECT 1 FROM flow_effects WHERE run_id=$1
                        AND kind='exclusive' AND phase <> 'unsent'
                        AND NOT ($2 AND phase='confirmed') LIMIT 1",
                                &[&run, &(command.action == Action::Cancel)],
                            )
                            .await?
                            .is_some();
                        if legacy && irrevocable {
                            if start {
                                // Only reconciliation may restart a possible
                                // issuance if no stop can safely be recorded.
                                return Err(Error::Conflict);
                            }
                            // A potentially committed issue wins against withdrawal.
                            // Invalidate a candidate replay still checking authority
                            // and query the original receipt again on this wake.
                            if tx
                                .execute(
                                    "UPDATE flow_effects SET phase='unknown'
                            WHERE run_id=$1 AND kind='exclusive' AND phase='retryable'",
                                    &[&run],
                                )
                                .await?
                                != 0
                            {
                                tx.execute("UPDATE flow_runs SET revision=revision+1,
                                wait_revision=CASE WHEN wait_revision=revision THEN revision+1 ELSE wait_revision END
                                WHERE run_id=$1", &[&run]).await?;
                            }
                        } else if interrupted_v2 && !start {
                            // A withdrawn, interrupted generation cannot consume
                            // a wake. Keep the existing block visible until an
                            // operator cancels or reconciles.
                            tx.execute(
                                "UPDATE flow_runs SET stopping=$2,revision=revision+1,
                                 state=CASE WHEN $3 THEN 'blocked' ELSE 'waiting' END,
                                 reason=CASE WHEN $3 THEN reason ELSE 'withdrawal-pending' END
                                 WHERE run_id=$1",
                                &[&run, &action, &interrupted_v2],
                            )
                            .await?;
                        } else {
                            let pending: Option<String> = row.get("stopping");
                            // Only an authorised operator may escalate a stalled
                            // withdrawal to a cancellation. A subsequent withdrawal
                            // cannot undo that choice.
                            let escalate = pending.as_deref() == Some("withdraw")
                                && command.action == Action::Cancel;
                            if start || pending.is_none() || escalate {
                                let stop = if escalate {
                                    action
                                } else {
                                    pending.as_deref().unwrap_or(action)
                                };
                                tx.execute(
                                "UPDATE flow_runs SET stopping=$2,revision=revision+1,
                            generation=$3,interrupted=false,
                            started_at=CASE WHEN $4 THEN NULL ELSE started_at END,
                            check_expected_at=CASE WHEN $4 THEN NULL ELSE check_expected_at END,
                            wait_revision=CASE WHEN NOT $4 AND wait_revision=revision THEN revision+1 END,
                            state='waiting',reason='withdrawal-pending' WHERE run_id=$1",
                                &[&run, &stop, &generation, &start],
                                )
                                .await?;
                            }
                        }
                    }
                }
                if start || (!held && !interrupted_v2 && !ended(&tx, run).await?) {
                    let part = if start {
                        format!("start:{generation}")
                    } else {
                        format!("wake:{generation}:{}", Uuid::new_v4())
                    };
                    intent(&tx, run, &part).await?;
                    // A person does not wait for the pause of a replacement.
                    // After a reconcile the earlier ones count no more.
                    tx.execute(
                        "UPDATE flow_outbox SET
                          next_attempt_at=CASE WHEN state='pending'
                            THEN least(next_attempt_at,clock_timestamp()) END,
                          attempt=CASE WHEN $3 THEN 1 ELSE attempt END
                        WHERE run_id=$1 AND intent='start:'||$2::bigint",
                        &[&run, &generation, &(command.action == Action::Reconcile)],
                    )
                    .await?;
                }
            }
            let row = tx.query_one(&select, &[&run]).await?;
            let mut result = self.guided(&row, status(&row))?;
            result.may_have_arrived = open_requests(&tx, run).await?;
            result.changed_since = changed;
            result.reconciled = reconciled;
            let mut detail = json!({"reasonCode":command.reason_code,
                "expectedRevision":command.expected_revision});
            if let Some(open) = &result.may_have_arrived {
                detail["mayHaveArrived"] = json!(open.requests);
            }
            if command.even_if_changed {
                detail["evenIfChanged"] = json!(true);
                detail["foundRevision"] = json!(before.revision);
            }
            if let Some(report) = &command.report {
                detail["report"] = json!(report);
            } else if let Some(done) = &result.reconciled {
                let reasons: Vec<_> = done.not_asked.iter().map(|n| &n.reason).collect();
                detail["asked"] = json!(done.asked);
                detail["notAsked"] = json!(reasons);
                if command.send_again {
                    detail["sendAgain"] = json!(true);
                }
            }
            tx.execute(
                "INSERT INTO flow_commands VALUES ($1,$2,$3,$4,$5,$6,$7)",
                &[
                    &run,
                    &key,
                    &hash,
                    &actor,
                    &action,
                    &command.reason_code,
                    &serde_json::to_value(&result)?,
                ],
            )
            .await?;
            audit(&tx, run, action, &actor, detail).await?;
            tx.commit().await?;
            return Ok(disclose(result, caller));
        }
    }
}

/// The requests of a v1alpha2 run that have left and that no owner has settled.
/// A read changes nothing outside Flow.
async fn open_requests(
    tx: &tokio_postgres::Transaction<'_>,
    run: Uuid,
) -> Result<Option<OpenRequests>> {
    let row = tx
        .query_one(
            "SELECT count(*),
             coalesce(array_agg(DISTINCT request #>> '{protected,step}')
                 FILTER (WHERE request #>> '{protected,step}' IS NOT NULL),'{}')
             FROM flow_effects WHERE run_id=$1 AND occurrence_id IS NOT NULL
             AND kind<>'read' AND first_handed_at IS NOT NULL AND disposition IS NULL",
            &[&run],
        )
        .await?;
    let requests = u32::try_from(row.get::<_, i64>(0)).map_err(|_too_many| Error::Invalid)?;
    Ok((requests > 0).then(|| OpenRequests {
        requests,
        steps: row.get(1),
    }))
}

/// What a v1alpha2 run has done since the caller read this revision, and how
/// the command found it.
async fn changed_since(
    tx: &tokio_postgres::Transaction<'_>,
    run: Uuid,
    seen: i64,
    found: &Status,
) -> Result<ChangedSince> {
    let row = tx
        .query_one(
            "SELECT count(*),
             coalesce(array_agg(DISTINCT request #>> '{protected,step}')
                 FILTER (WHERE request #>> '{protected,step}' IS NOT NULL),'{}'),
             (SELECT coalesce(array_agg(DISTINCT command),'{}') FROM flow_commands
                 WHERE run_id=$1 AND (result->>'revision')::bigint>$2)
             FROM flow_effects WHERE run_id=$1 AND occurrence_id IS NOT NULL
             AND settled_revision>$2",
            &[&run, &seen],
        )
        .await?;
    Ok(ChangedSince {
        settled: Some(u32::try_from(row.get::<_, i64>(0)).map_err(|_too_many| Error::Invalid)?),
        steps: row.get(1),
        commands: row.get(2),
        state: found.state.clone(),
        reason: found.reason.clone(),
    })
}

/// Whether nothing has happened to the run since the caller read its status.
/// Only checks have raised the revision between the two ends of the range.
fn current(row: &Row, command: &Command) -> bool {
    let (revision, seen) = (row.get::<_, i64>("revision"), command.expected_revision);
    let from = match command.action {
        Action::Cancel | Action::Withdraw => "quiet_for_stop",
        Action::Reconcile | Action::CloseUnverified => "quiet_from",
    };
    seen == revision
        || row.get::<_, Option<i64>>("quiet_to") == Some(revision)
            && row
                .get::<_, Option<i64>>(from)
                .is_some_and(|from| (from..revision).contains(&seen))
}

pub(crate) fn admission(run: Uuid, receipt: Uuid, version: String) -> Admission {
    Admission {
        run,
        receipt,
        version,
        status_link: format!("/v1/runs/{run}"),
    }
}

#[derive(serde::Deserialize)]
struct EffectView {
    key: String,
    state: OccurrenceState,
    disposition: Option<OccurrenceDisposition>,
    procedure: Option<String>,
    local: Option<String>,
    #[serde(default)]
    round_path: Value,
    operation: Option<String>,
    human: bool,
    read_only: bool,
    held: bool,
    rechecking: bool,
    handed: bool,
    unanswered: Option<i64>,
    document: Option<String>,
    access: Option<GivenAccess>,
    cutoff: chrono::DateTime<chrono::Utc>,
    first: Option<chrono::DateTime<chrono::Utc>>,
    attempts: i16,
    resend: Option<registry_flow_core::Resend>,
    limit: Option<Limit>,
    next_check: Option<chrono::DateTime<chrono::Utc>>,
    reason: Option<String>,
    correctable_until: Option<Value>,
    observed: chrono::DateTime<chrono::Utc>,
    contradicted: bool,
}

impl EffectView {
    fn round(&self, plan: &registry_flow_core::Plan, root: &str) -> Option<String> {
        let path: Vec<registry_flow_core::Frame> =
            serde_json::from_value(self.round_path.clone()).ok()?;
        plan.round_label(
            root,
            self.procedure.as_deref()?,
            self.local.as_deref()?,
            &path,
        )
    }

    /// The step of the installed definition that this effect belongs to.
    fn checked<'a>(
        &self,
        plan: Option<&'a registry_flow_core::Plan>,
    ) -> Option<&'a registry_flow_core::Step> {
        let process = plan?.processes.get(self.procedure.as_ref()?)?;
        let step = process.steps.get(self.local.as_ref()?)?;
        (self.operation.as_ref()? == &step.reference).then_some(step)
    }

    /// The risk of sending this request again, if an operator can order it.
    fn risk(
        &self,
        row: &Row,
        operation: &registry_flow_core::Operation,
        receipt_seconds: i64,
    ) -> Option<SendRisk> {
        if !self.held
            || self.read_only
            || self.disposition.is_some()
            || operation.recovery.protection == registry_flow_core::Protection::None
            || past_sending(row)
            || row.get::<_, bool>("upgrade_hold")
        {
            return None;
        }
        let resend = self.resend.clone().unwrap_or_default();
        if operation.activity == registry_flow_core::Activity::RenderDocument
            || self.attempts == 0 && resend.orders == 0
        {
            return Some(SendRisk::None);
        }
        let (first, now) = (self.first?, chrono::Utc::now());
        if !resend.absent
            || !worker::execution::remembered(
                operation.activity,
                operation.recovery.keeps_every_key,
                first,
                receipt_seconds,
                now,
            )
        {
            return None;
        }
        let end = first + chrono::Duration::seconds(receipt_seconds);
        Some(if self.human || now >= end {
            SendRisk::KeyMayBeForgotten
        } else {
            SendRisk::MayHaveArrived
        })
    }

    /// The limit that this message waits for, while Flow will send it again.
    fn limit(&self, row: &Row) -> Option<LimitStatus> {
        if row.get::<_, Option<&str>>("stopping").is_some() || row.get::<_, bool>("upgrade_hold") {
            return None;
        }
        Some(LimitStatus {
            name: self.limit?,
            until: self.next_check?,
        })
    }

    fn next_action(
        &self,
        row: &Row,
        operator: bool,
        operation: Option<&registry_flow_core::Operation>,
    ) -> Option<OccurrenceAction> {
        use OccurrenceAction::*;
        let contradicted =
            self.contradicted && self.disposition != Some(OccurrenceDisposition::Unverified);
        if self.disposition.is_some() && !contradicted {
            return None;
        }
        if row.get::<_, bool>("upgrade_hold") {
            return Some(AwaitRestore);
        }
        let stopping = row.get::<_, Option<&str>>("stopping").is_some();
        let reason = row.get::<_, Option<&str>>("reason");
        let damaged = row.get::<_, &str>("state") == "blocked"
            && reason.is_some_and(worker::execution::damage);
        if row.get::<_, bool>("interrupted") || self.held || contradicted || damaged {
            return Some(if operator {
                if contradicted || damaged && stopping {
                    CloseUnverified
                } else if damaged && (!self.held || reason == Some("execution-mismatch")) {
                    // A broken execution cannot load even a previously retryable step.
                    Cancel
                } else if row.get::<_, bool>("interrupted") {
                    Reconcile
                } else {
                    let reason = self.reason.as_deref().unwrap_or_default();
                    // A step without its definition can only be given up.
                    operation.map_or(Cancel, |operation| {
                        worker::execution::Held {
                            operation,
                            read: self.read_only,
                            handed: self.handed,
                            spent: i64::from(self.attempts)
                                >= i64::from(operation.recovery.maximum_attempts.get()),
                            stopping,
                            overdue: row.get("overdue"),
                            correctable: self
                                .correctable_until
                                .as_ref()
                                .is_none_or(|until| !returns::over(until, self.observed)),
                        }
                        .way_out(reason)
                    })
                }
            } else {
                AwaitOperator
            });
        }
        if stopping {
            return Some(if !self.handed || self.read_only {
                AwaitStop
            } else if self.human {
                AwaitClosure
            } else {
                AwaitLookup
            });
        }
        if self.rechecking && self.handed && !self.read_only {
            return Some(AwaitLookup);
        }
        Some(match self.state {
            OccurrenceState::Unsent | OccurrenceState::Retryable => AwaitDispatch,
            OccurrenceState::Unknown => AwaitLookup,
            OccurrenceState::Accepted if self.human => AwaitOffice,
            _ => AwaitOwner,
        })
    }
}

impl EffectView {
    /// When the owner no longer promises an answer, so that a person may end
    /// the step.
    fn action_from(
        &self,
        action: Option<OccurrenceAction>,
        operation: Option<&registry_flow_core::Operation>,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        if !matches!(action, Some(OccurrenceAction::CloseUnverified)) || self.disposition.is_some()
        {
            return None;
        }
        let recovery = &operation?.recovery;
        if recovery.settlement == Some(registry_flow_core::Settlement::Manual) {
            return Some(self.cutoff);
        }
        let window = chrono::Duration::seconds(recovery.window_seconds.get().into());
        Some(
            self.first
                .map_or(self.cutoff, |t| self.cutoff.min(t + window)),
        )
    }
}

async fn ended(tx: &tokio_postgres::Transaction<'_>, run: Uuid) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT ended_at IS NOT NULL FROM flow_runs WHERE run_id=$1",
            &[&run],
        )
        .await?
        .get(0))
}

fn select(inspect: bool) -> String {
    // A single statement reads the run and its effects at one revision. Keep
    // lists, command receipts and ordinary caller responses compact. Never
    // project input, item path, evidence, operation key or owner acceptance.
    // The ids of a stored document and of a given access are shown, because
    // both outlive the run.
    let (trigger, rounds) = if inspect {
        (
            "r.trigger_id,",
            r#"'round_path',jsonb_path_query_array(e.request,
            '$.protected.occurrence.scope[*] ? (@.kind == "call" || @.kind == "pass" || @.kind == "recheck")'),"#,
        )
    } else {
        ("", "")
    };
    let effects = [
        "(SELECT coalesce(jsonb_agg(jsonb_build_object(",
        rounds,
        "
            'key',e.step,'state',e.phase,'disposition',e.disposition,
            'procedure',e.request #>> '{protected,procedure}',
            'local',e.request #>> '{protected,step}','operation',e.request ->> 'operation',
            'human',e.kind IN ('review','answer'),'read_only',e.kind='read',
            'handed',e.first_handed_at IS NOT NULL,
            'held',e.reason IS NOT NULL AND e.reason <> 'recheck' AND e.reason NOT LIKE 'recheck:%'
                AND e.reason NOT LIKE 'repeating:%' AND e.reason NOT LIKE 'settling:%'
                AND (e.reason NOT IN ('unknown','settling') OR e.next_check IS NULL),
            'reason',e.reason,'contradicted',(EXISTS (SELECT 1 FROM flow_effect_conflicts c
                WHERE c.run_id=e.run_id AND c.step=e.step)
                OR e.disposition IS NULL AND coalesce(e.reason='evidence-conflict',false)),
            'rechecking',coalesce(e.reason='recheck' OR e.reason LIKE 'recheck:%',false),
            'unanswered',CASE WHEN e.reason LIKE 'repeating:owner-unavailable:%'
                    OR e.reason LIKE 'repeating:owner-incompatible:%'
                    OR e.reason LIKE 'settling:owner-unavailable:%'
                    OR e.reason LIKE 'settling:owner-incompatible:%'
                THEN split_part(e.reason,':',3)::bigint END,
            'document',CASE WHEN e.disposition='committed' AND e.output ->> 'status'='ready'
                THEN e.output ->> 'document' END,
            'access',CASE WHEN e.disposition='committed' AND e.output ->> 'status'='active'
                AND e.output ? 'grant' AND e.output ? 'expiry'
                AND e.request #>> '{call,values,document}' IS NOT NULL THEN jsonb_build_object(
                'document',e.request #>> '{call,values,document}',
                'grant',e.output ->> 'grant','expiry',e.output ->> 'expiry') END,
            'limit',CASE WHEN e.reason LIKE 'repeating:owner-busy:%' AND e.leased_until IS NULL
                THEN nullif(split_part(e.reason,':',4),'') END,
            'correctable_until',coalesce(
                e.request #> '{protected,returnPredecessor,availableUntil}',
                e.request #> '{protected,returnPredecessor,evidence,result,availableUntil}'),
            'observed',clock_timestamp(),
            'next_check',e.next_check,
            'cutoff',e.recovery_until,
            'first',e.first_handed_at,'attempts',e.attempts,
            'resend',(SELECT x.state #> ARRAY['resends',e.step] FROM flow_execution x
                WHERE x.run_id=e.run_id))), '[]'::jsonb)
            FROM flow_effects e WHERE e.run_id=r.run_id AND e.occurrence_id IS NOT NULL)",
    ]
    .concat();
    let effects = if inspect {
        effects
    } else {
        // Only a stopped run needs them, to name the command that helps.
        format!("CASE WHEN r.state='blocked' THEN {effects} END")
    };
    format!("SELECT r.run_id,r.activation_id,{trigger}r.revision,r.state,
    CASE WHEN r.reason='rechecking' THEN 'reconciling' ELSE r.reason END AS reason,
    r.outcome,r.last_step,r.admitted_at,
    r.checked_at,r.check_expected_at,r.due_at,r.terminal_receipt,r.source_key,r.generation,r.interrupted,
    r.quiet_from,r.quiet_for_stop,r.quiet_to,r.stopping,p.version,p.closed,r.output,r.interpreter_version,
    ({}) AS upgrade_hold,{RESTARTS} AS restarts,
    coalesce((SELECT x.deadline<=clock_timestamp() FROM flow_execution x
        WHERE x.run_id=r.run_id),false) AS overdue,
    (SELECT max(confirmed_at) FROM flow_effects e WHERE e.run_id=r.run_id) AS last_confirmed_at,
    (SELECT CASE WHEN r.interpreter_version='{INTERPRETER_VERSION_V2}'
            THEN CASE WHEN bool_and(kind IN ('review','answer')) THEN 'review'
                 WHEN count(*)>0 THEN 'owner' END
            WHEN bool_or(kind IN ('review','answer')) THEN 'review' ELSE min(kind) END
        FROM flow_effects e WHERE e.run_id=r.run_id AND phase NOT IN ('confirmed','closed')
            -- A repeated read runs beside the step that the run waits for.
            AND coalesce(e.request #>> '{{protected,occurrence,scope,-1,kind}}','')<>'recheck') AS pending
    ,{effects} AS effects
    FROM flow_runs r JOIN flow_packages p USING (activation_id)",db::upgrade::HELD)
}

/// A stopped run sends nothing more. The next turn stops a run whose deadline
/// has passed.
fn past_sending(row: &Row) -> bool {
    row.get::<_, Option<&str>>("stopping").is_some() || row.get("overdue")
}

/// A read whose last approved try has no answer yet gets no more tries.
const LAST_TRY: &str =
    "The last approved try of a read is still on its way. If it fails, send reconcile once more.";

/// The engine lost the execution of this run often, so the next one waits.
const RESTARTED_OFTEN: &str = "execution-restarted-often";

fn visible_status(row: &Row, caller: &Principal) -> Status {
    let mut result = status(row);
    if caller.require(Permission::ReadResult).is_ok() {
        result.output = row.get("output")
    }
    disclose(result, caller)
}

/// The steps of a run are only for a caller with read-all.
fn shown_to(mut held: Vec<NotAsked>, caller: &Principal) -> Vec<NotAsked> {
    if caller.require(Permission::ReadAll).is_err() {
        for one in &mut held {
            one.steps.clear();
            if one.reason == INACTIVE_DELIVERY {
                one.reason = "authority-denied".into();
            }
        }
    }
    held
}

// Re-evaluate inspection rights even when replaying a command from the
// same principal. The stored receipt never grants additional access.
fn disclose(mut result: Status, caller: &Principal) -> Status {
    if let Some(done) = &mut result.reconciled {
        done.not_asked = shown_to(std::mem::take(&mut done.not_asked), caller);
    }
    if let Some(open) = &mut result.may_have_arrived {
        if caller.require(Permission::ReadAll).is_err() {
            open.steps.clear();
        }
    }
    if let Some(changed) = &mut result.changed_since {
        if caller.require(Permission::ReadAll).is_err() {
            *changed = ChangedSince {
                settled: None,
                steps: Vec::new(),
                commands: Vec::new(),
                state: std::mem::take(&mut changed.state),
                reason: None,
            };
        }
    }
    if result.reason.as_deref() == Some(INACTIVE_DELIVERY) {
        if caller.require(Permission::ReadAll).is_ok() {
            result.next_action = Some("operator-review-access".into());
        } else {
            result.reason = Some(
                if result.state == "cancelled" {
                    "delivery-accounted"
                } else {
                    "authority-denied"
                }
                .into(),
            );
            result.next_action = None;
        }
    }
    result
}

fn status(row: &Row) -> Status {
    let state: String = row.get("state");
    let timer = row.get::<_, &str>("interpreter_version") == INTERPRETER_VERSION_V2
        && row.get::<_, Option<&str>>("pending").is_none()
        && row.get::<_, Option<&str>>("stopping").is_none();
    // A blocked or ended run names its own reason.
    let often = state != "blocked"
        && row.get::<_, Option<Uuid>>("terminal_receipt").is_none()
        && row
            .get::<_, Option<i32>>("restarts")
            .is_some_and(|n| i64::from(n) >= OFTEN);
    let next_action = match state.as_str() {
        "blocked" if row.get::<_, bool>("upgrade_hold") => Some("operator-restore".to_owned()),
        "blocked" if row.get::<_, Option<&str>>("reason") == Some(RETURN_UNPROVEN) => {
            Some(ASK_OFFICE.to_owned())
        }
        "blocked" => Some("operator-reconcile".to_owned()),
        "waiting" if timer => Some("await-time".to_owned()),
        "waiting" => Some("await-owner".to_owned()),
        _ => None,
    };
    Status {
        run: row.get("run_id"),
        status_link: format!("/v1/runs/{}", row.get::<_, Uuid>("run_id")),
        output: None,
        occurrences: None,
        waiting_for: match state.as_str() {
            "waiting" if timer => Some("timer".into()),
            "waiting" => Some(
                match row.get::<_, Option<String>>("pending").as_deref() {
                    Some("review" | "answer") => "office",
                    _ => "owner",
                }
                .to_string(),
            ),
            "blocked" => Some("operator".into()),
            _ => None,
        },
        last_confirmed_at: row.get("last_confirmed_at"),
        revision: row.get("revision"),
        version: row.get("version"),
        state,
        reason: if often {
            Some(RESTARTED_OFTEN.into())
        } else {
            row.get("reason")
        },
        stopping: row.get("stopping"),
        outcome: row.get("outcome"),
        last_confirmed_step: if row.get::<_, &str>("interpreter_version") == INTERPRETER_VERSION {
            row.get("last_step")
        } else {
            None
        },
        admitted_at: row.get("admitted_at"),
        checked_at: row.get("checked_at"),
        check_expected_at: row.get("check_expected_at"),
        due_at: row.get("due_at"),
        receipt: row.get("terminal_receipt"),
        next_action,
        action_from: None,
        may_have_arrived: None,
        changed_since: None,
        reconciled: None,
    }
}

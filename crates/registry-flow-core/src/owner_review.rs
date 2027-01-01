// SPDX-License-Identifier: Apache-2.0
//! A proposal describes possible work, never an approval or a delivery receipt.
//! Both sides come from checked projects. Resolve each call at its own site:
//! an operation name alone can refer to several different disclosures.
use crate::{
    local::{Local, Transform},
    Activity, Basis, Errors, Field, Fields, Gate, Index, Kind, Mapping, Method, Operation, Origin,
    OwnerSummary, Plan, Process, ProcessSummary, Project, Protection, Review, Settings, Settlement,
    Step, Wait,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};

use crate::BASELINE_NOTE as BASELINE;

mod influence;
use influence::Influences;

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Proposal {
    pub widenings: Vec<String>,
    #[serde(rename = "otherChanges")]
    pub changes: Vec<String>,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_note: Option<&'static str>,
    pub summary: OwnerSummary,
    #[serde(
        default,
        rename = "localTables",
        skip_serializing_if = "Index::is_empty"
    )]
    pub decisions: Index<Vec<String>>,
    #[serde(rename = "simulations")]
    pub examples: Index<ExampleOutcome>,
    /// Compatible project diff, with example payloads and input literals withheld.
    #[serde(flatten)]
    pub review: Option<Review>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExampleOutcome {
    pub process: String,
    pub matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_update_requested: Option<bool>,
    pub statements: Vec<String>,
}

impl Proposal {
    /// Render exactly the same statements as the structured report.
    pub fn text(&self) -> String {
        let mut lines = vec!["Proposed work. No approval or delivery is established.".to_string()];
        if let Some(digest) = &self.baseline_digest {
            lines.push(format!("{BASELINE} {digest}"));
            if !self.widenings.is_empty() {
                lines.push("\nWider access, new effects and safeguards to check".into());
                lines.extend(self.widenings.iter().map(|s| format!("- {s}")));
            }
            if self.widenings.is_empty() && self.changes.is_empty() {
                lines.push("No change to the reviewed statements.".into());
            }
        }
        lines.push(format!("\nProposed procedure  {}", self.digest));
        for (heading, sections) in [
            ("Service", &self.summary.services),
            ("Callable procedure", &self.summary.procedures),
        ] {
            for (id, body) in sections {
                lines.push(format!("\n{heading} {id}"));
                lines.extend(body.statements.iter().map(|s| format!("- {s}")));
            }
        }
        for (id, rules) in &self.decisions {
            lines.push(format!("\nLocal table {id}"));
            lines.extend(rules.iter().map(|s| format!("- {s}")));
        }
        lines.push("\nExamples only. No requests were sent.".into());
        if self.examples.is_empty() {
            lines.push("There are no examples to check.".into());
        }
        for (file, outcome) in &self.examples {
            lines.push(format!(
                "- {file} ({})  {}",
                outcome.process,
                outcome.statements.join(" ")
            ));
        }
        if !self.changes.is_empty() {
            lines.push("\nOther changes".into());
            lines.extend(self.changes.iter().map(|s| format!("- {s}")));
        }
        lines.join("\n")
    }
}

fn list<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    let terms: Vec<_> = items.into_iter().map(|v| v.to_string()).collect();
    if terms.is_empty() {
        "none".into()
    } else {
        terms.join(", ")
    }
}

fn duration(seconds: u64) -> String {
    for (scale, unit) in [(86400, "day"), (3600, "hour"), (60, "minute")] {
        if seconds.is_multiple_of(scale) {
            let n = seconds / scale;
            return format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
        }
    }
    format!("{seconds} second{}", if seconds == 1 { "" } else { "s" })
}

fn settings(values: &Settings) -> String {
    list(values.iter().map(|(k, v)| format!("{k} {v}")))
}

fn basis(f: &Field) -> &'static str {
    match f.basis {
        Basis::Confirmed => "confirmed",
        Basis::Proposed => "proposed",
        Basis::Derived => "derived",
        Basis::Unclassified => "basis unknown",
    }
}

fn fields(fields: &Fields) -> String {
    list(fields.iter().map(|(name, f)| {
        let optional = if f.optional { ", optional" } else { "" };
        let when = if f.on.is_empty() {
            String::new()
        } else {
            format!(", on {}", list(f.on.iter()))
        };
        let members = f
            .items
            .as_ref()
            .map(|row| format!(", includes {}", list(row.keys())))
            .unwrap_or_default();
        format!("{name} ({}{optional}{when}{members})", basis(f))
    }))
}

fn source<'a>(plan: &'a Plan, p: &'a Process, path: &str) -> Option<&'a Field> {
    let (id, name) = path.split_once('.')?;
    if id == p.start || (id == "start" && plan.callable(&p.id).is_some()) {
        return p.input.get(name);
    }
    let producer = p.steps.get(id)?;
    match producer.kind {
        Kind::User | Kind::Service => plan.operation(producer)?.outputs.get(name),
        Kind::Call => plan
            .composition
            .as_ref()?
            .returns
            .get(&producer.reference)?
            .get(name),
        _ => producer.local_outputs.get(name),
    }
}

fn mappings(plan: &Plan, p: &Process, s: &Step) -> String {
    list(s.inputs.iter().map(|(name, m)| match m {
        Mapping::Value(_) => format!("{name} from a fixed value (withheld)"),
        Mapping::From(path) => {
            let original = p.direct_source(path).unwrap_or(path);
            let via = if path == original {
                String::new()
            } else {
                format!(" via {path}")
            };
            let origin = source(plan, p, original)
                .map(|f| {
                    let optional = if f.optional { ", if present" } else { "" };
                    let members = f
                        .items
                        .as_ref()
                        .map(|r| format!(", including {}", list(r.keys())))
                        .unwrap_or_default();
                    format!("{}{optional}{members}", basis(f))
                })
                .unwrap_or_else(|| "local calculation".into());
            format!("{name} from {original}{via} ({origin})")
        }
    }))
}

fn dispatch<'a>(plan: &'a Plan, step: &Step) -> Option<(&'a str, &'a Operation)> {
    if !matches!(step.kind, Kind::Service | Kind::User) {
        return None;
    }
    let (alias, _) = step.reference.split_once('.')?;
    Some((&plan.contracts[alias].provider, plan.operation(step)?))
}

fn effect(op: &Operation) -> String {
    let action = match op.activity {
        Activity::ReadRecord => "reads a record",
        Activity::CallExternal if op.function.is_some() => {
            "asks an approved service Function to calculate a result"
        }
        Activity::CallExternal if op.fixed_read().is_some() => {
            "reads an external service with a fixed GET"
        }
        Activity::CallExternal => "calls a named external operation",
        Activity::CheckEvidence => "checks an Evidence answer",
        Activity::RequestPresentation => "requests a wallet presentation",
        Activity::OfferCredential => "offers a credential",
        Activity::CheckCredentialStatus => "checks credential status",
        Activity::ProposalOperation => "sends a Proposal command",
        Activity::AwaitProposal => "observes a Proposal",
        Activity::HttpRequest => "sends an HTTP request",
        Activity::AskAnOffice => {
            "asks eligible staff for a finding. An answer cannot approve a record update"
        }
        Activity::RequestDecision => {
            "asks eligible staff for a decision. The provider's policy determines who may decide"
        }
        Activity::RunRegistryAction => "requests a registry action",
        Activity::RenderDocument => "renders a document",
        Activity::StoreDocument => "stores a document version",
        Activity::GrantDocumentAccess => "grants access to a document version",
        Activity::SendMessage => "sends a message",
    };
    let mut text = action.to_owned();
    if op.activity == Activity::RunRegistryAction {
        let effects = op
            .native
            .as_ref()
            .filter(|n| !n.effects.is_empty())
            .map(|n| list(n.effects.iter()))
            .unwrap_or_else(|| "unknown in this export".into());
        text.push_str(&format!(" with declared record effects of {effects}"));
    }
    if !op.settings.is_empty() {
        text.push_str(&format!(" ({})", settings(&op.settings)));
    }
    text
}

fn recovery(op: &Operation) -> String {
    let r = &op.recovery;
    let method = match r.method {
        Method::Read => "read again",
        Method::Lookup => "look up the original request",
        Method::Reconcile => "reconcile with the owner",
    };
    let protection = match r.protection {
        Protection::BusinessKey => "business key",
        Protection::AcceptanceDeadline => "acceptance deadline",
        Protection::None => "none declared",
    };
    let mut text = format!(
        "On a missing reply, {method}. Up to {} attempts, {} apart, within {}. Evidence window {}. Replay protection is {protection}.",
        r.maximum_attempts.get(),
        duration(r.retry_delay_seconds.get().into()),
        duration(r.window_seconds.get().into()),
        duration(r.evidence_seconds.get().into())
    );
    match r.settlement {
        Some(Settlement::ByKey) => text.push_str(" Settle using the original key."),
        Some(Settlement::AfterCutoff) => text.push_str(" Settle after the cutoff."),
        Some(Settlement::Manual) => text.push_str(" Settlement requires manual review."),
        _ => {}
    }
    if r.keeps_every_key {
        text.push_str(" The partner says that it keeps every key for good, whichever account sends. A person can therefore order the same request again after the evidence window. Do not change the account while requests are open.");
    }
    if let Some(pin) = &op.function {
        text.push_str(&format!(
            " Approved Function {}.{} uses bundle {}. A calculation cannot authorize a change.",
            pin.service, pin.handler, pin.bundle_digest
        ));
    }
    if let Some(http) = op.direct_http() {
        let reach = match http.destination {
            crate::external::Destination::Fixed => "the installed destination",
            crate::external::Destination::Unrestricted => "any permitted destination selected by the request, including previously unused services",
        };
        let effect = match http.effect {
            crate::external::Effect::Read => "read",
            crate::external::Effect::Write => "change",
        };
        text.push_str(&format!(" This {effect} request can disclose the mapped fields to {reach}. A missing response cannot prove that nothing was sent."));
    }
    if op.per_item {
        text.push_str(" The register permits one change for each distinct member.");
    }
    if let Some(http) = &op.http {
        text.push_str(" A missing reply still counts as a possible disclosure.");
        if let Some(status) = http.after_budget() {
            text.push_str(&format!(
                " After the retry budget, follow {status} without a business receipt."
            ));
        } else {
            text.push_str(" A missing reply after the retry budget stops progress for review.");
        }
    }
    if let Some(note) = op.unproven_note() {
        text.push_str(&format!(" Note that {note}"));
    }
    if let Some(t) = r.reconciliation_interval_seconds {
        text.push_str(&format!(" Recheck every {}.", duration(t.get().into())));
    }
    text
}

fn guard(o: &Origin) -> String {
    let mut text = if let Some(pin) = &o.trigger {
        format!(
            "{}.{}, version {}",
            pin.provider,
            list(pin.event.iter().chain(&pin.request)),
            pin.version
        )
    } else if let (Some(provider), Some(operation)) = (&o.provider, &o.operation) {
        format!("{provider}.{operation}")
    } else if let Some(id) = &o.decision {
        format!("table {id}")
    } else {
        "start".into()
    };
    text.push_str(&format!(".{}", o.field));
    if let Some(code) = &o.code {
        text.push_str(&format!(" must be {code}"));
    }
    if !o.settings.is_empty() {
        text.push_str(&format!(" ({})", settings(&o.settings)));
    }
    if let Some(alternatives) = &o.alternative_settings {
        for choice in alternatives.iter() {
            text.push_str(&format!(" or ({})", settings(choice)));
        }
    }
    if !o.inputs.is_empty() {
        text.push_str(&format!(" binding {}", list(o.inputs.keys())));
    }
    text
}

fn exits(recheck: &crate::Recheck) -> String {
    list(
        recheck
            .exits
            .iter()
            .map(|(event, c)| format!("{event} if {} is {}", c.field, c.code)),
    )
}

fn deadline_terms(seconds: Option<u64>, op: &Operation) -> String {
    let check = if op.wait.is_some() {
        "kept by the flow"
    } else if op.deadline_required {
        "required"
    } else if op.enforces_expiry {
        "optional"
    } else {
        "no confirmed expiry"
    };
    let permitted = op
        .permitted_deadline_seconds
        .as_ref()
        .map(|values| {
            format!(
                ", permitted durations {}",
                list(values.iter().map(|s| duration(s.get().into())))
            )
        })
        .unwrap_or_default();
    format!("{} ({check}{permitted})", list(seconds.map(duration)))
}

fn delivery(plan: &Plan, p: &Process, s: &Step, out: &mut Vec<String>) {
    let at = format!("{}.{}", p.id, s.id);
    let (provider, op) = dispatch(plan, s).expect("checked operation");
    let (_, name) = s.reference.split_once('.').expect("checked reference");
    out.push(format!(
        "{at} sends to {} for {}. {provider}.{name} {}.",
        op.recipient,
        op.purpose,
        effect(op)
    ));
    out.push(format!(
        "Fields sent to {} at {at} — {}.",
        op.recipient,
        mappings(plan, p, s)
    ));
    match op.decision {
        Some(Gate::None) => out.push(format!(
            "The contract of {at} demands no office decision before it sends to {} for {}. Confirm that this is right.",
            op.recipient, op.purpose
        )),
        Some(Gate::Required) if !op.not_shown.is_empty() => out.push(format!(
            "The contract of {at} does not demand that the deciding office sees {}. Confirm that it need not.",
            list(op.not_shown.iter())
        )),
        _ => {}
    }
    if let Some(http) = op.direct_http() {
        let method = http.method.literal();
        if matches!(http.effect, crate::external::Effect::Read) && method != Some("GET") {
            let method = method.map_or("HTTP".to_owned(), str::to_owned);
            out.push(format!(
                "The contract calls the {method} request at {at} a read. Confirm with {} that the request changes nothing.",
                op.recipient
            ));
        }
    }
    if crate::recovery::opens_for_applicant(op) {
        out.push(format!(
            "{at} opens the document for the person who applied. Flow takes that person from the verified sign-in that started the run, never from a field."
        ));
    } else if matches!(
        op.activity,
        Activity::GrantDocumentAccess | Activity::SendMessage
    ) {
        out.push("The installed owner resolves the person or address. The project does not identify them.".into());
    }
    if let Some(actor) = s.initiator_source() {
        out.push(format!(
            "The provider needs a verified initiator from {actor}. The identity stays private."
        ));
        if op.activity == Activity::RequestDecision && op.native.is_some() {
            out.push("The installed Casework policy must exclude the verified initiator from deciding at every stage. Confirm staff eligibility, grounds for refusal and who can withdraw or replace a filing with the office.".into());
        }
    } else if op.activity.human() && op.native.is_some() {
        out.push("The office gets a case of this run, without a filed record. The case names nobody who asked, so the policy cannot keep that person away from the decision.".into());
    }
    if op.activity == Activity::RunRegistryAction {
        out.push("The register checks the request before committing. Confirm which fields may change and which revision it will accept. Returned fields alone do not establish the changes.".into());
        if op.outputs.get("status").is_some_and(|f| {
            f.codes
                .iter()
                .any(|code| matches!(code.as_str(), "refused" | "conflict"))
        }) {
            out.push("A refused or conflicting request follows its own path only after the register confirms that it saved nothing. Its business key is then free for another request.".into());
        }
    }
    for (required, path) in op.requires.iter().zip(s.evidence_sources()) {
        out.push(format!("Check private evidence {} from {path} against {}. This check sends no additional field.",required.group,guard(required)));
    }
    let mut guards = vec![];
    for (field, origin) in &op.origins {
        if s.inputs.contains_key(field)
            && (origin.code.is_some()
                || !origin.inputs.is_empty()
                || origin.trigger.is_some()
                || origin.alternative_settings.is_some())
        {
            guards.push(format!("{field} requires {}", guard(origin)));
        }
    }
    if let Some(key) = &op.exclusive_key {
        guards.push(format!("reserve the business key from {key}"));
    }
    for (result, input) in &op.correlates {
        guards.push(format!("{result} must match {input}"));
    }
    if !guards.is_empty() {
        out.push(format!("Safeguards at {at} — {}.", list(guards)));
    }
    if let Some(timer) = p.timers.get(&s.id) {
        out.push(if op.wait.is_some() {
            format!("The deadline is {}. At the deadline the flow reads the change once more. Take {} only if the register then answers that it is still open. The change stays open in the register.",deadline_terms(Some(timer.seconds),op),timer.id)
        } else {
            format!("The deadline is {}. Take {} only if the owner confirms expiry. Elapsed time alone does not settle the task.",deadline_terms(Some(timer.seconds),op),timer.id)
        });
    }
    if let Some(recheck) = p.rechecks.get(&s.id) {
        out.push(format!(
            "While {at} waits, the flow repeats {}.{} at most every {} and sends the same fields again. It goes on at {}. No answer, a refusal or any other answer leaves {at} open. {} If a decision came first, the decision counts.",
            p.id,
            recheck.step(),
            duration(recheck.seconds),
            exits(recheck),
            if op.wait.is_some() {
                "The change stays open in the register.".to_owned()
            } else {
                format!("The flow ends the open work at {} before it goes on.", op.recipient)
            }
        ));
    }
    let publishable = op
        .outputs
        .iter()
        .filter_map(|(key, f)| f.publish.then_some(key));
    out.push(format!(
        "Results at {at} — {}. Possible status codes are {}. Permitted for publication — {}.",
        fields(&op.outputs),
        list(op.outputs["status"].codes.iter()),
        list(publishable)
    ));
    out.push(recovery(op));
}

fn trigger(plan: &Plan, p: &Process) -> String {
    if let Some(schedule) = plan.schedule(&p.id) {
        return schedule.description();
    }
    let s = &p.steps[&p.start];
    s.reference
        .split_once('.')
        .and_then(|(alias, name)| {
            let c = plan.contracts.get(alias)?;
            let t = if s.kind == Kind::Event {
                c.events.get(name)
            } else {
                c.requests.get(name)
            }?;
            Some(format!("{}.{} version {}", c.provider, name, t.version))
        })
        .unwrap_or_else(|| s.reference.clone())
}

fn start(plan: &Plan, p: &Process) -> String {
    let source = trigger(plan, p);
    let detail = match p.steps[&p.start].kind {
        Kind::Callable => "The calling flow supplies its authority".into(),
        Kind::Event => format!("The signed event is {source}. Any human filing happens upstream"),
        _ if plan.schedule(&p.id).is_some() => source,
        _ => format!("The request is {source}"),
    };
    format!(
        "{} {detail}. Starting fields — {}.",
        plan.start_sentence(&p.id),
        fields(&p.input)
    )
}

fn authority(plan: &Plan, p: &Process) -> String {
    p.definition
        .as_service
        .as_ref()
        .map(|a| {
            format!(
                "Service role {} needs permission at {} for this work and any procedures it calls.",
                a.role,
                list(
                    a.products
                        .iter()
                        .map(|name| &plan.contracts[name.as_str()].provider)
                        .collect::<BTreeSet<_>>()
                )
            )
        })
        .unwrap_or_else(|| "No service role is declared.".to_owned())
}

fn route(p: &Process, s: &Step, edge: &str) -> String {
    let r = &p.routes[edge];
    let condition = if let Some(c) = &r.condition {
        format!("if {}, ", c.description())
    } else if let Some(codes) = s.exit_codes.get(edge) {
        format!("for the other covered codes ({}), ", list(codes.iter()))
    } else if s.default.as_deref() == Some(edge) {
        "otherwise, ".to_owned()
    } else {
        String::new()
    };
    format!("From {}, {condition}go to {}.", s.id, r.target)
}

fn ending(plan: &Plan, p: &Process, step: &Step) -> String {
    let Some(c) = plan.callable(&p.id) else {
        return if step.inputs.is_empty() {
            format!("End {} publishes no fields.", step.id)
        } else {
            format!(
                "End {} publishes {} to an authorized result reader.",
                step.id,
                mappings(plan, p, step)
            )
        };
    };
    let result = c
        .returns
        .iter()
        .find(|(id, _)| id.as_str() == step.id)
        .expect("checked return")
        .1;
    let returned = list(
        result
            .fields
            .iter()
            .map(|(name, field)| format!("{name} from {}", field.from)),
    );
    let private = list(
        result
            .sources
            .iter()
            .map(|(role, src)| format!("{role} from {}", src.step)),
    );
    format!(
        "Return {} to the caller with fields {returned}. Private evidence roles — {private}.",
        step.id
    )
}

fn waiting(s: &Step) -> String {
    match &s.wait {
        Some(Wait::Delay(seconds)) => format!("for {}", duration(*seconds)),
        Some(Wait::Instant(t)) => format!("until {t}"),
        Some(Wait::Field(path)) => format!("until the confirmed time from {path}"),
        None => "no wait".into(),
    }
}

fn describe(plan: &Plan, p: &Process, influences: &Influences<'_>, section: &mut ProcessSummary) {
    let mut out = vec![start(plan, p)];
    if p.definition.as_service.is_some() {
        out.push(authority(plan, p));
    }
    if let Some(c) = &plan.composition {
        if let Some(d) = c.deadlines_days.get(&p.id) {
            out.push(format!("The run deadline is {d} days after admission."));
        }
        if let Some(b) = c.bounds.get(&p.id) {
            out.push(format!(
                "At most {} steps and {} items per run. At most {} simultaneous {}.",
                b.steps,
                b.items,
                b.waits,
                if b.waits == 1 { "wait" } else { "waits" }
            ));
        }
    }
    if let Some(peaks) = plan.operation_peaks(&p.id) {
        for (reference, peak) in peaks.iter().filter(|(_, count)| **count > 1) {
            out.push(format!(
                "Up to {peak} requests to {reference} may be open at the same time."
            ));
        }
    }
    if let Some(work) = &p.work {
        out.push(format!("Local work is limited to {} rows, {} tests, {} table evaluations and {} bytes per run.",work.rows,work.predicates,work.tables,work.bytes));
    }
    out.extend(section.round_work());
    if section.maximum_requests == 0 {
        out.push("There are no external requests or effects to settle.".into());
    } else {
        out.push(format!("At most {} external requests and {} delivery attempts per run. Maximum requests by recipient — {}.",
            section.maximum_requests,section.maximum_attempts,list(section.recipients.iter().map(|(r,n)|format!("{r} {n}")))));
        out.push("The evidence window limits recovery. It does not establish a deletion date. Ask each recipient how long they keep the records.".into());
        out.push("On a stop, recipients keep information already shared and completed effects remain. An unconfirmed request may still take effect. Check with the original owner before retrying. A missing reply proves neither success nor failure.".into());
    }
    // A worklist orders the explanation, visiting each definition once. It
    // neither evaluates conditions nor unfolds a shared procedure at each use.
    let mut todo = VecDeque::from([&p.start]);
    let mut visited = BTreeSet::new();
    while let Some(id) = todo.pop_front() {
        if !visited.insert(id) {
            continue;
        }
        let s = &p.steps[id];
        match s.kind {
            Kind::Service | Kind::User => delivery(plan, p, s, &mut out),
            Kind::Fork => out.push(format!(
                "{id} starts all {} branches independently. Each must return once at {}.",
                s.outgoing.len(),
                s.reference
            )),
            Kind::Join => out.push(format!(
                "{id} continues once every branch of {} has returned.",
                s.reference
            )),
            Kind::Call => {
                let mode = match &s.control {
                    Some(crate::model::Control::Items {
                        source,
                        output,
                        concurrency,
                        ..
                    }) => {
                        let rows = &s.local_outputs[output];
                        let maximum_items = rows.maximum_items.expect("checked collection").get();
                        let maximum_bytes = rows.maximum_bytes.expect("checked collection").get();
                        format!(
                            " once per item from {source} in source order. The result holds up to {maximum_items} items and {maximum_bytes} bytes. At most {concurrency} items can be active, including waits"
                        )
                    }
                    Some(crate::model::Control::Repeat {
                        delay_days,
                        maximum,
                        while_outcome,
                        exhausted,
                    }) => format!(
                        " again only after {while_outcome}, with a delay of {delay_days} days between calls. After {maximum} attempts the same result becomes {exhausted}"
                    ),
                    None => String::new(),
                };
                out.push(format!(
                    "{id} calls {} with {}{mode}.",
                    s.reference,
                    mappings(plan, p, s)
                ));
            }
            Kind::Decide => out.push(format!(
                "{id} uses local table {} with {}. A calculation cannot grant approval.",
                s.reference,
                mappings(plan, p, s)
            )),
            Kind::Local => {
                let describe = |(name, op): (&String, &Transform)| {
                    let how = match op {
                        Transform::Project(_) => "project",
                        Transform::Filter(..) => "filter",
                        Transform::Any(..) => "test",
                        Transform::Count(..) => "count",
                        Transform::Flatten(f) => {
                            return format!(
                                "produce {name} with one row per {} member of {}, up to {} rows",
                                f.child, f.items, f.maximum_items
                            )
                        }
                    };
                    format!("{how} to produce {name}")
                };
                let operation = match s.local.as_ref().expect("checked calculation") {
                    Local::Prepare(ops) => list(ops.iter().map(describe)),
                    Local::Script(name) => format!(
                        "calculate {} using the packaged script {name}",
                        list(s.local_outputs.keys())
                    ),
                    Local::Each {
                        maximum_items,
                        calculations,
                        ..
                    } if !calculations.is_empty() => format!(
                        "map up to {maximum_items} items and for each item {}",
                        list(calculations.iter().map(describe))
                    ),
                    Local::Each { maximum_items, .. } => format!(
                        "map up to {maximum_items} items using {}",
                        if s.reference.is_empty() {
                            "a projection"
                        } else {
                            &s.reference
                        }
                    ),
                };
                out.push(format!(
                    "{id} uses {} to {operation} locally. No request is sent.",
                    mappings(plan, p, s)
                ));
            }
            Kind::Wait => {
                let period = waiting(s);
                out.push(format!("{id} waits {period}. The wait sends no request."));
            }
            Kind::End => out.push(ending(plan, p, s)),
            Kind::Request
            | Kind::Event
            | Kind::Callable
            | Kind::Split
            | Kind::Merge
            | Kind::Timer
            | Kind::Recheck => {}
        }
        out.extend(influences.statements(&p.id, id));
        let rounds = p.round_statement(s);
        for edge in &s.outgoing {
            if rounds.is_none() {
                out.push(route(p, s, edge));
            }
            todo.push_back(&p.routes[edge].target);
        }
        out.extend(rounds);
        todo.extend(p.events(id));
    }
    // Put escaped, explicitly attributed labels after all checked facts.
    for (id, label) in p
        .steps
        .iter()
        .map(|(id, s)| (id, &s.label))
        .chain(p.routes.iter().map(|(id, r)| (id, &r.label)))
    {
        if !label.is_empty() {
            out.push(format!(
                "Author's label for {id} (display only) — {label:?}"
            ));
        }
    }
    section.statements = out;
}

fn tables(plan: &Plan) -> Index<Vec<String>> {
    plan.decisions
        .iter()
        .map(|(id, d)| {
            let rows = d.rules.iter().map(|r| {
                let tests = list(r.tests.iter().map(|(name, t)| {
                    let condition = match t.trim() {
                        "-" => "any",
                        "null" => "missing",
                        t => t,
                    };
                    format!(
                        "{name} {}",
                        condition.split_whitespace().collect::<Vec<_>>().join(" ")
                    )
                }));
                if r.outputs.is_empty() {
                    format!(
                        "Rule {} matches {tests} and sets {} to {}.",
                        r.id, d.output, r.result
                    )
                } else {
                    // Only the declared literals from this row, never case data.
                    let cells = list(r.outputs.iter().map(|(name, v)| format!("{name} = {v}")));
                    format!(
                        "Rule {} matches {tests}. Its output cells are {cells}.",
                        r.id
                    )
                }
            });
            let rows = std::iter::once(d.explanation()).chain(rows).collect();
            (id.clone(), rows)
        })
        .collect()
}

// Resolve a simulated call path back to its checked use, including calls in
// shared procedures. An unknown path cannot support a no-update statement.
fn record_request(plan: &Plan, root: &str, path: &str, rounds: bool) -> Option<bool> {
    let mut p = plan.processes.get(root)?;
    let mut parts = path.split('/').peekable();
    while let Some(mut id) = parts.next() {
        // A round and a parallel branch stay in the same process. A
        // decorated call enters its target once for each pass or item.
        if rounds && parts.peek().is_some() {
            if let Some((site, _)) = id.split_once('[') {
                if p.rounds.contains_key(site) {
                    continue;
                }
                id = site;
            } else if p
                .routes
                .get(id)
                .is_some_and(|r| p.steps[&r.source].kind == Kind::Fork)
            {
                continue;
            }
        }
        let s = p.steps.get(id)?;
        if parts.peek().is_none() {
            let activity = dispatch(plan, s)?.1.activity;
            return Some(if rounds {
                activity.changes_register()
            } else {
                activity == Activity::RunRegistryAction
            });
        }
        if s.kind != Kind::Call {
            return None;
        }
        p = plan.processes.get(&s.reference)?;
    }
    None
}

fn examples(project: &Project) -> Index<ExampleOutcome> {
    let tested = project.test();
    let failed = tested
        .diagnostics
        .iter()
        .map(|d| &d.file)
        .collect::<BTreeSet<_>>();
    let mut outcomes = Index::new();
    for (file, e) in &project.examples {
        let process = e.process.as_str();
        let mut result = ExampleOutcome {
            process: process.to_owned(),
            matched: !failed.contains(file),
            end: None,
            record_update_requested: None,
            statements: vec![],
        };
        if let Some(run) = tested.examples.get(file) {
            if let Some(end) = &run.end {
                result.end = Some(end.clone());
                let rounds = project
                    .plan
                    .reachable(process)
                    .iter()
                    .any(|id| !project.plan.processes[*id].rounds.is_empty());
                result.record_update_requested = run.calls.iter().try_fold(false, |any, c| {
                    Some(any | record_request(&project.plan, process, &c.step, rounds)?)
                });
                let effect = match result.record_update_requested {
                    Some(true) => "a record update was requested",
                    Some(false) => "no record update was requested",
                    None => "record effects are unknown",
                };
                result
                    .statements
                    .push(format!("Simulated end {end}, {effect}."));
            } else {
                result
                    .statements
                    .push("The simulation did not reach an end.".into());
            }
            if let Some(expected) = &e.expect.disclosures {
                // Only actual paths and a fixed vocabulary can enter the
                // explanation, including when an example contains bogus keys.
                for (id, actual) in &run.disclosures {
                    if let Some(assertion) = expected.get(id) {
                        let assertion = json!(assertion);
                        let changed: Vec<_> = [
                            "recipient",
                            "purpose",
                            "fields",
                            "operation",
                            "settings",
                            "verifiedInitiator",
                        ]
                        .into_iter()
                        .filter(|key| actual[key] != assertion[key])
                        .collect();
                        if !changed.is_empty() {
                            result.statements.push(format!(
                                "Example disclosure mismatch at {id} for {}.",
                                list(changed)
                            ));
                        }
                    } else {
                        result.statements.push(format!("Example disclosure mismatch at {id}. The example omitted this delivery."));
                    }
                }
                if expected.keys().any(|id| !run.disclosures.contains_key(id)) {
                    result.statements.push(
                        "Example disclosure mismatch. An expected delivery was absent.".into(),
                    );
                }
            } else {
                result
                    .statements
                    .push("The example does not check disclosures.".into());
            }
        } else {
            result
                .statements
                .push("The example could not be simulated.".into());
        }
        result.statements.push(
            if result.matched {
                "The example matched."
            } else {
                "Check the failed assertions or simulation."
            }
            .into(),
        );
        outcomes.insert(file.clone(), result);
    }
    outcomes
}

#[derive(Default)]
struct Changes {
    risks: BTreeSet<String>,
    other: BTreeSet<String>,
}

impl Changes {
    fn note(&mut self, risk: bool, text: String) {
        if risk {
            self.risks.insert(text);
        } else {
            self.other.insert(text);
        }
    }

    fn delivery(&mut self, before: (&Plan, &Process, &Step), after: (&Plan, &Process, &Step)) {
        let (old, p, a) = before;
        let (new, q, b) = after;
        let (old_provider, left) = dispatch(old, a).expect("checked operation");
        let (provider, right) = dispatch(new, b).expect("checked operation");
        let at = format!("{}.{}", q.id, b.id);
        let recipient = &right.recipient;
        let sent = mappings(new, q, b);
        let context = format!("{at} to {recipient}");
        if left.recipient != right.recipient {
            self.note(
                true,
                format!(
                    "{at} changes recipient from {} to {recipient} for {}. Fields — {sent}.",
                    left.recipient, right.purpose
                ),
            );
        }
        if left.purpose != right.purpose {
            self.note(
                true,
                format!(
                    "{context} changes purpose from {} to {}. Fields — {sent}.",
                    left.purpose, right.purpose
                ),
            );
        }
        if old_provider != provider
            || a.reference.split_once('.').map(|x| x.1) != b.reference.split_once('.').map(|x| x.1)
            || left.activity != right.activity
        {
            self.note(true,format!("{context} changes dispatch from {old_provider} ({}) to {provider} ({}). Fields — {sent}.",effect(left),effect(right)));
        }
        let earlier = mappings(old, p, a);
        if json!(a.inputs) != json!(b.inputs) || earlier != sent {
            let wider = b
                .inputs
                .iter()
                .any(|(key, m)| json!(a.inputs.get(key)) != json!(m))
                || (a.inputs.len() == b.inputs.len() && earlier != sent);
            let detail = if earlier == sent {
                "A fixed input changed. Its value is withheld.".into()
            } else {
                format!("Previously {earlier}. Now {sent}.")
            };
            self.note(
                wider,
                format!("{context} changes the fields or their sources. {detail}"),
            );
        }
        self.selections(&context, &sent, left, right);
        self.safeguards(&context, a, b, left, right);
        let deadline = |p: &Process, s: &Step| p.timers.get(&s.id).map(|t| t.seconds);
        self.timing(&context, deadline(p, a), deadline(q, b), left, right);
        let (before, now) = (p.rechecks.get(&a.id), q.rechecks.get(&b.id));
        if before != now {
            let terms = |r: Option<&crate::Recheck>| {
                r.map_or("nothing ends the wait early".to_owned(), |r| {
                    format!("{}, read every {}", exits(r), duration(r.seconds))
                })
            };
            self.note(
                true,
                format!(
                    "{context} changes what ends the wait. Previously {}. Now {}.",
                    terms(before),
                    terms(now)
                ),
            );
        }
        self.results(&context, left, right);
    }

    fn selections(&mut self, context: &str, sent: &str, left: &Operation, right: &Operation) {
        for key in left
            .settings
            .keys()
            .chain(right.settings.keys())
            .collect::<BTreeSet<_>>()
        {
            let from = left.settings.get(key).map_or("unspecified", String::as_str);
            let to = right
                .settings
                .get(key)
                .map_or("unspecified", String::as_str);
            if from != to {
                let risk = match key.as_str() {
                    "expiryHours" => match (from.parse::<u32>(), to.parse::<u32>()) {
                        (Ok(x), Ok(y)) => y > x,
                        _ => true,
                    },
                    "evidence" => to != "delivered",
                    "version" | "locale" => false,
                    _ => true,
                };
                self.note(
                    risk,
                    format!("{context} changes {key} from {from} to {to}. Fields — {sent}."),
                );
            }
        }
        let old_effects = left
            .native
            .iter()
            .flat_map(|n| n.effects.iter())
            .collect::<BTreeSet<_>>();
        let effects = right
            .native
            .iter()
            .flat_map(|n| n.effects.iter())
            .collect::<BTreeSet<_>>();
        for id in effects.difference(&old_effects) {
            self.note(true, format!("{context} adds the declared effect {id}."));
        }
        for id in old_effects.difference(&effects) {
            self.note(false, format!("{context} no longer declares effect {id}."));
        }
        if json!(left.native) != json!(right.native) && old_effects == effects {
            self.note(
                left.native.is_some() && right.native.is_none(),
                format!("{context} changes the native owner mapping or its pinned revision."),
            );
        }
    }

    fn safeguards(
        &mut self,
        context: &str,
        a: &Step,
        b: &Step,
        left: &Operation,
        right: &Operation,
    ) {
        if a.initiator_source() != b.initiator_source()
            || json!(left.initiator) != json!(right.initiator)
        {
            self.note(
                left.initiator.is_some(),
                format!(
                    "{context} changes the verified initiator safeguard from {} to {}.",
                    a.initiator_source().unwrap_or("none"),
                    b.initiator_source().unwrap_or("none")
                ),
            );
        }
        if left.decision != right.decision {
            let lost = right.decision == Some(Gate::None);
            self.note(
                lost,
                if lost {
                    format!("{context} no longer demands an office decision.")
                } else {
                    format!("{context} now demands an office decision.")
                },
            );
        }
        let demands = |op: &Operation, name: &registry_platform_yaml::ExternalId| {
            op.decision == Some(Gate::Required)
                && op.inputs.contains_key(name.as_str())
                && !op.not_shown.contains(name)
        };
        let names = |op: &Operation,
                     test: &dyn Fn(&registry_platform_yaml::ExternalId) -> bool|
         -> Vec<String> {
            let named = op.not_shown.iter().filter(|name| test(name));
            named.map(ToString::to_string).collect()
        };
        for (wider, demand, hidden) in [
            (
                true,
                "no longer demands",
                names(right, &|n| demands(left, n)),
            ),
            (
                true,
                "does not demand",
                names(right, &|n| !demands(left, n) && !left.not_shown.contains(n)),
            ),
            (false, "now demands", names(left, &|n| demands(right, n))),
        ] {
            if hidden.is_empty() {
                continue;
            }
            self.note(
                wider,
                format!(
                    "{context} {demand} that the deciding office sees {}.",
                    list(hidden)
                ),
            );
        }
        let prerequisites = |s: &Step, op: &Operation| {
            list(
                op.requires
                    .iter()
                    .zip(s.evidence_sources())
                    .map(|(o, path)| format!("{} from {path} ({})", o.group, guard(o))),
            )
        };
        if json!(left.requires) != json!(right.requires)
            || a.evidence_sources() != b.evidence_sources()
            || a.source_names != b.source_names
        {
            let lost = left
                .requires
                .iter()
                .zip(a.evidence_sources())
                .any(|(o, path)| {
                    !right
                        .requires
                        .iter()
                        .zip(b.evidence_sources())
                        .any(|(n, s)| s == path && json!(o) == json!(n))
                });
            self.note(
                lost || a.source_names != b.source_names,
                format!(
                    "{context} changes private prerequisites. Previously {}. Now {}.",
                    prerequisites(a, left),
                    prerequisites(b, right)
                ),
            );
        }
        for key in left
            .origins
            .keys()
            .chain(right.origins.keys())
            .collect::<BTreeSet<_>>()
        {
            let (x, y) = (left.origins.get(key), right.origins.get(key));
            if json!(x) != json!(y) {
                self.note(x.is_some(),format!("{context} changes the origin guard on {key} from {} to {}. Check the complete input requirements.",list(x.map(guard)),list(y.map(guard))));
            }
        }
        if left.correlates != right.correlates || left.exclusive_key != right.exclusive_key {
            let binding = |op: &Operation| {
                format!(
                    "key {}, matching fields {}",
                    op.exclusive_key.as_deref().unwrap_or("none"),
                    list(op.correlates.iter().map(|(a, b)| format!("{a} to {b}")))
                )
            };
            let lost = left.exclusive_key.is_some() && left.exclusive_key != right.exclusive_key
                || left
                    .correlates
                    .iter()
                    .any(|(k, v)| right.correlates.get(k) != Some(v));
            self.note(
                lost,
                format!(
                    "{context} changes protection from {} to {}.",
                    binding(left),
                    binding(right)
                ),
            );
        }
    }

    fn timing(
        &mut self,
        context: &str,
        x: Option<u64>,
        y: Option<u64>,
        left: &Operation,
        right: &Operation,
    ) {
        if x != y
            || left.deadline_required != right.deadline_required
            || left.enforces_expiry != right.enforces_expiry
            || json!(left.permitted_deadline_seconds) != json!(right.permitted_deadline_seconds)
        {
            let lost = x.is_some_and(|v| y.is_none_or(|n| n > v))
                || left.deadline_required && !right.deadline_required
                || left.enforces_expiry && !right.enforces_expiry
                || left
                    .permitted_deadline_seconds
                    .as_ref()
                    .is_some_and(|times| {
                        right
                            .permitted_deadline_seconds
                            .as_ref()
                            .is_none_or(|now| now.iter().any(|v| !times.contains(v)))
                    });
            self.note(
                lost,
                format!(
                    "{context} changes the owner deadline. Previously {}. Now {}.",
                    deadline_terms(x, left),
                    deadline_terms(y, right)
                ),
            );
        }
        if json!(left.recovery) != json!(right.recovery) {
            let (x, y) = (&left.recovery, &right.recovery);
            let risk = x.maximum_attempts < y.maximum_attempts
                || x.evidence_seconds > y.evidence_seconds
                || !x.keeps_every_key && y.keeps_every_key
                || x.protection != Protection::None && x.protection != y.protection
                || x.settlement.is_some() && x.settlement != y.settlement;
            self.note(
                risk,
                format!(
                    "{context} changes recovery. Previously {} Now {}",
                    recovery(left),
                    recovery(right)
                ),
            );
        }
    }

    fn results(&mut self, context: &str, left: &Operation, right: &Operation) {
        for (name, f) in &right.outputs {
            if f.publish && left.outputs.get(name).is_none_or(|old| !old.publish) {
                self.note(true,format!("{context} newly permits publication of {name}. Check which ends actually return it."));
            }
        }
        if json!(left.outputs) != json!(right.outputs) || json!(left.inputs) != json!(right.inputs)
        {
            let added = right
                .outputs
                .keys()
                .any(|name| !left.outputs.contains_key(name));
            self.note(added,format!("{context} changes its field contract. Response fields were {}. Now {}. Check the input and result constraints.",fields(&left.outputs),fields(&right.outputs)));
        }
    }

    fn procedure(&mut self, old: &Plan, new: &Plan, q: &Process) {
        let id = &q.id;
        let earlier = old.processes.get(id);
        if let Some(p) = earlier {
            let b = &q.steps[&q.start];
            let a = &p.steps[&p.start];
            let (before, after) = (&p.definition.callers, &q.definition.callers);
            let wider = after.as_ref().is_some_and(|c| c.widens(before.as_ref()));
            let narrower = before.as_ref().is_some_and(|c| c.widens(after.as_ref()));
            if wider || narrower {
                self.note(
                    wider,
                    format!(
                        "{id} changes who can start it. Previously {} Now {}",
                        old.start_sentence(id),
                        new.start_sentence(id)
                    ),
                );
            }
            let before = authority(old, p);
            let after = authority(new, q);
            if before != after {
                self.note(
                    q.definition.as_service.is_some(),
                    format!("{id} changes service authority. Previously {before} Now {after}"),
                );
            }
            if a.kind != b.kind
                || trigger(old, p) != trigger(new, q)
                || json!(p.input) != json!(q.input)
            {
                self.note(
                    true,
                    format!(
                        "{id} changes the start or accepted fields from {} ({}) to {} ({}).",
                        trigger(old, p),
                        fields(&p.input),
                        trigger(new, q),
                        fields(&q.input)
                    ),
                );
            }
            let deadline = |plan: &Plan| {
                plan.composition
                    .as_ref()
                    .and_then(|c| c.deadlines_days.get(id).copied())
            };
            let (x, y) = (deadline(old), deadline(new));
            if x != y {
                self.note(
                    x.is_some_and(|n| y.is_none_or(|d| d > n)),
                    format!(
                        "{id} changes the run deadline in days from {} to {}.",
                        list(x),
                        list(y)
                    ),
                );
            }
            for (key, rule) in &q.rounds {
                let limit = rule.maximum_rounds;
                if let Some(before) = p.rounds.get(key) {
                    let previous = before.maximum_rounds;
                    if previous != limit {
                        self.note(
                            limit > previous,
                            format!(
                                "{id}.{key} changes the round limit from {previous} to {limit}."
                            ),
                        );
                    }
                    if before.exhausted != rule.exhausted {
                        self.note(
                            true,
                            format!(
                                "{id}.{key} changes the exit after the last round from {} to {}.",
                                before.exhausted, rule.exhausted
                            ),
                        );
                    }
                } else {
                    self.note(true, format!("{id}.{key} now allows up to {limit} rounds."));
                }
            }
            for key in p.rounds.keys().filter(|key| !q.rounds.contains_key(*key)) {
                self.note(false, format!("{id}.{key} no longer allows another round."));
            }
            for (key, s) in &p.steps {
                if q.steps
                    .get(key)
                    .is_none_or(|current| current.kind != s.kind)
                {
                    let old_work = dispatch(old, s)
                        .map(|(_, op)| {
                            format!(
                                "The earlier request to {} for {} is removed.",
                                op.recipient, op.purpose
                            )
                        })
                        .unwrap_or_else(|| "The earlier step is removed.".into());
                    self.note(
                        matches!(s.kind, Kind::User | Kind::Split | Kind::Wait),
                        format!("{id}.{key} — {old_work} Check any safeguards it supplied."),
                    );
                }
            }
            for (key, r) in &p.routes {
                let before = route(p, &p.steps[&r.source], key);
                let after = q
                    .routes
                    .get(key)
                    .map(|e| route(q, &q.steps[&e.source], key));
                if Some(&before) != after.as_ref() {
                    // The default route of a split has a condition too: all others fail.
                    self.note(
                        r.condition.is_some() || p.steps[&r.source].kind == Kind::Split,
                        format!(
                            "{id} changes route {key}. Previously {before} Now {}",
                            after.as_deref().unwrap_or("removed.")
                        ),
                    );
                } else if q.routes[key].label != r.label {
                    self.note(
                        false,
                        format!("{id} changes the display label for route {key}."),
                    );
                }
            }
            for (key, r) in &q.routes {
                if !p.routes.contains_key(key) {
                    self.note(
                        false,
                        format!(
                            "{id} adds route {key}. {}",
                            route(q, &q.steps[&r.source], key)
                        ),
                    );
                }
            }
        } else {
            self.note(new.callable(id).is_none(), format!("Added procedure {id}."));
        }
        for (key, s) in &q.steps {
            let previous = earlier.and_then(|p| Some((p, p.steps.get(key)?)));
            if let Some((p, a)) = previous {
                if s.label != a.label {
                    self.note(false, format!("{id}.{key} has a different display label."));
                }
                if s.kind == Kind::End && a.kind == Kind::End {
                    let (x, y) = (ending(old, p, a), ending(new, q, s));
                    if x != y {
                        let risk = s
                            .inputs
                            .iter()
                            .any(|(name, m)| json!(a.inputs.get(name)) != json!(m));
                        self.note(
                            risk,
                            format!("{id} changes publication or returns. Previously {x} Now {y}"),
                        );
                    }
                }
                if a.wait != s.wait {
                    self.note(
                        s.wait.is_none(),
                        format!(
                            "{id}.{key} changes the wait from {} to {}.",
                            waiting(a),
                            waiting(s)
                        ),
                    );
                }
                if matches!(s.kind, Kind::Call | Kind::Local | Kind::Decide)
                    && (a.reference != s.reference
                        || json!(a.inputs) != json!(s.inputs)
                        || json!(a.local) != json!(s.local))
                {
                    self.note(
                        s.kind == Kind::Call,
                        format!("{id}.{key} changes a call or local calculation and its inputs."),
                    );
                }
            } else if s.kind == Kind::End {
                self.note(
                    !s.inputs.is_empty(),
                    format!("{id} adds an end. {}", ending(new, q, s)),
                );
            }
            if let Some((provider, op)) = dispatch(new, s) {
                if let Some((p, a)) = previous.filter(|(_, a)| dispatch(old, a).is_some()) {
                    self.delivery((old, p, a), (new, q, s));
                } else {
                    self.note(
                        true,
                        format!(
                            "{id}.{key} adds a request to {} for {}. {provider} {}. Fields — {}.",
                            op.recipient,
                            op.purpose,
                            effect(op),
                            mappings(new, q, s)
                        ),
                    );
                }
            }
        }
    }
}

// Retain the old diff's sections, dependencies, rules, routes, and checked
// disclosures. Never copy an authored expectation key, a response, or an
// execution value into the returned object, including its Debug form.
fn safe_review(mut diff: Review, changes: &mut Changes) -> Review {
    for (file, pair) in &mut diff.examples {
        changes.note(false, format!("Simulated example changed — {file}."));
        for side in ["before", "after"] {
            if let Some(run) = pair[side].as_object_mut() {
                run.retain(|key, _| {
                    matches!(key.as_str(), "end" | "route" | "rule" | "disclosures")
                });
            }
        }
    }
    for (file, pair) in &mut diff.expectations {
        let before = &pair["before"];
        let after = &pair["after"];
        let categories: Vec<_> = [
            "disclosures",
            "calls",
            "route",
            "values",
            "output",
            "rule",
            "end",
        ]
        .into_iter()
        .filter(|key| before[key] != after[key])
        .collect();
        if categories.contains(&"disclosures") {
            let lost = !before["disclosures"].is_null() && after["disclosures"].is_null();
            changes.note(
                lost,
                format!(
                    "The disclosure expectation in {file} {}. This changes an example check only.",
                    if lost { "was removed" } else { "changed" }
                ),
            );
        }
        changes.note(
            false,
            format!(
                "Expected results changed in {file} — {}.",
                list(&categories)
            ),
        );
        let details = |v: &Value| json!({"present":!v.is_null(),"checksDisclosures":v.get("disclosures").is_some()});
        *pair = json!({"before":details(before),"after":details(after),"changed":categories});
    }
    fn withhold(v: &mut Value) {
        match v {
            Value::Object(m) if m.len() == 1 && m.get("value").is_some_and(Value::is_string) => {
                m.insert("value".into(), json!("[fixed value withheld]"));
            }
            Value::Object(m) => {
                m.retain(|_, v| !v.is_null());
                for item in m.values_mut() {
                    withhold(item);
                }
            }
            Value::Array(items) => items.iter_mut().for_each(withhold),
            _ => {}
        }
    }
    for pair in diff
        .processes
        .values_mut()
        .chain(diff.changes.values_mut())
        .chain(diff.decisions.values_mut())
        .chain(diff.examples.values_mut())
    {
        withhold(pair);
    }
    diff
}

/// Describe the entire checked proposal. Passing no prior project is an
/// explicit first review. Loading and approving either version are separate.
pub fn proposal(project: &Project, prior: Option<&Project>) -> Result<Proposal, Errors> {
    let digest = project.digest()?;
    let baseline_digest = prior.map(Project::digest).transpose()?;
    let plan = &project.plan;
    let influences = Influences::of(plan);
    let mut summary = plan.owner_summary(None);
    for (id, section) in summary.services.iter_mut().chain(&mut summary.procedures) {
        describe(plan, &plan.processes[id], &influences, section);
    }
    let decisions = tables(plan);
    let mut delta = Changes::default();
    let review = prior.map(|previous| {
        let old=&previous.plan;
        delta.other.extend(plan.affected_procedures(old, false));
        let earlier_influences = Influences::of(old);
        for p in plan.processes.values() {
            delta.procedure(old,plan,p);
            for (risk, text) in influences.changes(&earlier_influences, &p.id) {
                delta.note(risk, text);
            }
        }
        for id in old.processes.keys().filter(|id|!plan.processes.contains_key(*id)) {
            delta.note(false,format!("Removed procedure {id}."));
        }
        let review=safe_review(project.review(previous),&mut delta);
        let earlier=tables(old);
        for id in review.decisions.keys() {
            if earlier.get(id)==decisions.get(id) {
                delta.note(false,format!("A display label or file for local table {id} changed."));
            } else {
                let users=plan.processes.values().filter(|p|{
                    p.steps.values().any(|s|s.reference==*id && matches!(s.kind,Kind::Decide|Kind::Local))
                });
                let uses=list(users.map(|p| &p.id));
                delta.note(false,format!("Local table {id} changed. Current users — {uses}."));
            }
        }
        for id in &review.contracts {
            delta.note(false,format!("The provider export for connection {id} changed. Verify the new pin independently."));
        }
        if delta.risks.is_empty() && delta.other.is_empty() && baseline_digest.as_ref()!=Some(&digest) {
            delta.note(false,"The package digest changed. Review the source and metadata differences.".into());
        }
        review
    });
    Ok(Proposal {
        digest,
        baseline_digest,
        baseline_note: prior.map(|_| BASELINE),
        widenings: delta.risks.into_iter().collect(),
        changes: delta.other.into_iter().collect(),
        summary,
        decisions,
        examples: examples(project),
        review,
    })
}

// SPDX-License-Identifier: Apache-2.0
//! Assertions that an offline command and the runtime refuse the same input.
//!
//! An operator trusts a check or a plan because the runtime, or apply, will
//! answer the same. These helpers try both on the same input and fail where
//! one accepts what the other refuses.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use jsonschema::{Draft, JSONSchema};
use registry_platform_yaml::{Diagnostic, Severity};
use serde_json::{json, Map, Value};

/// The error codes one side answered. An empty set accepts the input.
pub type Refusals = BTreeSet<String>;

/// The codes `diagnostics` refuse with. A warning refuses nothing.
#[must_use]
pub fn refusals(diagnostics: &[Diagnostic]) -> Refusals {
    diagnostics
        .iter()
        .filter(|found| found.severity == Severity::Error)
        .map(|found| found.code.clone())
        .collect()
}

/// A committed YAML or JSON document, as the value a test changes.
///
/// # Panics
///
/// When `path` is no readable document.
#[must_use]
#[allow(
    clippy::disallowed_methods,
    reason = "a test reads a committed example to build its input; it reads no operator configuration"
)]
pub fn example_document(path: &Path) -> Value {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_norway::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Write `document` as `runtime.yaml` below `directory`. Each thread has a
/// file of its own, because the documents are tried on every core.
///
/// # Panics
///
/// When `directory` cannot hold the file.
#[must_use]
pub fn write_document(directory: &Path, document: &Value) -> PathBuf {
    let thread = format!("{:?}", std::thread::current().id());
    let thread = thread.replace(|letter: char| !letter.is_ascii_digit(), "");
    let directory = directory.join(format!("thread-{thread}"));
    let path = directory.join("runtime.yaml");
    // A caller may have made the last one read-only.
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir_all(&directory)
        .and_then(|()| std::fs::write(&path, document.to_string()))
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    path
}

/// What `answer` gives for each item, in their order, asked on every core.
fn answer_all<T: Sync, A: Send>(items: &[T], answer: impl Fn(&T) -> A + Sync) -> Vec<A> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut answers = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return answers;
            };
            answers.push((index, answer(item)));
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let mut answers = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .flat_map(|worker| match worker.join() {
                Ok(answers) => answers,
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect::<Vec<_>>()
    });
    answers.sort_by_key(|(index, _)| *index);
    answers.into_iter().map(|(_, answer)| answer).collect()
}

/// How the offline check reads `${NAME}` expressions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expressions {
    /// Filled from the environment, as the runtime fills them.
    Filled,
    /// Left as written, for a check that runs away from the deployment.
    Deferred,
}

/// Texts that some rule may read: an address, a path, a URL, a reference.
const TEXTS: [&str; 10] = [
    "",
    "other",
    "relative/path",
    "/absolute/path",
    "0.0.0.0:8080",
    "127.0.0.1:0",
    "10.0.0.8:9443",
    "http://service.example.test/path",
    "https://service.example.test/path",
    "secret:file/other",
];

/// The code of an expression written where no expression may be.
const EXPRESSION_NOT_ALLOWED: &str = "config.substitution-not-allowed";

/// Require the offline check of a runtime document to answer as the runtime
/// does, on `valid` and on every small change to it.
///
/// The changes come from the document and its published `schema`, so a new
/// member or value is tried without a new test: each member is removed, set
/// to every value of its `enum`, and set to the other texts of the document,
/// and each member the schema allows and the document leaves out is added.
/// On each, both sides accept, or both refuse and the check reports the code
/// the runtime stopped at.
///
/// Then each text of `valid` becomes a `${NAME}` expression, and a check that
/// leaves expressions unread must not refuse it: the value the operator fills
/// in is the valid one. The same is tried beside each member that `valid`
/// leaves out, added with the first value the runtime accepts.
///
/// `runtime` loads a document as the serving process does, up to the first
/// use of a secret or the network. `offline` is the check command's function.
///
/// # Panics
///
/// When `valid` is refused, when nothing is refused, or listing every
/// disagreement.
pub fn assert_check_matches_startup(
    valid: &Value,
    schema: &Value,
    runtime: impl Fn(&Value) -> Refusals + Sync,
    offline: impl Fn(&Value, Expressions) -> Refusals + Sync,
) {
    let accepted = runtime(valid);
    assert!(
        accepted.is_empty(),
        "the runtime refuses the valid document: {accepted:?}"
    );
    let mut problems = Vec::new();
    let mut refused = 0;
    let mut accepted = vec![(String::new(), valid.clone())];
    let mut tried_beside = BTreeSet::new();
    let changes = changes(valid, schema);
    let tried = changes.len();
    let answers = answer_all(&changes, |change| {
        let filled = offline(&change.document, Expressions::Filled);
        (runtime(&change.document), filled)
    });
    for (change, (runtime, offline)) in changes.into_iter().zip(answers) {
        let Change {
            change,
            document,
            added,
        } = change;
        refused += usize::from(!runtime.is_empty());
        if runtime.is_empty() != offline.is_empty() || !runtime.is_subset(&offline) {
            problems.push(format!(
                "{change}: the runtime answers {runtime:?}, the check answers {offline:?}"
            ));
        } else if runtime.is_empty() && added.is_some_and(|added| tried_beside.insert(added)) {
            accepted.push((format!("{change}, "), document));
        }
    }
    let mut expressions = Vec::new();
    for (change, document) in &accepted {
        for pointer in texts(document) {
            let document = with(document, &pointer, json!("${REGISTRY_REFUSAL_PARITY}"));
            expressions.push((format!("{change}{pointer}"), document));
        }
    }
    let deferred = expressions.len();
    let answers = answer_all(&expressions, |(_, document)| {
        offline(document, Expressions::Deferred)
    });
    for ((change, _), offline) in expressions.iter().zip(answers) {
        if offline.iter().any(|code| code != EXPRESSION_NOT_ALLOWED) {
            problems.push(format!(
                "{change} as an expression: the check refuses a value it did not read: {offline:?}"
            ));
        }
    }
    println!(
        "{tried} changes tried, {refused} refused by the runtime, {deferred} expressions tried"
    );
    assert!(refused > 0, "the runtime refused no change to the document");
    assert!(
        problems.is_empty(),
        "the check and the runtime disagree. Make both call one function, or add the missing \
         rule to the other side:\n{}",
        listed(&problems)
    );
}

/// What a plan and an apply answered on the same database, for one refusal.
#[derive(Clone, Debug)]
pub struct Planned {
    pub plan: Refusals,
    pub apply: Refusals,
}

/// One way a plan and an apply treat a refusal code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanRule {
    /// Apply refuses with this code, so the plan names it.
    BothRefuse,
    /// The plan names it and apply corrects it.
    ApplyRepairs,
}

/// Require a plan and an apply to agree about `code` on a database arranged to
/// raise it. A test that calls this for every code of an exhaustive `match`
/// makes a new refusal of apply fail to compile until the plan is tried on it.
///
/// # Panics
///
/// When the two disagree about `code`, or apply refuses with a code the plan
/// did not name.
pub fn assert_plan_names_refusal(code: &str, rule: PlanRule, answered: &Planned) {
    let Planned { plan, apply } = answered;
    assert!(
        plan.contains(code),
        "the plan does not name {code}: it answers {plan:?}, and apply answers {apply:?}"
    );
    match rule {
        PlanRule::BothRefuse => {
            assert!(
                apply.contains(code),
                "apply does not refuse with {code}: it answers {apply:?}, and the plan {plan:?}"
            );
            assert!(
                apply.is_subset(plan),
                "apply refuses with codes the plan does not name: {apply:?}, and the plan {plan:?}"
            );
        }
        PlanRule::ApplyRepairs => assert!(
            apply.is_empty(),
            "apply does not repair {code}: it answers {apply:?}"
        ),
    }
}

fn listed(problems: &[String]) -> String {
    const SHOWN: usize = 40;
    let mut text = String::new();
    for problem in problems.iter().take(SHOWN) {
        let _ = writeln!(text, "- {problem}");
    }
    if problems.len() > SHOWN {
        let _ = writeln!(text, "- and {} more", problems.len() - SHOWN);
    }
    text
}

/// One changed document.
struct Change {
    /// What was changed.
    change: String,
    document: Value,
    /// The pointer of the member it adds, when the valid document leaves it out.
    added: Option<String>,
}

/// Every changed document.
fn changes(valid: &Value, schema: &Value) -> Vec<Change> {
    let samples = Samples::new(valid, schema);
    let mut changed: Vec<Change> = Vec::new();
    let mut seen = BTreeSet::from([valid.to_string()]);
    let mut add = |change: String, document: Value, added: Option<&str>| {
        if seen.insert(document.to_string()) {
            changed.push(Change {
                change,
                document,
                added: added.map(str::to_owned),
            });
        }
    };
    let mut members = Vec::new();
    walk(valid, String::new(), &[schema], schema, &mut members);
    for (pointer, value, schemas) in &members {
        if !pointer.is_empty() {
            add(format!("{pointer} removed"), without(valid, pointer), None);
            for sample in samples.of(schemas, value) {
                add(
                    format!("{pointer} set to {sample}"),
                    with(valid, pointer, sample),
                    None,
                );
            }
        }
        let Value::Object(present) = value else {
            continue;
        };
        for (name, member) in properties(schemas, schema) {
            if present.contains_key(&name) {
                continue;
            }
            let pointer = format!("{pointer}/{}", escape(&name));
            for sample in samples.of(&member, &Value::Null) {
                add(
                    format!("{pointer} added as {sample}"),
                    with(valid, &pointer, sample),
                    Some(&pointer),
                );
            }
        }
    }
    changed
}

/// Values to try at a member.
struct Samples<'a> {
    root: &'a Value,
    texts: Vec<String>,
    /// Each schema compiled once, by its address in `root`.
    compiled: RefCell<BTreeMap<*const Value, Option<JSONSchema>>>,
}

impl<'a> Samples<'a> {
    fn new(valid: &Value, root: &'a Value) -> Self {
        let mut all: Vec<String> = TEXTS.iter().map(|text| (*text).to_owned()).collect();
        for pointer in texts(valid) {
            let text = valid.pointer(&pointer).and_then(Value::as_str);
            all.extend(text.map(str::to_owned));
        }
        let mut seen = BTreeSet::new();
        all.retain(|text| seen.insert(text.clone()));
        Self {
            root,
            texts: all,
            compiled: RefCell::default(),
        }
    }

    /// The values `schemas` accepts, among those made for its types.
    fn of(&self, schemas: &[&Value], present: &Value) -> Vec<Value> {
        let mut samples = Vec::new();
        for schema in schemas {
            for value in self.made(schema, 0) {
                if !samples.contains(&value) && self.accepts(schema, &value) {
                    samples.push(value);
                }
            }
        }
        match present {
            Value::Array(_) => samples.push(json!([])),
            Value::Object(_) => samples.push(json!({})),
            _ => {}
        }
        samples
    }

    fn accepts(&self, schema: &Value, value: &Value) -> bool {
        let mut compiled = self.compiled.borrow_mut();
        compiled
            .entry(std::ptr::from_ref(schema))
            .or_insert_with(|| {
                let mut whole = schema.clone();
                if let (Value::Object(whole), Some(definitions)) =
                    (&mut whole, self.root.get("$defs"))
                {
                    whole.insert("$defs".to_owned(), definitions.clone());
                }
                JSONSchema::options()
                    .with_draft(Draft::Draft202012)
                    .compile(&whole)
                    .ok()
            })
            .as_ref()
            .is_some_and(|schema| schema.is_valid(value))
    }

    fn made(&self, schema: &Value, depth: usize) -> Vec<Value> {
        if depth > 4 {
            return Vec::new();
        }
        if let Some(Value::Array(values)) = schema.get("enum") {
            return values.clone();
        }
        if let Some(value) = schema.get("const") {
            return vec![value.clone()];
        }
        let branches = branches(schema, self.root);
        if !branches.is_empty() {
            return branches
                .into_iter()
                .flat_map(|branch| self.made(branch, depth + 1))
                .collect();
        }
        let types: Vec<&str> = match schema.get("type") {
            Some(Value::String(one)) => vec![one],
            Some(Value::Array(many)) => many.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        types
            .into_iter()
            .flat_map(|kind| self.of_type(kind, schema, depth))
            .collect()
    }

    fn of_type(&self, kind: &str, schema: &Value, depth: usize) -> Vec<Value> {
        match kind {
            "boolean" => vec![json!(true), json!(false)],
            "integer" | "number" => ["minimum", "maximum"]
                .into_iter()
                .filter_map(|bound| schema.get(bound).cloned())
                .chain([json!(1)])
                .collect(),
            "string" => self.texts.iter().map(|text| json!(text)).collect(),
            "array" => match schema.get("items") {
                Some(items) => self
                    .first_accepted(items, depth)
                    .into_iter()
                    .map(|item| json!([item]))
                    .collect(),
                None => Vec::new(),
            },
            "object" => {
                let mut made = self.entries(schema, depth);
                made.push(self.required(schema, depth));
                made
            }
            _ => Vec::new(),
        }
    }

    /// A mapping with its required members only.
    fn required(&self, schema: &Value, depth: usize) -> Value {
        let mut members = Map::new();
        let required = schema.get("required").and_then(Value::as_array);
        for name in required.into_iter().flatten().filter_map(Value::as_str) {
            let member = schema.get("properties").and_then(|all| all.get(name));
            if let Some(value) = member.and_then(|member| self.first_accepted(member, depth)) {
                members.insert(name.to_owned(), value);
            }
        }
        Value::Object(members)
    }

    /// For a mapping whose names the author chooses, one entry under each text.
    fn entries(&self, schema: &Value, depth: usize) -> Vec<Value> {
        let entry = schema
            .get("additionalProperties")
            .filter(|entry| entry.is_object())
            .and_then(|entry| self.first_accepted(entry, depth));
        entry
            .into_iter()
            .flat_map(|entry| self.texts.iter().map(move |name| json!({name: entry})))
            .collect()
    }

    fn first_accepted(&self, schema: &Value, depth: usize) -> Option<Value> {
        self.made(schema, depth + 1)
            .into_iter()
            .filter(|value| *value != json!(""))
            .find(|value| self.accepts(schema, value))
    }
}

/// The schemas a schema stands for or chooses between.
fn branches<'a>(schema: &'a Value, root: &'a Value) -> Vec<&'a Value> {
    let referred = schema
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|reference| root.pointer(reference.strip_prefix('#')?));
    let choices = ["allOf", "anyOf", "oneOf"]
        .into_iter()
        .filter_map(|word| schema.get(word).and_then(Value::as_array))
        .flatten();
    referred.into_iter().chain(choices).collect()
}

/// `schemas` and every schema they stand for.
fn resolved<'a>(schemas: &[&'a Value], root: &'a Value) -> Vec<&'a Value> {
    let mut all: Vec<&Value> = schemas.to_vec();
    let mut next = 0;
    while next < all.len() {
        for branch in branches(all[next], root) {
            if !all.iter().any(|known| std::ptr::eq(*known, branch)) {
                all.push(branch);
            }
        }
        next += 1;
    }
    all
}

fn properties<'a>(schemas: &[&'a Value], root: &'a Value) -> Vec<(String, Vec<&'a Value>)> {
    let mut found: Vec<(String, Vec<&Value>)> = Vec::new();
    for schema in resolved(schemas, root) {
        let Some(Value::Object(properties)) = schema.get("properties") else {
            continue;
        };
        for (name, member) in properties {
            match found.iter_mut().find(|(known, _)| known == name) {
                Some((_, members)) => members.push(member),
                None => found.push((name.clone(), vec![member])),
            }
        }
    }
    found
}

/// Every member of `value`, with the schemas that describe it.
fn walk<'a>(
    value: &'a Value,
    pointer: String,
    schemas: &[&'a Value],
    root: &'a Value,
    members: &mut Vec<(String, &'a Value, Vec<&'a Value>)>,
) {
    members.push((pointer.clone(), value, schemas.to_vec()));
    let all = resolved(schemas, root);
    match value {
        Value::Object(entries) => {
            let named = properties(schemas, root);
            for (name, entry) in entries {
                let below: Vec<&Value> = match named.iter().find(|(known, _)| known == name) {
                    Some((_, members)) => members.clone(),
                    None => all
                        .iter()
                        .filter_map(|schema| schema.get("additionalProperties"))
                        .collect(),
                };
                walk(
                    entry,
                    format!("{pointer}/{}", escape(name)),
                    &below,
                    root,
                    members,
                );
            }
        }
        Value::Array(items) => {
            let below: Vec<&Value> = all
                .iter()
                .filter_map(|schema| schema.get("items"))
                .collect();
            for (index, item) in items.iter().enumerate() {
                walk(item, format!("{pointer}/{index}"), &below, root, members);
            }
        }
        _ => {}
    }
}

/// The pointer of every text in `value`.
fn texts(value: &Value) -> Vec<String> {
    let mut members = Vec::new();
    walk(value, String::new(), &[], &Value::Null, &mut members);
    members
        .into_iter()
        .filter(|(_, value, _)| value.is_string())
        .map(|(pointer, ..)| pointer)
        .collect()
}

fn escape(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

fn with(document: &Value, pointer: &str, value: Value) -> Value {
    let mut changed = document.clone();
    let (parent, name) = pointer.rsplit_once('/').expect("a member pointer");
    let name = name.replace("~1", "/").replace("~0", "~");
    match changed.pointer_mut(parent).expect("the parent is present") {
        Value::Object(members) => {
            members.insert(name, value);
        }
        Value::Array(items) => items[name.parse::<usize>().expect("an index")] = value,
        _ => unreachable!("a parent holds members"),
    }
    changed
}

fn without(document: &Value, pointer: &str) -> Value {
    let mut changed = document.clone();
    let (parent, name) = pointer.rsplit_once('/').expect("a member pointer");
    let name = name.replace("~1", "/").replace("~0", "~");
    match changed.pointer_mut(parent).expect("the parent is present") {
        Value::Object(members) => {
            members.remove(&name);
        }
        Value::Array(items) => {
            items.remove(name.parse().expect("an index"));
        }
        _ => unreachable!("a parent holds members"),
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Value {
        json!({
            "type": "object",
            "required": ["mode", "issuer"],
            "additionalProperties": false,
            "properties": {
                "mode": {"enum": ["open", "closed"]},
                "issuer": {"$ref": "#/$defs/url"},
                "proxy": {"anyOf": [{"$ref": "#/$defs/url"}, {"type": "null"}]},
            },
            "$defs": {"url": {"type": "string", "pattern": "^https?://"}},
        })
    }

    fn valid() -> Value {
        json!({"mode": "open", "issuer": "https://identity.example.test"})
    }

    /// The runtime refuses a proxy in closed mode.
    fn runtime(document: &Value) -> Refusals {
        let mut found = Refusals::new();
        if document.get("proxy").is_some() {
            found.insert("proxy".to_owned());
        }
        if document.get("mode").is_none() || document.get("issuer").is_none() {
            found.insert("missing".to_owned());
        }
        found
    }

    #[test]
    fn accepts_a_check_that_answers_as_the_runtime() {
        assert_check_matches_startup(&valid(), &schema(), runtime, |document, _| {
            runtime(document)
        });
    }

    #[test]
    fn changes_reach_removed_replaced_and_absent_members() {
        let named: Vec<String> = changes(&valid(), &schema())
            .into_iter()
            .map(|change| change.change)
            .collect();
        for change in [
            "/mode removed",
            "/mode set to \"closed\"",
            "/issuer set to \"http://service.example.test/path\"",
            "/proxy added as \"https://identity.example.test\"",
        ] {
            assert!(
                named.iter().any(|name| name == change),
                "{change}: {named:?}"
            );
        }
        // A text the schema refuses tries the schema only.
        assert!(!named
            .iter()
            .any(|name| name.contains("/issuer set to \"other\"")));
    }

    #[test]
    #[should_panic(expected = "/proxy added as")]
    fn refuses_a_check_that_lacks_a_rule() {
        assert_check_matches_startup(&valid(), &schema(), runtime, |document, _| {
            let mut found = runtime(document);
            found.remove("proxy");
            found
        });
    }

    #[test]
    #[should_panic(expected = "the check answers {\"other\"}")]
    fn refuses_a_check_that_names_another_code() {
        assert_check_matches_startup(&valid(), &schema(), runtime, |document, _| {
            let found = runtime(document);
            if found.contains("proxy") {
                return Refusals::from(["other".to_owned()]);
            }
            found
        });
    }

    #[test]
    #[should_panic(expected = "/issuer as an expression")]
    fn refuses_a_check_that_judges_an_unread_expression() {
        assert_check_matches_startup(&valid(), &schema(), runtime, |document, expressions| {
            if expressions == Expressions::Deferred && document["issuer"] != valid()["issuer"] {
                return Refusals::from(["issuer".to_owned()]);
            }
            runtime(document)
        });
    }

    /// The runtime admits a listed client only. A check that left the list of
    /// clients unread must not say that a client is missing from it.
    #[test]
    #[should_panic(expected = "/keys added as {\"desk\":\"desk\"}, /clients/0 as an expression")]
    fn refuses_a_check_that_compares_an_added_member_with_an_unread_expression() {
        let name = json!({"type": "string", "minLength": 1});
        let schema = json!({"type": "object", "properties": {
            "clients": {"type": "array", "items": name},
            "keys": {"type": "object", "additionalProperties": {"enum": ["desk"]}},
        }});
        let judged = |document: &Value| {
            let listed = document["clients"].as_array().cloned().unwrap_or_default();
            let keys = document["keys"].as_object().cloned().unwrap_or_default();
            keys.keys()
                .filter(|name| !listed.contains(&json!(name)))
                .map(|_| "unlisted".to_owned())
                .collect::<Refusals>()
        };
        assert_check_matches_startup(
            &json!({"clients": ["desk"]}),
            &schema,
            judged,
            |document, _| judged(document),
        );
    }

    fn answered(plan: &[&str], apply: &[&str]) -> Planned {
        let set = |codes: &[&str]| codes.iter().map(|code| (*code).to_owned()).collect();
        Planned {
            plan: set(plan),
            apply: set(apply),
        }
    }

    #[test]
    fn accepts_a_plan_that_names_what_apply_refuses_or_repairs() {
        assert_plan_names_refusal("a", PlanRule::BothRefuse, &answered(&["a", "b"], &["a"]));
        assert_plan_names_refusal("a", PlanRule::ApplyRepairs, &answered(&["a"], &[]));
    }

    #[test]
    #[should_panic(expected = "the plan does not name a")]
    fn refuses_a_plan_that_is_silent() {
        assert_plan_names_refusal("a", PlanRule::BothRefuse, &answered(&[], &["a"]));
    }

    #[test]
    #[should_panic(expected = "codes the plan does not name")]
    fn refuses_a_code_only_apply_names() {
        assert_plan_names_refusal("a", PlanRule::BothRefuse, &answered(&["a"], &["a", "b"]));
    }

    #[test]
    #[should_panic(expected = "apply does not repair a")]
    fn refuses_a_repair_that_apply_refuses() {
        assert_plan_names_refusal("a", PlanRule::ApplyRepairs, &answered(&["a"], &["a"]));
    }
}

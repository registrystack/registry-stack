// SPDX-License-Identifier: Apache-2.0
//! What stays of a reply of an outside service. A reply may have up to 1 MB and
//! become much larger in memory, so of those above 64 KB one at a time is parsed
//! in this process, on one thread for all of them. Each has a counted limit. With
//! `keep: declared` everything that the author did not declare is dropped
//! there. The worker and the offline check cut with the same function.

use std::{
    collections::BTreeSet,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, LazyLock},
};

use jsonschema::JSONSchema;
use registry_platform_canonical_json::{parse_json_strict_within, LimitedJsonError, ParseLimits};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    runtime::{Builder, Handle, Runtime, RuntimeFlavor},
    sync::Semaphore,
    task::block_in_place,
};

use crate::{
    external_http::{ExternalResponse, SMALL_RESPONSE_BYTES},
    functions::{measure, ValueLimit, MAXIMUM_VALUE_NODES},
};

pub(crate) const INVALID: &str = "external-invalid-response";
pub(crate) const TOO_LARGE: &str = "external-response-too-large";
pub(crate) const TOO_COMPLEX: &str = "external-response-too-complex";

/// The memory of one parsed reply, and its levels.
const LIMITS: ParseLimits = ParseLimits {
    memory: 64 * 1024 * 1024,
    depth: 32,
};

/// How many reads of one workflow may use `keep`. Each keeps at most 131,072
/// bytes, so all of them together add at most 1 MB to the state of a case.
pub(crate) const MAXIMUM_KEPT_READS: usize = 8;

/// How much of a reply an operation keeps, when its author says so.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Keep {
    /// Only the fields that `responseSchema` names.
    Declared,
}

/// The one large reply that this process parses at a time.
static ONE_REPLY: Semaphore = Semaphore::const_new(1);

/// The thread for it. The allocator keeps freed memory for the thread that used
/// it, so with the threads of the service each of them would add a reply.
static READER: LazyLock<Runtime> = LazyLock::new(|| {
    Builder::new_current_thread()
        .max_blocking_threads(1)
        .thread_name("reply-reader")
        .build()
        .expect("a runtime without I/O and timers")
});

/// Run `job` alone. The permit belongs to the job and not to its caller: a
/// caller that runs out of time does not make room for a second reply while
/// the first one is still in memory.
async fn alone<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let permit = ONE_REPLY.acquire().await.ok()?;
    READER
        .spawn_blocking(move || {
            let done = job();
            drop(permit);
            done
        })
        .await
        .ok()
}

/// Run `job` in its lane or request and leave the other work of this thread to
/// another one, because nothing can end a slow check, neither with the schema
/// of the operator nor with that of the author. A runtime with one thread has
/// no other. The offline commands have no runtime at all.
pub(crate) fn in_lane<T>(job: impl FnOnce() -> T) -> T {
    match Handle::try_current().map(|runtime| runtime.runtime_flavor()) {
        Ok(RuntimeFlavor::CurrentThread) | Err(_) => job(),
        Ok(_) => block_in_place(job),
    }
}

/// Read a reply of `size` bytes: a large one alone, a small one in its lane, so
/// that it waits for no other. A crash is an error of this one call.
async fn read(
    size: usize,
    job: impl FnOnce() -> Result<Value, &'static str> + Send + 'static,
) -> Result<Value, &'static str> {
    let done = if size as u64 > SMALL_RESPONSE_BYTES {
        alone(job).await
    } else {
        catch_unwind(AssertUnwindSafe(|| in_lane(job))).ok()
    };
    done.unwrap_or_else(|| {
        tracing::error!("reading a reply failed inside Coordinator, not in the outside service");
        Err(INVALID)
    })
}

/// The `{status, body}` value of a reply, or the code that says why there is
/// none. `whole` is the schema of the operator and checks the whole reply, so a
/// service that breaks its contract is noticed also in a field that is dropped.
pub(crate) async fn reply(
    status: u16,
    bytes: Vec<u8>,
    whole: Arc<JSONSchema>,
    declared: Option<Arc<Value>>,
) -> Result<Value, &'static str> {
    read(bytes.len(), move || {
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            parse_json_strict_within(&bytes, LIMITS).map_err(|error| match error {
                LimitedJsonError::LimitExceeded => TOO_COMPLEX,
                _ => INVALID,
            })?
        };
        drop(bytes);
        let mut reply = ExternalResponse { status, body }.into_value();
        if !whole.is_valid(&reply) {
            return Err(INVALID);
        }
        if let Some(declared) = declared {
            cut(&declared, &mut reply)?;
        }
        fits(&reply)?;
        Ok(reply)
    })
    .await
}

/// Whether a value may go on to a Transform and into the case.
pub(crate) fn fits(value: &Value) -> Result<(), &'static str> {
    measure(value).map_err(|limit| match limit {
        ValueLimit::Parts => TOO_COMPLEX,
        ValueLimit::Bytes => TOO_LARGE,
        ValueLimit::Number => INVALID,
    })
}

/// Drop everything from `value` that `declared` does not name. All branches of
/// a union count together. The full schema decides afterwards. When more
/// stays than a value may have, the cut stops and `value` must not go on.
pub(crate) fn cut(declared: &Value, value: &mut Value) -> Result<(), &'static str> {
    Cut::run(declared, value, None).map(|_| ())
}

/// [`cut`] for synthetic data, with the places of what it dropped. A star
/// stands for each entry of a list.
pub(crate) fn cut_and_name(
    declared: &Value,
    value: &mut Value,
) -> Result<BTreeSet<String>, &'static str> {
    Cut::run(declared, value, Some(BTreeSet::new())).map(Option::unwrap_or_default)
}

struct Cut<'a> {
    root: &'a Value,
    left_out: Option<BTreeSet<String>>,
    /// How many values stay.
    values: usize,
}

impl<'a> Cut<'a> {
    fn run(
        root: &'a Value,
        value: &mut Value,
        left_out: Option<BTreeSet<String>>,
    ) -> Result<Option<BTreeSet<String>>, &'static str> {
        let mut cut = Self {
            root,
            left_out,
            values: 0,
        };
        cut.value(&cut.branches(&[root]), value, "");
        if cut.values > MAXIMUM_VALUE_NODES {
            return Err(TOO_COMPLEX);
        }
        Ok(cut.left_out)
    }

    fn branches(&self, schemas: &[&'a Value]) -> Vec<&'a Value> {
        same_place(self.root, schemas, &["allOf", "anyOf", "oneOf"])
    }

    /// `schemas` are all branches that hold for `value`. A list collects them
    /// once for all its entries, since a reply can have 500,000.
    fn value(&mut self, schemas: &[&'a Value], value: &mut Value, place: &str) {
        self.values += 1;
        if self.values > MAXIMUM_VALUE_NODES {
            return;
        }
        match value {
            Value::Object(members) => members.retain(|name, member| {
                let below = schemas
                    .iter()
                    .filter_map(|schema| schema.get("properties")?.get(name))
                    .collect::<Vec<_>>();
                let place = self.below(place, name);
                if below.is_empty() {
                    if let Some(left_out) = &mut self.left_out {
                        left_out.insert(place);
                    }
                    return false;
                }
                self.value(&self.branches(&below), member, &place);
                true
            }),
            Value::Array(items) => {
                let below = schemas
                    .iter()
                    .filter_map(|schema| schema.get("items"))
                    .collect::<Vec<_>>();
                let place = self.below(place, "*");
                if below.is_empty() {
                    // `clear` would keep the memory of the entries.
                    *items = Vec::new();
                }
                let below = self.branches(&below);
                for item in items {
                    self.value(&below, item, &place);
                }
            }
            _ => {}
        }
    }

    /// A place costs nothing when nobody asks for it.
    fn below(&self, place: &str, name: &str) -> String {
        if self.left_out.is_none() {
            return String::new();
        }
        format!("{place}/{}", name.replace('~', "~0").replace('/', "~1"))
    }
}

/// `schemas`, and every schema that holds at the same place through a `$ref` or
/// one of `unions`, each once.
fn same_place<'a>(root: &'a Value, schemas: &[&'a Value], unions: &[&str]) -> Vec<&'a Value> {
    let mut found: Vec<&Value> = Vec::new();
    let mut open = schemas.to_vec();
    while let Some(schema) = open.pop() {
        if found.iter().any(|known| std::ptr::eq(*known, schema)) {
            continue;
        }
        found.push(schema);
        open.extend(target(root, schema));
        for union in unions {
            open.extend(
                schema
                    .get(union)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten(),
            );
        }
    }
    found
}

/// What the local `$ref` of a schema points to.
fn target<'a>(root: &'a Value, schema: &Value) -> Option<&'a Value> {
    let reference = schema.get("$ref")?.as_str()?;
    root.pointer(reference.strip_prefix('#')?)
}

/// Whether a declared field is missing that the schema allows to be missing. It
/// can be a field that the service renamed. Only a field that is declared
/// outside of `oneOf` and `anyOf` counts, since each branch lacks the others.
pub(crate) fn lacks_a_field(declared: &Value, value: &Value) -> bool {
    fn lacks<'a>(root: &'a Value, schemas: &[&'a Value], value: &Value) -> bool {
        let schemas = same_place(root, schemas, &["allOf"]);
        match value {
            Value::Object(members) => schemas
                .iter()
                .filter_map(|schema| schema.get("properties")?.as_object())
                .flatten()
                .any(|(name, schema)| match members.get(name) {
                    Some(member) => lacks(root, &[schema], member),
                    None => true,
                }),
            Value::Array(items) => {
                let below = schemas
                    .iter()
                    .filter_map(|schema| schema.get("items"))
                    .collect::<Vec<_>>();
                items.iter().any(|item| lacks(root, &below, item))
            }
            _ => false,
        }
    }
    lacks(declared, &[declared], value)
}

/// Why nobody can say which fields a schema names: the place in it, and the
/// reason. With an open word the service would choose the names that stay in
/// the case, and these can be identity numbers. So only listed words pass.
pub(crate) fn undeclared(schema: &Value) -> Option<(String, String)> {
    open_word(schema, schema, "")
        .or_else(|| comes_back(schema).map(|place| (place, "$ref comes back to itself".into())))
}

fn open_word(root: &Value, schema: &Value, place: &str) -> Option<(String, String)> {
    let refuse = |reason: String| Some((place.to_owned(), reason));
    let Some(words) = schema.as_object() else {
        return refuse(format!("{schema} allows any value"));
    };
    for (word, value) in words {
        let known = match word.as_str() {
            "type" | "properties" | "required" | "items" | "$ref" | "$defs" | "oneOf" | "anyOf"
            | "allOf" | "format" | "pattern" | "minimum" | "maximum" | "exclusiveMinimum"
            | "exclusiveMaximum" | "multipleOf" | "minLength" | "maxLength" | "minItems"
            | "maxItems" | "minProperties" | "maxProperties" | "title" | "description"
            | "$comment" => true,
            "additionalProperties" => *value == Value::Bool(false),
            "const" => simple(value),
            "enum" => value
                .as_array()
                .is_some_and(|values| values.iter().all(simple)),
            _ => false,
        };
        if !known {
            return refuse(match word.as_str() {
                "additionalProperties" => "additionalProperties can only be false".into(),
                "const" | "enum" => {
                    format!("{word} can only list texts, numbers, true, false and null")
                }
                _ => format!("{word} is not a word that says which fields stay"),
            });
        }
    }
    if words.contains_key("$ref") && target(root, schema).is_none() {
        return refuse("$ref names nothing in this schema".into());
    }
    let has_type = |name: &str| match words.get("type") {
        Some(Value::String(kind)) => kind == name,
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == name),
        _ => false,
    };
    if !["type", "$ref", "oneOf", "anyOf", "allOf"]
        .iter()
        .any(|word| words.contains_key(*word))
    {
        return refuse("a type is missing".into());
    }
    if has_type("object") && !words.contains_key("properties") {
        return refuse("an object needs properties".into());
    }
    if has_type("array") && !words.contains_key("items") {
        return refuse("an array needs items".into());
    }
    below(schema).find_map(|(name, schema)| open_word(root, schema, &format!("{place}{name}")))
}

fn simple(value: &Value) -> bool {
    !value.is_object() && !value.is_array()
}

/// The schemas directly inside a schema of the listed words, with their places.
fn below(schema: &Value) -> impl Iterator<Item = (String, &Value)> {
    let named = ["properties", "$defs"].into_iter().flat_map(move |word| {
        let members = schema.get(word).and_then(Value::as_object);
        members.into_iter().flatten().map(move |(name, schema)| {
            let name = name.replace('~', "~0").replace('/', "~1");
            (format!("/{word}/{name}"), schema)
        })
    });
    let numbered = ["oneOf", "anyOf", "allOf"]
        .into_iter()
        .flat_map(move |word| {
            let branches = schema.get(word).and_then(Value::as_array);
            branches
                .into_iter()
                .flatten()
                .enumerate()
                .map(move |(index, schema)| (format!("/{word}/{index}"), schema))
        });
    let items = schema
        .get("items")
        .map(|items| ("/items".to_owned(), items));
    named.chain(numbered).chain(items)
}

/// The place of a `$ref` whose check can lead back to it. Everything inside a
/// value counts as a part of it, so no word of JSON Schema is overlooked. Only
/// the values of `const` and the like are data, unless a `$ref` leads there. The
/// check of such a schema has no limit in time.
pub(crate) fn comes_back(root: &Value) -> Option<String> {
    const DATA: [&str; 4] = ["const", "enum", "default", "examples"];
    /// The members of these are schemas under free names, `const` among them.
    const NAMED: [&str; 6] = [
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "dependencies",
    ];
    struct Walk<'a> {
        root: &'a Value,
        open: Vec<&'a Value>,
        done: Vec<(*const Value, bool)>,
    }
    impl<'a> Walk<'a> {
        fn enter(&mut self, value: &'a Value, place: &str, named: bool) -> Option<String> {
            if self.open.iter().any(|known| std::ptr::eq(*known, value)) {
                return Some(place.to_owned());
            }
            if simple(value) || self.done.contains(&(std::ptr::from_ref(value), named)) {
                return None;
            }
            // A reference that is not a plain path in this schema can lead
            // anywhere.
            let text = |word| value.get(word).is_some_and(Value::is_string);
            if text("$dynamicRef")
                || text("$recursiveRef")
                || text("$ref") && target(self.root, value).is_none()
            {
                return Some(place.to_owned());
            }
            self.open.push(value);
            let found = match value {
                Value::Object(members) => members
                    .iter()
                    .filter(|(name, _)| named || !DATA.contains(&name.as_str()))
                    .find_map(|(name, member)| {
                        let named = !named && NAMED.contains(&name.as_str());
                        let name = name.replace('~', "~0").replace('/', "~1");
                        self.enter(member, &format!("{place}/{name}"), named)
                    }),
                Value::Array(items) => items
                    .iter()
                    .enumerate()
                    .find_map(|(index, item)| self.enter(item, &format!("{place}/{index}"), false)),
                _ => None,
            }
            .or_else(|| self.enter(target(self.root, value)?, place, false));
            self.open.pop();
            self.done.push((std::ptr::from_ref(value), named));
            found
        }
    }
    Walk {
        root,
        open: Vec::new(),
        done: Vec::new(),
    }
    .enter(root, "", false)
}

/// The word of a schema whose check can get slow with some values, and its
/// place. `uniqueItems` can compare each entry with each other one, some
/// patterns try one way after the other, and `format: regex` compiles what
/// comes in. `unevaluatedProperties` can check the whole object again for each
/// of its fields. Everything inside a value counts as a part of the schema.
/// `bounded` says that `check_value` comes first: with its 256 entries for a
/// list `uniqueItems` ends soon.
pub(crate) fn slow_word(schema: &Value, bounded: bool) -> Option<(String, &'static str)> {
    let within = |name: &str, member| {
        slow_word(member, bounded).map(|(place, word)| (format!("/{name}{place}"), word))
    };
    let words = match schema {
        Value::Object(words) => words,
        Value::Array(items) => {
            return items
                .iter()
                .enumerate()
                .find_map(|(index, item)| within(&index.to_string(), item))
        }
        _ => return None,
    };
    let text = |word: &str| words.get(word).and_then(Value::as_str);
    let here = |word| Some((String::new(), word));
    if !bounded && words.get("uniqueItems") == Some(&Value::Bool(true)) {
        return here("uniqueItems");
    }
    // The library ignores the value `true`.
    if words
        .get("unevaluatedProperties")
        .is_some_and(|value| *value != Value::Bool(true))
    {
        return here("unevaluatedProperties");
    }
    if text("format") == Some("regex") {
        return here("format: regex");
    }
    if text("pattern").is_some_and(tries_again) {
        return here("the look-around, back reference, possessive repeat, \\b or (?x) in pattern");
    }
    if words
        .get("patternProperties")
        .and_then(Value::as_object)
        .is_some_and(|patterns| patterns.keys().any(|pattern| tries_again(pattern)))
    {
        return here(
            "the look-around, back reference, possessive repeat, \\b or (?x) in patternProperties",
        );
    }
    words
        .iter()
        .find_map(|(name, member)| within(&name.replace('~', "~0").replace('/', "~1"), member))
}

/// Whether the regular expression library of the schema check leaves its engine
/// that reads a text once. These are all cases of `fancy-regex` 0.13. Whitespace
/// and comments can hide one, so `(?x)` and `(?#` count too. A character class
/// is not looked at separately, so a rare harmless one like `[*+]` counts.
fn tries_again(pattern: &str) -> bool {
    let mut rest = pattern.chars();
    while let Some(character) = rest.next() {
        let again = match character {
            '\\' => rest
                .next()
                .is_some_and(|escaped| escaped.is_ascii_digit() || "kbB<>KG".contains(escaped)),
            '(' => rest.as_str().strip_prefix('?').is_some_and(|group| {
                let name = group.strip_prefix('P').unwrap_or(group).strip_prefix('<');
                match name {
                    Some(name) => name.starts_with(['=', '!']),
                    None => !group
                        .trim_start_matches(['i', 'm', 's', 'u', 'U', '-'])
                        .starts_with([':', ')']),
                }
            }),
            '*' | '+' | '?' | '}' => rest.as_str().starts_with('+'),
            _ => false,
        };
        if again {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        time::Duration,
    };

    fn declared() -> Value {
        json!({
            "type": "object",
            "properties": {
                "total": {"type": "integer"},
                "rows": {"type": "array", "items": {"$ref": "#/$defs/row"}},
                "end": {"oneOf": [
                    {"type": "null"},
                    {"type": "object", "properties": {"on": {"type": "string"}}},
                    {"allOf": [{"type": "object", "properties": {"by": {"type": "string"}}}]}
                ]}
            },
            "$defs": {"row": {"type": "object", "properties": {"id": {"type": "string"}}}}
        })
    }

    #[test]
    fn everything_that_is_not_declared_goes_and_is_named_only_on_request() {
        let whole = json!({
            "total": 2, "a/b": 1,
            "rows": [{"id": "a", "person": "x"}, {"id": "b", "person": {"id": "y"}}],
            "end": {"on": "2026-01-01", "by": "office", "why": "private"}
        });
        let kept = json!({
            "total": 2, "rows": [{"id": "a"}, {"id": "b"}],
            "end": {"on": "2026-01-01", "by": "office"}
        });
        let mut value = whole.clone();
        cut(&declared(), &mut value).unwrap();
        assert_eq!(value, kept);
        let mut value = whole;
        let left_out = cut_and_name(&declared(), &mut value).unwrap();
        assert_eq!(value, kept);
        assert_eq!(
            left_out.into_iter().collect::<Vec<_>>(),
            ["/a~1b", "/end/why", "/rows/*/person"]
        );
    }

    /// The author's schema refuses such a value afterwards. Nothing that is
    /// inside of it may reach that check.
    #[test]
    fn a_value_of_another_type_loses_what_is_inside() {
        let mut value = json!({"total": {"secret": 1}, "rows": {"id": 1}, "end": ["secret"]});
        cut(&declared(), &mut value).unwrap();
        assert_eq!(value, json!({"total": {}, "rows": {}, "end": []}));
    }

    /// The object, `rows` and 4,094 entries are 4,096 values.
    #[test]
    fn the_cut_stops_when_more_stays_than_a_value_may_have() {
        for (rows, ends) in [(4_094, Ok(())), (4_095, Err(TOO_COMPLEX))] {
            let mut value = json!({"rows": vec![json!({}); rows]});
            assert_eq!(cut(&declared(), &mut value), ends, "{rows}");
        }
        // What goes does not count.
        let mut value = json!({"total": 1, "people": vec![1; 10_000]});
        assert_eq!(cut(&declared(), &mut value), Ok(()));
        assert_eq!(value, json!({"total": 1}));
    }

    #[test]
    fn a_missing_optional_field_is_noticed_outside_of_a_union() {
        for (value, lacks) in [
            (json!({"total": 1, "rows": [], "end": null}), false),
            (
                json!({"total": 1, "rows": [{"id": "a"}], "end": {"on": "b"}}),
                false,
            ),
            (
                json!({"total": 1, "rows": [{"id": "a"}, {}], "end": null}),
                true,
            ),
            (json!({"rows": [], "end": null}), true),
        ] {
            assert_eq!(lacks_a_field(&declared(), &value), lacks, "{value}");
        }
    }

    #[test]
    fn the_same_definition_twice_is_no_way_back() {
        assert_eq!(undeclared(&declared()), None);
        assert_eq!(comes_back(&declared()), None);
        for schema in [
            json!({"$ref": "#"}),
            json!({"items": {"not": {"$ref": "#/items"}}}),
            json!({"$dynamicRef": "#node"}),
            json!({"$ref": "#node", "$defs": {"node": {"$anchor": "node"}}}),
        ] {
            assert!(comes_back(&schema).is_some(), "{schema}");
        }
        for word in ["const", "enum", "default", "examples"] {
            // The word holds data, which nobody follows.
            assert_eq!(comes_back(&json!({word: [{"$ref": "#"}]})), None, "{word}");
            // A path into the data makes a schema of it.
            let path = format!("#/{word}/0");
            let entered = json!({word: [{"$ref": path}], "not": {"$ref": path}});
            assert!(comes_back(&entered).is_some(), "{entered}");
            // A field with this name holds a schema.
            let field = json!({"properties": {word: {"$ref": "#"}}});
            assert!(comes_back(&field).is_some(), "{field}");
        }
    }

    #[test]
    fn a_value_says_which_limit_it_breaks() {
        for (value, code) in [
            (json!(vec![0; 257]), TOO_COMPLEX),
            (json!(vec![vec![0; 200]; 21]), TOO_COMPLEX),
            (json!("x".repeat(16_385)), TOO_LARGE),
            (json!(vec!["x".repeat(16_000); 9]), TOO_LARGE),
        ] {
            assert_eq!(fits(&value), Err(code));
        }
        assert_eq!(fits(&json!(vec![0; 256])), Ok(()));
    }

    /// Replies of 64 KB and less, in four lanes, while a larger one is read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_reply_holds_up_no_small_one() {
        let any = || Arc::new(JSONSchema::compile(&json!({})).unwrap());
        let ask = |size: usize| {
            let body = serde_json::to_vec(&json!("x".repeat(size - 2))).unwrap();
            assert_eq!(body.len(), size);
            tokio::spawn(reply(200, body, any(), Some(Arc::new(json!({})))))
        };
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (go_on, wait) = std::sync::mpsc::channel::<()>();
        let slow = tokio::spawn(alone(move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
        }));
        has_started.await.unwrap();
        let large = ask(65_537);
        for small in [ask(65_536), ask(65_536), ask(16), ask(16)] {
            tokio::time::timeout(Duration::from_secs(10), small)
                .await
                .expect("a small reply waits for no other")
                .unwrap()
                .unwrap();
        }
        assert!(!large.is_finished());
        go_on.send(()).unwrap();
        slow.await.unwrap().unwrap();
        large.await.unwrap().unwrap();
    }

    /// `registry-compact` gives Coordinator two threads. The check of a small
    /// reply has no limit in time, and two of them may not hold both.
    #[test]
    fn two_slow_checks_of_small_replies_stop_no_other_lane() {
        let service = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (started, has_started) = mpsc::channel();
        let slow = [1, 2].map(|_| {
            let started = started.clone();
            let (go_on, wait) = mpsc::channel::<()>();
            let lane = service.spawn(read(16, move || {
                started.send(()).unwrap();
                wait.recv().unwrap();
                Ok(json!(1))
            }));
            has_started.recv_timeout(Duration::from_secs(10)).unwrap();
            (go_on, lane)
        });
        let (answer, answered) = mpsc::channel();
        service.spawn(async move { answer.send(read(16, || Ok(json!(2))).await).unwrap() });
        let third = answered.recv_timeout(Duration::from_secs(10));
        for (go_on, lane) in slow {
            go_on.send(()).unwrap();
            assert_eq!(service.block_on(lane).unwrap(), Ok(json!(1)));
        }
        assert_eq!(third, Ok(Ok(json!(2))), "a third lane moves");
    }

    /// A mistake in Coordinator costs the call that met it, and no other.
    #[tokio::test]
    async fn a_crash_while_reading_ends_one_call() {
        for size in [16, 1_048_576] {
            let crashed = read(size, || -> Result<Value, &str> { panic!("synthetic") });
            assert_eq!(crashed.await, Err(INVALID));
            assert_eq!(read(size, || Ok(json!(1))).await, Ok(json!(1)));
        }
    }

    /// The allocator keeps freed memory for the thread that used it, so each
    /// further thread that parses would add the size of a reply to the process.
    #[test]
    fn every_reply_is_read_on_the_same_thread() {
        let read = || {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(alone(|| std::thread::current().id()))
        };
        let first = read();
        assert!(first.is_some());
        assert_eq!(first, read());
    }

    /// The caller gives up while its reply is parsed. The next reply starts
    /// only when the first one is gone from memory.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_that_gives_up_makes_no_room_for_a_second_reply() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        let work = || {
            let others = RUNNING.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(300));
            RUNNING.fetch_sub(1, Ordering::SeqCst);
            others
        };
        // The first job has started when its caller gives up.
        let (started, has_started) = tokio::sync::oneshot::channel();
        let first = tokio::spawn(alone(move || {
            started.send(()).unwrap();
            work()
        }));
        has_started.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let (second, third) = tokio::join!(alone(work), alone(work));
        assert_eq!((second, third), (Some(0), Some(0)));
    }
}

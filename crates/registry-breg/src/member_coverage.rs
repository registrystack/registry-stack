// SPDX-License-Identifier: Apache-2.0
//! For which parts of a compiled model the release rehearsal has a request.
//!
//! [`unproven_members`] reads the raw effective model and access inventory of a
//! package and lists what it uses and no rehearsal request names. It reads
//! raw JSON, because the model types of this release would refuse or translate
//! a member they do not know.
//!
//! Below, a request exercises an entry when the requests file
//! `products/breg/contracts/rebuild-requests.yaml` says so. People write that
//! file, and nothing here tests whether the request shows the entry. A wrong
//! line covers the entry for every project.
//!
//! One entry is a member path and its value, as in
//! `/queryInventory/operations/[]/kind: list`. `*` stands for a map key and
//! `[]` for a list item. Everything counts until somebody says otherwise:
//!
//! - A value counts, whatever its type, unless its member is in [`NAMES`] or
//!   [`FREE_VALUES`]. Then only the path counts.
//! - A member in [`TWO_VALUES`] counts with one value, or as any other.
//! - A list in [`COUNTED_LISTS`] counts as `one` or `several`.
//! - A member that is left out counts as `absent`, unless it is in [`LABELS`].
//! - An entry decides access, and needs an allowed and a refused request,
//!   unless its type is in [`TYPES_WITHOUT_ACCESS`]. Any allowed request
//!   exercises an entry of [`NAMES`] or [`ENGINE_VALUES`].
//! - An entry of [`ANSWER_FILTERS`] or [`EVENT_FILTERS`] needs an allowed request
//!   whose answer or event lacks something.
//! - A member or value that the model types do not know is never proven.
//! - The right to check mandates stands only in the access inventory. It is never
//!   proven, because no request shows a check that says yes.
//!
//! The gate reads the entries of the committed `coverage.json` one by one. A
//! member that a later release adds is not proven until its own line is there,
//! also where a project leaves it out.
//!
//! The answer never holds a name or value that an adopter chose. Which object
//! is a map, which members a type has and which words it lists come from the
//! Rust model types, through [`generate`]. A value outside these words is
//! compared, but the answer names only its place.
//!
//! The answer covers single features. It does not see a combination of them,
//! nor the text of a script, an SQL file or a pattern. It does not see every
//! route either, so a test requires a request for each kind of route.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::consent::{is_reserved_claim, is_reserved_vocabulary};
use crate::disclosure::TIMER_ACCESS_PROFILE;
use crate::logical_names::reserved_logical_name;
use crate::record_profile::reserved_domain_member;

#[cfg(any(test, feature = "schema"))]
pub mod generate;
#[cfg(test)]
mod member_coverage_tests;
mod rules;

use rules::{
    ANSWER_FILTERS, CLAIMS, COMPARED_TYPES, COUNTED_LISTS, ENGINE_VALUES, EVENT_FILTERS, FEATURES,
    FREE_VALUES, LABELS, LIMITS, NAMES, RESTRICTIONS, TWO_VALUES, TYPES_WITHOUT_ACCESS,
};

static COVERAGE: LazyLock<Coverage> = LazyLock::new(|| {
    serde_json::from_str(include_str!("member_coverage/coverage.json"))
        .expect("the committed member coverage is valid")
});

/// What a package uses and no rehearsal request names, sorted. The arguments are
/// its raw `effective-model.json` and `inventories/access.json`.
///
/// Empty means that the requests file names a request for every part that
/// counts. This check does not test whether the request shows it, and it looks at
/// each part alone. A text for an operator must state both limits.
pub fn unproven_members(effective_model: &Value, access_inventory: &Value) -> Vec<String> {
    COVERAGE.unproven_package(effective_model, access_inventory)
}

/// What the access inventory holds beside `entries`, which follow from the
/// access profiles in the effective model.
fn unproven_rights(access_inventory: &Value) -> BTreeSet<&'static str> {
    let Some(members) = access_inventory.as_object() else {
        return BTreeSet::from(["/accessInventory: (unknown value)"]);
    };
    members
        .iter()
        .filter_map(|(member, value)| match member.as_str() {
            "entries" => None,
            "mandateChecks" if value.as_array().is_some_and(Vec::is_empty) => None,
            "mandateChecks" => Some("/accessInventory/mandateChecks"),
            _ => Some("/accessInventory: (unknown members or values)"),
        })
        .collect()
}

/// The features that `unproven` entries are about, in words of an operator.
pub fn features(unproven: &[String]) -> Vec<String> {
    let names = unproven.iter().map(|entry| feature(entry));
    names.collect::<BTreeSet<_>>().into_iter().collect()
}

fn feature(entry: &str) -> String {
    let (path, value) = entry.split_once(": ").unwrap_or((entry, ""));
    let value = match value {
        "absent" | "null" | "[]" | "{}" => "not set",
        value => value.trim_matches(['(', ')']),
    };
    let members = path
        .split('/')
        .filter(|step| !matches!(*step, "" | "*" | "[]"))
        .collect::<Vec<_>>();
    FEATURES
        .iter()
        .find_map(|(member, name)| match name.strip_suffix(" {}") {
            Some(name) if members.last() == Some(member) => Some(match value {
                "" => name.to_owned(),
                value => format!("{name} ({value})"),
            }),
            None if members.contains(member) => Some((*name).to_owned()),
            _ => None,
        })
        .unwrap_or_else(|| "parts that this release does not know".to_owned())
}

/// The content of `coverage.json`.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    /// Each covered entry by its own name, never a shorthand, with the requests
    /// that the requests file names for it.
    covered: BTreeMap<String, Vec<String>>,
    model: ModelShape,
}

/// The form that the Rust model types give the effective model.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ModelShape {
    root: String,
    types: BTreeMap<String, Shape>,
}

/// What a model type allows at one place.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Shape {
    Null,
    Boolean,
    Number,
    Text,
    /// A value of any form.
    Any,
    /// A value whose type another product owns. Nothing in it is proven.
    NotDescribed,
    /// Text from a closed list.
    Words(BTreeSet<String>),
    List(Box<Shape>),
    /// An object whose keys the author chose.
    Map(Box<Shape>),
    /// An object whose keys are the members of a type.
    Members(BTreeMap<String, Shape>),
    Type(String),
    OneOf(Vec<Shape>),
}

/// A shape with the name of the type that holds it.
type Allowed<'a> = (&'a str, &'a Shape);

/// A member of [`LIMITS`]: its type and its name.
type Limit = (&'static str, &'static str);

/// Where the walk stands in the model.
#[derive(Clone, Default)]
struct Place<'a> {
    path: String,
    /// The value here does not count.
    free: bool,
    /// The one value that counts here, and the name of any other.
    two_values: Option<(&'static str, &'static str)>,
    /// Whether one item or several stand here counts too.
    counted: bool,
    /// The text here is the name of a claim.
    claim: bool,
    /// The claim that names the caller of the nearest profile.
    principal: Option<&'a str>,
    /// Any allowed request exercises a value here.
    implied: bool,
    /// The member here is one of [`RESTRICTIONS`].
    restricts: bool,
    filters: Option<Filters>,
    limits: Option<Limit>,
    /// The type here is one of [`COMPARED_TYPES`].
    compares: bool,
    access: bool,
}

/// What a filter leaves something out of.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Filters {
    #[default]
    Answer,
    Event,
}

impl Place<'_> {
    fn below(&self, step: &str) -> Self {
        Self {
            path: format!("{}/{step}", self.path),
            ..*self
        }
    }

    /// The same place for a value that a request must name.
    fn named(&self) -> Self {
        Self {
            implied: false,
            ..self.clone()
        }
    }
}

/// How an entry is reported.
struct Used {
    /// The entry without a value that the model types do not list.
    shown: String,
    /// Any allowed request exercises the entry.
    implied: bool,
    /// The member is left out, empty or `false`, and so allows nothing more.
    unused: bool,
    /// Only an answer or event that lacks something exercises the entry.
    filters: Option<Filters>,
    /// The limit that the entry sets for a value.
    limits: Option<Limit>,
    access: bool,
}

/// What one model uses.
#[derive(Default)]
struct Uses {
    entries: BTreeMap<String, Used>,
    /// Places that the model types do not describe.
    unknown: BTreeSet<String>,
}

impl Uses {
    /// The value at `place` is free.
    fn path(&mut self, place: &Place<'_>) {
        self.insert(place, place.path.clone(), place.path.clone(), false);
    }

    /// `value` is a word of the model and never an adopter's.
    fn value(&mut self, place: &Place<'_>, value: &str) {
        let entry = format!("{}: {value}", place.path);
        self.insert(place, entry.clone(), entry, false);
    }

    /// The member at `place` is left out, empty or `false`.
    fn unused(&mut self, place: &Place<'_>, value: &str) {
        let entry = format!("{}: {value}", place.path);
        self.insert(place, entry.clone(), entry, true);
    }

    /// The model types do not list `value`, so only its place is shown. It is
    /// compared as JSON, which no word of the model looks like.
    fn hidden_value(&mut self, place: &Place<'_>, value: &Value) {
        self.insert(
            place,
            format!("{}: {value}", place.path),
            format!("{}: (another value)", place.path),
            false,
        );
    }

    fn insert(&mut self, place: &Place<'_>, entry: String, shown: String, empty: bool) {
        let implied = place.implied && !empty;
        let unused = empty && !place.restricts;
        let access = place.access && !implied;
        let filters = place.filters.filter(|_| !empty);
        let limits = place.limits.filter(|_| !empty);
        self.entries
            .entry(entry)
            .and_modify(|used| {
                used.implied &= implied;
                used.unused &= unused;
                used.filters = used.filters.or(filters);
                used.limits = used.limits.or(limits);
                used.access |= access;
            })
            .or_insert(Used {
                shown,
                implied,
                unused,
                filters,
                limits,
                access,
            });
    }

    fn unknown(&mut self, place: &Place<'_>, what: &str) {
        let path = if place.path.is_empty() {
            "/"
        } else {
            &place.path
        };
        self.unknown.insert(format!("{path}: ({what})"));
    }
}

impl Coverage {
    fn unproven_package(&self, effective_model: &Value, access_inventory: &Value) -> Vec<String> {
        let mut unproven = self.unproven_members(effective_model);
        let rights = unproven_rights(access_inventory);
        unproven.extend(rights.into_iter().map(str::to_owned));
        unproven.sort();
        unproven
    }

    fn unproven_members(&self, effective_model: &Value) -> Vec<String> {
        let Uses { entries, unknown } = self.model.uses(effective_model);
        entries
            .into_iter()
            .filter(|(entry, _)| !self.covered.contains_key(entry))
            .map(|(_, used)| used.shown)
            .chain(unknown)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

impl ModelShape {
    fn uses(&self, effective_model: &Value) -> Uses {
        let mut uses = Uses::default();
        let root = Shape::Type(self.root.clone());
        let place = Place {
            access: true,
            ..Place::default()
        };
        self.visit(&place, effective_model, &[(&self.root, &root)], &mut uses);
        uses
    }

    /// Record what `value` uses at `place`, where any of `shapes` may stand.
    fn visit(&self, place: &Place<'_>, value: &Value, shapes: &[Allowed<'_>], uses: &mut Uses) {
        let mut allowed = Vec::new();
        for (holder, shape) in shapes {
            self.resolve(holder, shape, &mut allowed);
        }
        let allows = |wanted: &Shape| allowed.iter().any(|(_, shape)| *shape == wanted);
        if allows(&Shape::NotDescribed) {
            return uses.unknown(place, "not described");
        }
        if let Some((one, other)) = place.two_values {
            let is_one = match value {
                Value::String(text) if allows(&Shape::Text) => Some(text == one),
                Value::Number(number) if allows(&Shape::Number) => Some(number.to_string() == one),
                _ => None,
            };
            match is_one {
                Some(true) => return uses.value(&place.named(), one),
                Some(false) => return uses.value(place, other),
                None => {}
            }
        }
        if place.claim && value.is_string() && value.as_str() == place.principal {
            return uses.value(place, "(same as principalClaim)");
        }
        let any = allows(&Shape::Any);
        // Where an author chooses among kinds of value, the kind counts too.
        let kinds = [Shape::Boolean, Shape::Number, Shape::Text];
        let literal = any || kinds.iter().filter(|kind| allows(kind)).count() > 1;
        match value {
            Value::Null if allows(&Shape::Null) => uses.unused(place, "null"),
            Value::Bool(false) if !literal && allows(&Shape::Boolean) => {
                uses.unused(place, "false");
            }
            Value::Bool(true) if !literal && allows(&Shape::Boolean) => uses.value(place, "true"),
            Value::String(text) if is_word(&allowed, text) => uses.value(place, text),
            Value::String(text) if place.free && allows(&Shape::Text) && engine_name(text) => {
                uses.hidden_value(&place.named(), value);
            }
            Value::String(text)
                if place.free && (any || allows(&Shape::Text)) && text.is_empty() =>
            {
                uses.value(&place.named(), "(empty text)");
            }
            Value::Array(items) if allowed.iter().any(|(_, shape)| is_list(shape)) => {
                match items.len() {
                    0 => uses.unused(place, "[]"),
                    1 if place.counted => uses.value(place, "one"),
                    _ if place.counted => uses.value(place, "several"),
                    _ => {}
                }
                let shapes = allowed
                    .iter()
                    .filter_map(|(holder, shape)| match shape {
                        Shape::List(item) => Some((*holder, &**item)),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                for item in items {
                    let named = place.counted && place.free && item.is_string();
                    let item_place = Place {
                        implied: place.implied || named,
                        ..place.below("[]")
                    };
                    self.visit(&item_place, item, &shapes, uses);
                }
            }
            Value::Object(entries) if allowed.iter().any(|(_, shape)| is_object(shape)) => {
                self.visit_object(place, entries, &allowed, uses);
            }
            Value::Null | Value::Array(_) | Value::Object(_) if !any => {
                uses.unknown(place, "unknown value");
            }
            Value::Bool(_) if !literal => uses.unknown(place, "unknown value"),
            Value::Number(_) if !literal && !allows(&Shape::Number) => {
                uses.unknown(place, "unknown value");
            }
            Value::String(_) if !literal && !allows(&Shape::Text) => {
                uses.unknown(place, "unknown value");
            }
            _ if place.free && literal => uses.value(place, &format!("({})", kind(value))),
            _ if place.free => uses.path(place),
            _ => uses.hidden_value(place, value),
        }
    }

    fn visit_object(
        &self,
        place: &Place<'_>,
        entries: &Map<String, Value>,
        allowed: &[Allowed<'_>],
        uses: &mut Uses,
    ) {
        let forms = allowed
            .iter()
            .filter_map(|(holder, shape)| match shape {
                Shape::Members(members) => Some((*holder, members)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let fitting = forms
            .iter()
            .filter(|(_, members)| fits(members, entries))
            .copied()
            .collect::<Vec<_>>();
        let maps = allowed
            .iter()
            .filter_map(|(holder, shape)| match shape {
                Shape::Map(entry) => Some((*holder, &**entry)),
                _ => None,
            })
            .collect::<Vec<_>>();
        if fitting.is_empty() && !maps.is_empty() {
            if entries.is_empty() {
                uses.unused(place, "{}");
            }
            for entry in entries.values() {
                self.visit(&place.below("*"), entry, &maps, uses);
            }
            return;
        }
        if fitting.is_empty() {
            uses.unknown(place, "unknown members or values");
        }
        let forms = if fitting.is_empty() { forms } else { fitting };
        let declared = forms
            .iter()
            .flat_map(|(_, members)| members.keys())
            .collect::<BTreeSet<_>>();
        for name in declared {
            let mut access = false;
            let mut shapes = Vec::new();
            for (holder, members) in &forms {
                if let Some(shape) = members.get(name) {
                    access |= !TYPES_WITHOUT_ACCESS.contains(holder);
                    shapes.push((*holder, shape));
                }
            }
            let limits = limit(&shapes, name).or(place.limits);
            let member = Place {
                free: listed(NAMES, &shapes, name) || listed(FREE_VALUES, &shapes, name),
                counted: listed(COUNTED_LISTS, &shapes, name),
                claim: listed(CLAIMS, &shapes, name),
                principal: entries
                    .get("principalClaim")
                    .and_then(Value::as_str)
                    .or(place.principal),
                two_values: TWO_VALUES
                    .iter()
                    .find(|(holder, member, ..)| {
                        *member == name && shapes.iter().any(|(held, _)| held == holder)
                    })
                    .map(|(_, _, value, other)| (*value, *other)),
                implied: listed(NAMES, &shapes, name) || listed(ENGINE_VALUES, &shapes, name),
                filters: if listed(ANSWER_FILTERS, &shapes, name) {
                    Some(Filters::Answer)
                } else if listed(EVENT_FILTERS, &shapes, name) {
                    Some(Filters::Event)
                } else {
                    place.filters
                },
                limits: limits.filter(|_| !place.compares),
                compares: place.compares || listed(COMPARED_TYPES, &shapes, name),
                restricts: shapes
                    .iter()
                    .any(|shape| listed(RESTRICTIONS, std::slice::from_ref(shape), name)),
                access: access && !(place.compares && limits.is_some()),
                ..place.below(name)
            };
            let label = listed(LABELS, &shapes, name);
            match entries.get(name) {
                None if label => {}
                Some(entry) if label && self.is_label(entry, &shapes) => {}
                Some(entry) => self.visit(&member, entry, &shapes, uses),
                None => uses.unused(&member, "absent"),
            }
        }
    }

    /// Whether `value` is one text, or one for each language.
    fn is_label(&self, value: &Value, shapes: &[Allowed<'_>]) -> bool {
        let Value::Object(texts) = value else {
            return value.is_string();
        };
        let mut allowed = Vec::new();
        for (holder, shape) in shapes {
            self.resolve(holder, shape, &mut allowed);
        }
        allowed
            .iter()
            .any(|(_, shape)| matches!(shape, Shape::Map(_)))
            && texts.values().all(Value::is_string)
    }

    /// Every form that `shape` allows, without type names and alternatives. A
    /// name without a type allows nothing.
    fn resolve<'a>(&'a self, holder: &'a str, shape: &'a Shape, into: &mut Vec<Allowed<'a>>) {
        match shape {
            Shape::Type(name) => {
                if let Some(shape) = self.types.get(name) {
                    self.resolve(name, shape, into);
                }
            }
            Shape::OneOf(shapes) => {
                for shape in shapes {
                    self.resolve(holder, shape, into);
                }
            }
            _ => into.push((holder, shape)),
        }
    }
}

/// Whether `entries` can be the form with these `members`: it has no other
/// member, and a word that tells the forms apart is one that the form lists.
fn fits(members: &BTreeMap<String, Shape>, entries: &Map<String, Value>) -> bool {
    entries.iter().all(|(key, value)| {
        members.get(key).is_some_and(|shape| match shape {
            Shape::Words(words) => value.as_str().is_some_and(|word| words.contains(word)),
            _ => true,
        })
    })
}

fn is_word(allowed: &[Allowed<'_>], text: &str) -> bool {
    allowed
        .iter()
        .any(|(_, shape)| matches!(shape, Shape::Words(words) if words.contains(text)))
}

/// Whether `list` names the member `name` of every type that may hold it here.
fn listed(list: &[(&str, &[&str])], shapes: &[Allowed<'_>], name: &str) -> bool {
    shapes.iter().all(|(holder, _)| {
        list.iter()
            .any(|(listed, members)| listed == holder && members.contains(&name))
    })
}

/// The entry of [`LIMITS`] for the member `name` of a type that may hold it here.
fn limit(shapes: &[Allowed<'_>], name: &str) -> Option<Limit> {
    LIMITS.iter().find_map(|(holder, members)| {
        let member = members.iter().find(|member| **member == name)?;
        shapes
            .iter()
            .any(|(held, _)| held == holder)
            .then_some((*holder, *member))
    })
}

/// Whether the engine gives `text` a meaning of its own where an author may
/// also choose a name.
fn engine_name(text: &str) -> bool {
    matches!(text, "sub" | "system-proposal-apply" | TIMER_ACCESS_PROFILE)
        || reserved_logical_name(text)
        || reserved_domain_member(text)
        || is_reserved_claim(text)
        || is_reserved_vocabulary(text)
}

fn is_list(shape: &Shape) -> bool {
    matches!(shape, Shape::List(_))
}

fn is_object(shape: &Shape) -> bool {
    matches!(shape, Shape::Members(_) | Shape::Map(_))
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "text",
        Value::Array(_) => "list",
        Value::Object(_) => "object",
    }
}

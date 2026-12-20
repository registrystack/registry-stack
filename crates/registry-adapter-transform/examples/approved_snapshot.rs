// SPDX-License-Identifier: Apache-2.0

//! A synthetic host, with separate inputs from an access decision and a
//! source reader. No permissions or snapshot guarantees come from the mapper.
//! All three fixtures are local and deliberately contain some extra fields.

use std::collections::BTreeSet;

use registry_adapter_transform::{
    parse_exact_json, parse_exact_schema_json, AdapterMapping, Budget, CodeMap, Refusal,
    TransformPlan, ADAPTER_MAPPING_FORMAT,
};
use registry_platform_yaml::{Expect, Reader};
use serde_json::Value;

#[cfg(test)]
#[path = "approved_snapshot/tests.rs"]
mod tests;

#[derive(Clone, Copy, PartialEq)]
struct Scope {
    tenant: &'static str,
    subject: &'static str,
    purpose: &'static str,
    kind: &'static str,
}

/// A decision made before reading any records. The site register supplies
/// contact membership independently. The clinic register restricts region.
struct Permit {
    scope: Scope,
    members: Vec<&'static str>,
    region: Option<&'static str>,
}

/// Metadata the source reader verifies for each assembled collection.
/// These receipts are separate from the record's JSON fields.
#[derive(Clone)]
struct Page {
    name: &'static str,
    revision: &'static str,
    next: bool,
}

#[derive(Clone)]
struct Snapshot {
    scope: Scope,
    // The revision returned for the parent, independent of its child pages.
    revision: &'static str,
    pages: Vec<Page>,
    item: Value,
}

#[derive(Debug, PartialEq)]
enum Denied {
    Scope,
    Subject,
    Incomplete,
    Reference,
    Membership,
    Mapping(Refusal),
}

fn select(row: &mut Value, fields: &[&str]) -> Result<(), Denied> {
    row.as_object_mut()
        .ok_or(Denied::Incomplete)?
        .retain(|name, _| fields.contains(&name.as_str()));
    Ok(())
}

fn rows<'a>(item: &'a mut Value, name: &str) -> Result<&'a mut Vec<Value>, Denied> {
    item.get_mut(name)
        .and_then(Value::as_array_mut)
        .filter(|list| list.len() <= 100)
        .ok_or(Denied::Incomplete)
}

fn acquire(permit: &Permit, source: Snapshot) -> Result<Value, Denied> {
    if permit.scope != source.scope {
        return Err(Denied::Scope);
    }
    let mut item = source.item;
    let (id, collections): (&Value, &[&str]) = match permit.scope.kind {
        "site" => (&item["id"], &["contacts"]),
        "pupil" => (&item["user"]["sourcedId"], &["orgs", "enrollments"]),
        "household" => (&item["id"], &["members", "clinics"]),
        _ => return Err(Denied::Scope),
    };
    if id.as_str() != Some(permit.scope.subject) {
        return Err(Denied::Subject);
    }
    if source.revision.is_empty()
        || collections.len() != source.pages.len()
        || collections
            .iter()
            .zip(&source.pages)
            .any(|(name, p)| p.name != *name || p.revision != source.revision || p.next)
    {
        return Err(Denied::Incomplete);
    }
    match permit.scope.kind {
        "site" => {
            select(&mut item, &["id", "contacts"])?;
            let contacts = rows(&mut item, "contacts")?;
            let actual = contacts
                .iter()
                .map(|c| c["id"].as_str().ok_or(Denied::Membership))
                .collect::<Result<BTreeSet<_>, _>>()?;
            if actual.len() != contacts.len()
                || actual.len() != permit.members.len()
                || actual != permit.members.iter().copied().collect()
            {
                return Err(Denied::Membership);
            }
            for c in contacts {
                select(c, &["id", "name"])?;
            }
        }
        "pupil" => {
            select(&mut item, &["user", "orgs", "enrollments"])?;
            for org in rows(&mut item, "orgs")? {
                if org["type"] != "school" {
                    return Err(Denied::Reference);
                }
                select(org, &["sourcedId", "name"])?;
            }
            select(&mut item["user"], &["sourcedId", "userIds"])?;
            for id in rows(&mut item["user"], "userIds")? {
                select(id, &["type", "identifier"])?;
            }
            for e in rows(&mut item, "enrollments")? {
                select(e, &["user", "school", "role"])?;
                for key in ["user", "school"] {
                    select(e.get_mut(key).ok_or(Denied::Incomplete)?, &["sourcedId"])?;
                }
            }
        }
        "household" => {
            select(&mut item, &["id", "members", "clinics"])?;
            let region = permit.region.ok_or(Denied::Scope)?;
            for clinic in rows(&mut item, "clinics")? {
                if clinic["region"].as_str() != Some(region) {
                    return Err(Denied::Reference);
                }
                select(clinic, &["id", "name"])?;
            }
            for member in rows(&mut item, "members")? {
                select(member, &["householdId", "id", "clinicId"])?;
            }
        }
        _ => return Err(Denied::Scope),
    }
    Ok(item)
}

struct Example {
    permit: Permit,
    source: Snapshot,
    plan: TransformPlan,
    expected: Value,
}

impl Example {
    fn project(&self, source: Snapshot) -> Result<Value, Denied> {
        let fields = acquire(&self.permit, source)?;
        self.plan
            .apply(&fields, Budget::default())
            .map_err(Denied::Mapping)
    }
}

// Embed only the synthetic demonstration files. A real host obtains
// the model, schema and selected tables from its approved configuration.
macro_rules! fixture {
    ($name:literal, $kind:literal, $subject:literal, [$($collection:literal),+], $tables:expr) => {{
        let scope = Scope {
            tenant: "municipality", subject: $subject, purpose: "reconciliation", kind: $kind,
        };
        let model = Reader::new(concat!($name, ".mapping.yaml"))
            .with_hook(&mut registry_platform_config::AuthoredExpressions)
            .decode::<AdapterMapping>(
                include_bytes!(concat!("../../../products/adapter/examples/transform/", $name, "/", $name, ".mapping.yaml")),
                &Expect::one(&ADAPTER_MAPPING_FORMAT),
            ).unwrap().value;
        let schema = parse_exact_schema_json(include_bytes!(concat!(
            "../../../products/adapter/examples/transform/", $name, "/", $name, ".schema.json"
        ))).unwrap();
        let item = parse_exact_json(include_bytes!(concat!(
            "../../../products/adapter/examples/transform/", $name, "/input.json"
        ))).unwrap();
        Example {
            permit: Permit { scope, members: vec![], region: None },
            source: Snapshot {
                scope, revision: "export-1",
                pages: vec![$(Page { name: $collection, revision: "export-1", next: false }),+],
                item,
            },
            plan: TransformPlan::compile(&model, &schema, $tables).unwrap(),
            expected: parse_exact_json(include_bytes!(concat!(
                "../../../products/adapter/examples/transform/", $name, "/expected.json"
            ))).unwrap(),
        }
    }};
}

fn site() -> Example {
    let mut fixture = fixture!("site", "site", "site-7", ["contacts"], &[]);
    fixture.permit.members = vec!["C1", "C2"];
    fixture
}

fn school() -> Example {
    let roles: CodeMap = serde_json::from_value(serde_json::json!({
        "id": "roles", "entries": { "student": "P" }
    }))
    .unwrap();
    fixture!("school", "pupil", "U1", ["orgs", "enrollments"], &[roles])
}

fn household() -> Example {
    let mut fixture = fixture!("household", "household", "H1", ["members", "clinics"], &[]);
    fixture.permit.region = Some("R1");
    fixture
}

fn main() {
    for fixture in [site(), school(), household()] {
        let result = fixture
            .project(fixture.source.clone())
            .expect("approved synthetic snapshot");
        assert_eq!(result, fixture.expected);
        println!("{} matched its reviewed output", fixture.permit.scope.kind);
    }
}

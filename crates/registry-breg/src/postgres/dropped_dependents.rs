// SPDX-License-Identifier: Apache-2.0

//! Objects outside the managed schemas that depend on what an activation
//! drops, such as an administrator's reporting view over a read view.
//!
//! PostgreSQL refuses such a drop, but only after the registry entered
//! maintenance, and its error reaches the operator without the object's name.
//! Plan and apply ask the catalog first and name the objects. The engine never
//! drops one and never drops with `CASCADE`.

use pg_query::protobuf::{AlterTableType, ObjectType};
use pg_query::NodeEnum;
use tokio_postgres::GenericClient;

use super::catalog::MANAGED_SCHEMAS;
use super::{PostgresKernelError, Result};

/// The most objects one refusal names. It always states how many there are.
const MAX_NAMED_DEPENDENTS: i64 = 20;

/// The objects one activation drops, or whose column it retypes, which
/// PostgreSQL refuses for the same reason. Trigger, policy and index drops
/// are left out: nothing outside the managed schemas can depend on those.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct DroppedObjects {
    objects: Vec<DroppedObject>,
}

#[derive(Debug, Eq, PartialEq)]
struct DroppedObject {
    kind: DroppedKind,
    schema: String,
    name: String,
    /// The column or constraint of the relation.
    member: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DroppedKind {
    Relation,
    Column,
    Constraint,
    /// Every overload of the name: a changed signature keeps the name.
    Function,
    /// Every view of the schema.
    Views,
}

impl DroppedKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Relation => "relation",
            Self::Column => "column",
            Self::Constraint => "constraint",
            Self::Function => "function",
            Self::Views => "views",
        }
    }
}

impl DroppedObjects {
    /// Every view of the two read schemas, which a reviewed migration that
    /// changes one of them drops and creates again.
    pub(crate) fn add_every_read_view(&mut self) {
        for schema in ["registry_derived", "registry_source"] {
            self.push(DroppedKind::Views, schema, "", "");
        }
    }

    pub(crate) fn add_relation(&mut self, schema: &str, name: &str) {
        self.push(DroppedKind::Relation, schema, name, "");
    }

    /// What one package or reviewed statement drops.
    pub(crate) fn add_statement(&mut self, sql: &str) -> Result<()> {
        let parsed = pg_query::parse(sql, 0).map_err(|_| {
            PostgresKernelError::Configuration("an activation statement does not parse")
        })?;
        for statement in parsed.protobuf.stmts {
            match statement.stmt.and_then(|node| node.node) {
                Some(NodeEnum::DropStmt(drop)) => {
                    let kind = match ObjectType::try_from(drop.remove_type) {
                        Ok(
                            ObjectType::ObjectView
                            | ObjectType::ObjectTable
                            | ObjectType::ObjectSequence,
                        ) => DroppedKind::Relation,
                        Ok(ObjectType::ObjectFunction) => DroppedKind::Function,
                        Ok(
                            ObjectType::ObjectIndex
                            | ObjectType::ObjectPolicy
                            | ObjectType::ObjectTrigger,
                        ) => continue,
                        _ => return Err(unrecognized_drop()),
                    };
                    for object in drop.objects {
                        let (schema, name) = qualified_name(object.node)?;
                        self.push(kind, &schema, &name, "");
                    }
                }
                Some(NodeEnum::AlterTableStmt(alter)) => {
                    let relation = alter.relation.ok_or_else(unrecognized_drop)?;
                    for command in alter.cmds {
                        let Some(NodeEnum::AlterTableCmd(command)) = command.node else {
                            return Err(unrecognized_drop());
                        };
                        let kind = match AlterTableType::try_from(command.subtype) {
                            Ok(
                                AlterTableType::AtDropColumn | AlterTableType::AtAlterColumnType,
                            ) => DroppedKind::Column,
                            Ok(AlterTableType::AtDropConstraint) => DroppedKind::Constraint,
                            _ => continue,
                        };
                        self.push(kind, &relation.schemaname, &relation.relname, &command.name);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn push(&mut self, kind: DroppedKind, schema: &str, name: &str, member: &str) {
        self.objects.push(DroppedObject {
            kind,
            schema: schema.to_owned(),
            name: name.to_owned(),
            member: member.to_owned(),
        });
    }

    /// Refuse when an object outside the managed schemas depends on one of
    /// these, directly or through another object. The query changes nothing.
    pub(crate) async fn refuse_outside_dependents(
        &self,
        client: &impl GenericClient,
    ) -> Result<()> {
        if self.objects.is_empty() {
            return Ok(());
        }
        let column = |value: fn(&DroppedObject) -> &str| {
            self.objects.iter().map(value).collect::<Vec<&str>>()
        };
        let rows = client
            .query(
                OUTSIDE_DEPENDENTS_SQL,
                &[
                    &column(|object| object.kind.as_str()),
                    &column(|object| &object.schema),
                    &column(|object| &object.name),
                    &column(|object| &object.member),
                    &MANAGED_SCHEMAS,
                    &MAX_NAMED_DEPENDENTS,
                ],
            )
            .await?;
        let Some(first) = rows.first() else {
            return Ok(());
        };
        Err(PostgresKernelError::DependentObjects {
            total: usize::try_from(first.get::<_, i64>(1))
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
            objects: rows.iter().map(|row| row.get(0)).collect(),
        })
    }
}

/// The dependents of the dropped objects, followed through `pg_depend`. An
/// object PostgreSQL keeps as part of another, such as the rule of a view,
/// leads to that other object. The answer leaves out what lives in a managed
/// schema, which the package itself drops or rebuilds, and what goes away
/// with an object already listed, which stops no drop.
const OUTSIDE_DEPENDENTS_SQL: &str = "
WITH RECURSIVE dropped AS (
    SELECT d.kind, n.oid AS schema_oid, d.object_name, d.member
      FROM unnest($1::text[], $2::text[], $3::text[], $4::text[])
           AS d(kind, schema_name, object_name, member)
      JOIN pg_catalog.pg_namespace n ON n.nspname = d.schema_name
), managed AS (
    SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = ANY($5::text[])
), start(classid, objid, objsubid) AS (
    SELECT 'pg_catalog.pg_class'::regclass::oid, c.oid, 0
      FROM dropped d
      JOIN pg_catalog.pg_class c ON c.relnamespace = d.schema_oid
     WHERE (d.kind = 'relation' AND c.relname = d.object_name)
        OR (d.kind = 'views' AND c.relkind = 'v')
    UNION
    SELECT 'pg_catalog.pg_class'::regclass::oid, c.oid, a.attnum::integer
      FROM dropped d
      JOIN pg_catalog.pg_class c
        ON c.relnamespace = d.schema_oid AND c.relname = d.object_name
      JOIN pg_catalog.pg_attribute a
        ON a.attrelid = c.oid AND a.attname = d.member AND a.attnum > 0 AND NOT a.attisdropped
     WHERE d.kind = 'column'
    UNION
    SELECT 'pg_catalog.pg_constraint'::regclass::oid, k.oid, 0
      FROM dropped d
      JOIN pg_catalog.pg_class c
        ON c.relnamespace = d.schema_oid AND c.relname = d.object_name
      JOIN pg_catalog.pg_constraint k ON k.conrelid = c.oid AND k.conname = d.member
     WHERE d.kind = 'constraint'
    UNION
    SELECT 'pg_catalog.pg_proc'::regclass::oid, p.oid, 0
      FROM dropped d
      JOIN pg_catalog.pg_proc p
        ON p.pronamespace = d.schema_oid AND p.proname = d.object_name
     WHERE d.kind = 'function'
), reached(classid, objid, objsubid) AS (
    SELECT classid, objid, objsubid FROM start
    UNION
    SELECT next.classid, next.objid, next.objsubid
      FROM reached r
      JOIN pg_catalog.pg_depend d
        ON d.refclassid = r.classid AND d.refobjid = r.objid
       AND (r.objsubid = 0 OR d.refobjsubid = r.objsubid)
     CROSS JOIN LATERAL (
        SELECT d.classid, d.objid, d.objsubid
        UNION ALL
        SELECT o.refclassid, o.refobjid, o.refobjsubid
          FROM pg_catalog.pg_depend o
         WHERE o.classid = d.classid AND o.objid = d.objid AND o.deptype = 'i'
     ) AS next(classid, objid, objsubid)
), placed AS (
    SELECT r.*, CASE r.classid
        WHEN 'pg_catalog.pg_class'::regclass THEN
            (SELECT relnamespace FROM pg_catalog.pg_class WHERE oid = r.objid)
        WHEN 'pg_catalog.pg_proc'::regclass THEN
            (SELECT pronamespace FROM pg_catalog.pg_proc WHERE oid = r.objid)
        WHEN 'pg_catalog.pg_type'::regclass THEN
            (SELECT typnamespace FROM pg_catalog.pg_type WHERE oid = r.objid)
        WHEN 'pg_catalog.pg_constraint'::regclass THEN
            (SELECT connamespace FROM pg_catalog.pg_constraint WHERE oid = r.objid)
        WHEN 'pg_catalog.pg_rewrite'::regclass THEN
            (SELECT c.relnamespace FROM pg_catalog.pg_rewrite w
               JOIN pg_catalog.pg_class c ON c.oid = w.ev_class WHERE w.oid = r.objid)
        WHEN 'pg_catalog.pg_trigger'::regclass THEN
            (SELECT c.relnamespace FROM pg_catalog.pg_trigger t
               JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid WHERE t.oid = r.objid)
        WHEN 'pg_catalog.pg_policy'::regclass THEN
            (SELECT c.relnamespace FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid WHERE p.oid = r.objid)
        WHEN 'pg_catalog.pg_attrdef'::regclass THEN
            (SELECT c.relnamespace FROM pg_catalog.pg_attrdef f
               JOIN pg_catalog.pg_class c ON c.oid = f.adrelid WHERE f.oid = r.objid)
        END AS schema_oid
      FROM reached r
), outside AS (
    SELECT DISTINCT found.type || ' ' || found.identity AS described
      FROM placed p
     CROSS JOIN LATERAL pg_catalog.pg_identify_object(p.classid, p.objid, p.objsubid) AS found
     WHERE (p.schema_oid IS NULL OR p.schema_oid NOT IN (SELECT oid FROM managed))
       AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_depend o
              JOIN reached parent
                ON parent.classid = o.refclassid AND parent.objid = o.refobjid
               AND parent.objsubid IN (0, o.refobjsubid)
             WHERE o.classid = p.classid AND o.objid = p.objid
               AND o.objsubid = p.objsubid AND o.deptype IN ('a', 'i'))
)
SELECT described, count(*) OVER () FROM outside ORDER BY described COLLATE \"C\" LIMIT $6";

fn unrecognized_drop() -> PostgresKernelError {
    PostgresKernelError::Configuration("an activation statement drops an unrecognized object")
}

/// The schema and name of a dropped object. The compiler and the reviewed
/// migration rules both qualify every name.
fn qualified_name(object: Option<NodeEnum>) -> Result<(String, String)> {
    let names = match object {
        Some(NodeEnum::List(names)) => names.items,
        Some(NodeEnum::ObjectWithArgs(function)) => function.objname,
        _ => return Err(unrecognized_drop()),
    };
    let names = names
        .into_iter()
        .map(|name| match name.node {
            Some(NodeEnum::String(name)) => Ok(name.sval),
            _ => Err(unrecognized_drop()),
        })
        .collect::<Result<Vec<_>>>()?;
    <[String; 2]>::try_from(names)
        .map(|[schema, name]| (schema, name))
        .map_err(|_| unrecognized_drop())
}

/// The one description of a [`PostgresKernelError::DependentObjects`].
pub(crate) fn dependent_objects_message(objects: &[String], total: usize) -> String {
    let more = total.saturating_sub(objects.len());
    let more = if more == 0 {
        String::new()
    } else {
        format!(" and {more} more")
    };
    format!(
        "objects outside the registry schemas depend on objects this activation drops: {}{more}",
        objects.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dropped(sql: &str) -> Vec<(&'static str, String, String, String)> {
        let mut dropped = DroppedObjects::default();
        dropped.add_statement(sql).expect("the statement parses");
        dropped
            .objects
            .into_iter()
            .map(|object| {
                (
                    object.kind.as_str(),
                    object.schema,
                    object.name,
                    object.member,
                )
            })
            .collect()
    }

    #[test]
    fn a_statement_names_every_object_it_drops_or_retypes() {
        let named = |kind, schema: &str, name: &str, member: &str| {
            (kind, schema.to_owned(), name.to_owned(), member.to_owned())
        };
        assert_eq!(
            dropped("DROP VIEW IF EXISTS registry_derived.\"a__b\", registry_source.a RESTRICT"),
            [
                named("relation", "registry_derived", "a__b", ""),
                named("relation", "registry_source", "a", ""),
            ]
        );
        assert_eq!(
            dropped("DROP TABLE IF EXISTS registry_derived.closure"),
            [named("relation", "registry_derived", "closure", "")]
        );
        assert_eq!(
            dropped("DROP FUNCTION IF EXISTS registry_context.reach(uuid)"),
            [named("function", "registry_context", "reach", "")]
        );
        assert_eq!(
            dropped(
                "ALTER TABLE registry_data.a DROP COLUMN IF EXISTS b, ALTER COLUMN c TYPE text, \
                 DROP CONSTRAINT d, ADD COLUMN e text, ALTER COLUMN f DROP NOT NULL"
            ),
            [
                named("column", "registry_data", "a", "b"),
                named("column", "registry_data", "a", "c"),
                named("constraint", "registry_data", "a", "d"),
            ]
        );
        for kept in [
            "DROP INDEX IF EXISTS registry_data.a",
            "DROP POLICY IF EXISTS p ON registry_data.a",
            "DROP TRIGGER IF EXISTS t ON registry_data.a",
            "CREATE OR REPLACE VIEW registry_source.a AS SELECT 1",
            "UPDATE registry_data.a SET b = 'DROP TABLE registry_data.a'",
        ] {
            assert_eq!(dropped(kept), [], "{kept}");
        }
    }

    #[test]
    fn the_retired_projection_store_is_known_in_full() {
        let mut dropped = DroppedObjects::default();
        let statements = super::super::external_projection::uninstall_statements();
        for sql in &statements {
            dropped.add_statement(sql).expect("the statement parses");
        }
        assert_eq!(dropped.objects.len(), statements.len());
        assert!(dropped
            .objects
            .iter()
            .all(|object| object.schema == "registry_internal"));
    }

    #[test]
    fn a_drop_this_check_does_not_know_is_refused() {
        for sql in [
            "DROP SCHEMA registry_data",
            "DROP VIEW unqualified",
            "DROP TYPE registry_data.a",
            "not sql",
        ] {
            assert!(
                DroppedObjects::default().add_statement(sql).is_err(),
                "{sql}"
            );
        }
    }

    #[test]
    fn the_message_tells_how_many_objects_it_leaves_out() {
        let named = ["view r.a".to_owned(), "view r.b".to_owned()];
        assert!(dependent_objects_message(&named, 2).ends_with(": view r.a, view r.b"));
        assert!(dependent_objects_message(&named, 5).ends_with("view r.b and 3 more"));
    }
}

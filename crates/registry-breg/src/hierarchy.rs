// SPDX-License-Identifier: Apache-2.0

//! Record hierarchy declarations, closure-table naming, trigger DDL, and
//! runtime tree-write helpers.

use sha2::{Digest, Sha256};
#[cfg(feature = "runtime")]
use tokio_postgres::GenericClient;
#[cfg(feature = "runtime")]
use uuid::Uuid;

use crate::contract::Operation;
use crate::generated_ddl::{quote_identifier, quote_literal};
use crate::model::CompiledEntity;
use crate::physical_names::hex_prefix;

/// Maximum permitted ancestor-to-descendant edge depth in any hierarchy tree.
pub const MAX_HIERARCHY_DEPTH: i16 = 12;

/// Maximum closure rows one tree write may rewrite. Activating a hierarchy
/// over existing rows is not bound by it: a plan reports the size of that fill.
pub const MAX_CLOSURE_REWRITE_ROWS: i64 = 100_000;

/// Transaction-local setting storing the closure rows rewritten by the most
/// recent hierarchy update trigger in the current transaction.
pub const LAST_CLOSURE_ROWS_SETTING: &str = "registry.last_hierarchy_closure_rows";

/// Transaction-local setting storing comma-separated record UUIDs whose parent
/// changed in the most recent hierarchy update trigger in this transaction.
pub const LAST_MOVED_NODE_SETTING: &str = "registry.last_hierarchy_moved_node";

/// Transaction-local setting set briefly inside a generated move-count helper
/// so its scoped SELECT policy admits active rows of referencing Record types.
pub const MOVE_COUNT_ENTITY_SETTING: &str = "registry.hierarchy_move_count_entity";

fn hierarchy_hash(role: &str, entity_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/hierarchy/v1");
    hasher.update([0]);
    hasher.update(role.as_bytes());
    hasher.update([0]);
    hasher.update(entity_id.as_bytes());
    hex_prefix(&hasher.finalize(), 8)
}

#[must_use]
pub fn closure_table_name(entity_id: &str) -> String {
    format!("breg_h_{}", hierarchy_hash("closure-table", entity_id))
}

#[must_use]
pub fn closure_descendant_index_name(entity_id: &str) -> String {
    format!("breg_h_desc_{}", hierarchy_hash("closure-desc", entity_id))
}

#[must_use]
pub fn depth_constraint_name(entity_id: &str) -> String {
    format!(
        "breg_hierarchy_depth_{}",
        hierarchy_hash("depth", entity_id)
    )
}

#[must_use]
pub fn cycle_constraint_name(entity_id: &str) -> String {
    format!(
        "breg_hierarchy_cycle_{}",
        hierarchy_hash("cycle", entity_id)
    )
}

#[must_use]
pub fn move_too_large_constraint_name(entity_id: &str) -> String {
    format!(
        "breg_hierarchy_move_too_large_{}",
        hierarchy_hash("move-too-large", entity_id)
    )
}

#[must_use]
pub fn insert_trigger_function_name(entity_id: &str) -> String {
    format!("breg_h_ins_{}", hierarchy_hash("ins", entity_id))
}

#[must_use]
pub fn update_trigger_function_name(entity_id: &str) -> String {
    format!("breg_h_upd_{}", hierarchy_hash("upd", entity_id))
}

#[must_use]
pub fn insert_trigger_name(entity_id: &str) -> String {
    insert_trigger_function_name(entity_id)
}

#[must_use]
pub fn update_trigger_name(entity_id: &str) -> String {
    update_trigger_function_name(entity_id)
}

fn move_count_hash(hierarchy_entity_id: &str, ref_entity_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/hierarchy-move-count/v1");
    hasher.update([0]);
    hasher.update(hierarchy_entity_id.as_bytes());
    hasher.update([0]);
    hasher.update(ref_entity_id.as_bytes());
    hex_prefix(&hasher.finalize(), 8)
}

#[must_use]
pub fn move_count_function_name(hierarchy_entity_id: &str, ref_entity_id: &str) -> String {
    format!(
        "breg_h_cnt_{}",
        move_count_hash(hierarchy_entity_id, ref_entity_id)
    )
}

/// The hierarchy's own move count. A hierarchy never counts itself as a
/// referencing Record type, so the name is free.
#[must_use]
pub fn moved_nodes_function_name(hierarchy_entity_id: &str) -> String {
    move_count_function_name(hierarchy_entity_id, hierarchy_entity_id)
}

#[must_use]
pub fn move_count_policy_name(ref_entity_id: &str, hierarchy_entity_id: &str) -> String {
    format!(
        "registry_breg_h_cnt_{}",
        move_count_hash(hierarchy_entity_id, ref_entity_id)
    )
}

/// Returns the sorted hierarchy entity ids referenced by any `Reference` field
/// on `entity` (excluding self-references).
#[must_use]
pub fn referenced_hierarchy_entities(
    entity: &CompiledEntity,
    entities: &std::collections::BTreeMap<String, CompiledEntity>,
) -> Vec<String> {
    let mut ids = std::collections::BTreeSet::new();
    for field in entity.fields.values() {
        if let crate::contract::FieldTypeSource::Reference { target, .. } = &field.field_type {
            if target != &entity.id
                && entities
                    .get(target)
                    .is_some_and(|target_entity| target_entity.hierarchy.is_some())
            {
                ids.insert(target.clone());
            }
        }
    }
    ids.into_iter().collect()
}

/// Whether an Action's plan can change the parent of a node of `entity`. A
/// handler decides its plan at runtime, so its Patch ceiling counts.
pub(crate) fn action_changes_parent(
    action: &crate::model::CompiledAction,
    entity: &CompiledEntity,
) -> bool {
    let Some(hierarchy) = entity.hierarchy.as_ref() else {
        return false;
    };
    if action.handler.is_some() {
        return action
            .target_uses
            .iter()
            .any(|target| target.entity_id == entity.id && target.operation == Operation::Patch);
    }
    action.effects.iter().any(|effect| {
        effect.target.entity_id == entity.id
            && effect.operation == Operation::Patch
            && effect.mutations.iter().any(|mutation| match mutation {
                crate::model::CompiledPlanMutation::Set { field, .. }
                | crate::model::CompiledPlanMutation::Clear { field } => *field == hierarchy.parent,
            })
    })
}

/// Returns the physical column names on `ref_entity` referencing `hierarchy_entity_id`.
#[must_use]
pub fn referencing_columns(ref_entity: &CompiledEntity, hierarchy_entity_id: &str) -> Vec<String> {
    ref_entity
        .fields
        .values()
        .filter(|field| {
            matches!(
                &field.field_type,
                crate::contract::FieldTypeSource::Reference { target, .. }
                    if target == hierarchy_entity_id
            )
        })
        .map(|field| field.physical_name.clone())
        .collect()
}

/// Refuses a count of a node this transaction did not move, so a caller of
/// the function learns nothing about any other node.
fn moved_node_guard_sql() -> String {
    let moved_setting = quote_literal(LAST_MOVED_NODE_SETTING);
    format!(
        "IF NOT ($1::text = ANY(pg_catalog.string_to_array(COALESCE(pg_catalog.current_setting({moved_setting}, true), ''), ','))) THEN
        RAISE EXCEPTION 'hierarchy move count requires a moved node from this transaction'
            USING ERRCODE = '42501';
    END IF;"
    )
}

/// DDL for the `SECURITY DEFINER` function counting the nodes of a moved
/// subtree, the moved node included. The runtime login may not read the
/// closure table, which no row policy guards.
#[must_use]
pub fn moved_nodes_function_sql(hierarchy_entity_id: &str) -> String {
    let fn_name = quote_identifier(&moved_nodes_function_name(hierarchy_entity_id));
    let closure = quote_identifier(&closure_table_name(hierarchy_entity_id));
    let guard = moved_node_guard_sql();
    let body = format!(
        r#"
BEGIN
    {guard}
    RETURN (SELECT COUNT(*)::bigint FROM registry_derived.{closure} WHERE ancestor = $1);
END;
"#
    );
    format!(
        "CREATE FUNCTION registry_internal.{fn_name}(uuid) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS {}",
        quote_literal(&body)
    )
}

/// DDL for the `SECURITY DEFINER` function counting active rows of `ref_entity`
/// referencing any node in the moved subtree of `hierarchy_entity`.
#[must_use]
pub fn move_count_function_sql(
    hierarchy_entity_id: &str,
    ref_entity: &CompiledEntity,
    ref_cols: &[String],
) -> String {
    let fn_name = quote_identifier(&move_count_function_name(
        hierarchy_entity_id,
        &ref_entity.id,
    ));
    let closure = quote_identifier(&closure_table_name(hierarchy_entity_id));
    let ref_table = quote_identifier(&ref_entity.physical_table);
    let guard = moved_node_guard_sql();
    let scope_setting = quote_literal(MOVE_COUNT_ENTITY_SETTING);
    let entity_lit = quote_literal(hierarchy_entity_id);
    let predicates: Vec<String> = ref_cols
        .iter()
        .map(|col| {
            let col_ident = quote_identifier(col);
            format!(
                "{col_ident} IN (SELECT descendant FROM registry_derived.{closure} WHERE ancestor = $1)"
            )
        })
        .collect();
    let body = format!(
        r#"
DECLARE
    v_count bigint := 0;
BEGIN
    {guard}
    PERFORM pg_catalog.set_config({scope_setting}, {entity_lit}, true);
    SELECT COUNT(*)::bigint
    INTO v_count
    FROM registry_data.{ref_table}
    WHERE record_lifecycle = 'active'
      AND ({predicates});
    PERFORM pg_catalog.set_config({scope_setting}, '', true);
    RETURN v_count;
EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config({scope_setting}, '', true);
    RAISE;
END;
"#,
        predicates = predicates.join(" OR ")
    );
    format!(
        "CREATE FUNCTION registry_internal.{fn_name}(uuid) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS {}",
        quote_literal(&body)
    )
}

/// Policy expression permitting `move_count_function_sql` to count active
/// rows of a referencing Record type while `MOVE_COUNT_ENTITY_SETTING` matches.
#[must_use]
pub fn move_count_policy_using_sql(hierarchy_entity_id: &str) -> String {
    format!(
        "record_lifecycle = 'active' AND NULLIF(pg_catalog.current_setting({}, true), '') = {}",
        quote_literal(MOVE_COUNT_ENTITY_SETTING),
        quote_literal(hierarchy_entity_id)
    )
}

/// Returns the parent field id for a hierarchy entity, if declared.
#[must_use]
pub fn parent_field_id(entity: &CompiledEntity) -> Option<&str> {
    entity.hierarchy.as_ref().map(|h| h.parent.as_str())
}

/// Acquires the transaction-scoped advisory lock for `entity_id` as its own
/// statement before any write to a hierarchy Record type.
#[cfg(feature = "runtime")]
pub(crate) async fn acquire_hierarchy_lock(
    client: &impl GenericClient,
    entity_id: &str,
) -> Result<(), tokio_postgres::Error> {
    client
        .query_one(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('breg-hierarchy'), pg_catalog.hashtext($1))",
            &[&entity_id],
        )
        .await
        .map(|_| ())
}

/// DDL for the closure table storing `(ancestor, descendant, depth)`.
#[must_use]
pub fn closure_table_sql(entity_id: &str) -> String {
    let table = quote_identifier(&closure_table_name(entity_id));
    let depth_constraint = quote_identifier(&depth_constraint_name(entity_id));
    format!(
        "CREATE TABLE registry_derived.{table} (\
             ancestor uuid NOT NULL, \
             descendant uuid NOT NULL, \
             depth smallint NOT NULL CONSTRAINT {depth_constraint} CHECK (depth BETWEEN 0 AND {MAX_HIERARCHY_DEPTH}), \
             PRIMARY KEY (ancestor, descendant)\
         )"
    )
}

/// DDL for the reverse `(descendant, ancestor)` index on the closure table.
#[must_use]
pub fn closure_descendant_index_sql(entity_id: &str) -> String {
    let index = quote_identifier(&closure_descendant_index_name(entity_id));
    let table = quote_identifier(&closure_table_name(entity_id));
    format!("CREATE INDEX {index} ON registry_derived.{table} (descendant, ancestor)")
}

/// DDL for the `SECURITY DEFINER` `AFTER INSERT` statement trigger function.
#[must_use]
pub fn insert_trigger_function_sql(entity: &CompiledEntity, parent_col: &str) -> String {
    let fn_name = quote_identifier(&insert_trigger_function_name(&entity.id));
    let closure = quote_identifier(&closure_table_name(&entity.id));
    let parent = quote_identifier(parent_col);
    let entity_lit = quote_literal(&entity.id);
    let cycle_constraint = quote_literal(&cycle_constraint_name(&entity.id));
    let depth_constraint = quote_literal(&depth_constraint_name(&entity.id));
    let size_constraint = quote_literal(&move_too_large_constraint_name(&entity.id));
    let body = format!(
        r#"
DECLARE
    v_has_cycle boolean := false;
    v_max_depth integer := 0;
    v_edge_count bigint := 0;
    v_limit bigint := {MAX_CLOSURE_REWRITE_ROWS};
    v_max_allowed integer := {MAX_HIERARCHY_DEPTH};
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'hierarchy writes require read committed isolation'
            USING ERRCODE = '25001';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('breg-hierarchy'),
        pg_catalog.hashtext({entity_lit})
    );
    WITH RECURSIVE local_edges AS (
        SELECT n.record_id AS ancestor, n.record_id AS descendant, 0 AS depth,
               ARRAY[n.record_id] AS path, false AS is_cycle
        FROM new_rows n
        UNION ALL
        SELECT p.record_id AS ancestor, e.descendant, e.depth + 1 AS depth,
               e.path || p.record_id AS path,
               p.record_id = ANY(e.path) AS is_cycle
        FROM local_edges e
        JOIN new_rows c ON c.record_id = e.ancestor
        JOIN new_rows p ON p.record_id = c.{parent}
        WHERE NOT e.is_cycle AND e.depth <= v_max_allowed
    ),
    external_roots AS (
        SELECT e.descendant, c.{parent} AS ext_parent, e.depth AS local_depth
        FROM local_edges e
        JOIN new_rows c ON c.record_id = e.ancestor
        WHERE NOT e.is_cycle
          AND c.{parent} IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM new_rows p WHERE p.record_id = c.{parent})
    ),
    all_edges AS (
        SELECT ancestor, descendant, depth, is_cycle
        FROM local_edges
        UNION ALL
        SELECT a.ancestor, r.descendant, a.depth + r.local_depth + 1 AS depth, false AS is_cycle
        FROM external_roots r
        JOIN registry_derived.{closure} a ON a.descendant = r.ext_parent
    )
    SELECT COALESCE(bool_or(is_cycle), false),
           COALESCE(MAX(depth), 0),
           COUNT(*)::bigint
    INTO v_has_cycle, v_max_depth, v_edge_count
    FROM all_edges;

    IF v_has_cycle THEN
        RAISE EXCEPTION 'hierarchy cycle detected'
            USING ERRCODE = '23514', CONSTRAINT = {cycle_constraint};
    END IF;
    IF v_max_depth > v_max_allowed THEN
        RAISE EXCEPTION 'hierarchy exceeds maximum depth'
            USING ERRCODE = '23514', CONSTRAINT = {depth_constraint};
    END IF;
    IF v_edge_count > v_limit THEN
        RAISE EXCEPTION 'hierarchy move exceeds closure row limit'
            USING ERRCODE = '23514', CONSTRAINT = {size_constraint};
    END IF;

    WITH RECURSIVE local_edges AS (
        SELECT n.record_id AS ancestor, n.record_id AS descendant, 0 AS depth
        FROM new_rows n
        UNION ALL
        SELECT p.record_id AS ancestor, e.descendant, e.depth + 1 AS depth
        FROM local_edges e
        JOIN new_rows c ON c.record_id = e.ancestor
        JOIN new_rows p ON p.record_id = c.{parent}
        WHERE e.depth < v_max_allowed
    ),
    external_roots AS (
        SELECT e.descendant, c.{parent} AS ext_parent, e.depth AS local_depth
        FROM local_edges e
        JOIN new_rows c ON c.record_id = e.ancestor
        WHERE c.{parent} IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM new_rows p WHERE p.record_id = c.{parent})
    )
    INSERT INTO registry_derived.{closure} (ancestor, descendant, depth)
    SELECT ancestor, descendant, depth::smallint
    FROM (
        SELECT ancestor, descendant, depth FROM local_edges
        UNION ALL
        SELECT a.ancestor, r.descendant, a.depth + r.local_depth + 1 AS depth
        FROM external_roots r
        JOIN registry_derived.{closure} a ON a.descendant = r.ext_parent
    ) computed;

    RETURN NULL;
END;
"#
    );
    format!(
        "CREATE FUNCTION registry_internal.{fn_name}() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS {}",
        quote_literal(&body)
    )
}

/// DDL for the `SECURITY DEFINER` `AFTER UPDATE` statement trigger function.
#[must_use]
pub fn update_trigger_function_sql(entity: &CompiledEntity, parent_col: &str) -> String {
    let fn_name = quote_identifier(&update_trigger_function_name(&entity.id));
    let closure = quote_identifier(&closure_table_name(&entity.id));
    let parent = quote_identifier(parent_col);
    let entity_lit = quote_literal(&entity.id);
    let cycle_constraint = quote_literal(&cycle_constraint_name(&entity.id));
    let depth_constraint = quote_literal(&depth_constraint_name(&entity.id));
    let size_constraint = quote_literal(&move_too_large_constraint_name(&entity.id));
    let setting_lit = quote_literal(LAST_CLOSURE_ROWS_SETTING);
    let moved_setting_lit = quote_literal(LAST_MOVED_NODE_SETTING);
    let body = format!(
        r#"
DECLARE
    v_moved record;
    v_moved_nodes text[] := ARRAY[]::text[];
    v_subtree_count bigint;
    v_old_anc_count bigint;
    v_new_anc_count bigint;
    v_total_rewritten bigint := 0;
    v_parent_depth integer;
    v_subtree_depth integer;
    v_limit bigint := {MAX_CLOSURE_REWRITE_ROWS};
    v_max_allowed integer := {MAX_HIERARCHY_DEPTH};
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'hierarchy writes require read committed isolation'
            USING ERRCODE = '25001';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM old_rows o
        JOIN new_rows n ON n.record_id = o.record_id
        WHERE o.{parent} IS DISTINCT FROM n.{parent}
    ) THEN
        RETURN NULL;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('breg-hierarchy'),
        pg_catalog.hashtext({entity_lit})
    );

    FOR v_moved IN
        SELECT n.record_id, o.{parent} AS old_parent, n.{parent} AS new_parent
        FROM old_rows o
        JOIN new_rows n ON n.record_id = o.record_id
        WHERE o.{parent} IS DISTINCT FROM n.{parent}
        ORDER BY n.record_id
    LOOP
        IF v_moved.new_parent IS NOT NULL AND (
            v_moved.new_parent = v_moved.record_id
            OR EXISTS (
                SELECT 1
                FROM registry_derived.{closure}
                WHERE ancestor = v_moved.record_id
                  AND descendant = v_moved.new_parent
            )
        ) THEN
            RAISE EXCEPTION 'hierarchy cycle detected'
                USING ERRCODE = '23514', CONSTRAINT = {cycle_constraint};
        END IF;

        SELECT COUNT(*)::bigint, COALESCE(MAX(depth), 0)::integer
        INTO v_subtree_count, v_subtree_depth
        FROM registry_derived.{closure}
        WHERE ancestor = v_moved.record_id;

        SELECT COUNT(*)::bigint
        INTO v_old_anc_count
        FROM registry_derived.{closure}
        WHERE descendant = v_moved.record_id AND depth > 0;

        IF v_moved.new_parent IS NULL THEN
            v_new_anc_count := 0;
            v_parent_depth := 0;
        ELSE
            SELECT COUNT(*)::bigint, COALESCE(MAX(depth), 0)::integer
            INTO v_new_anc_count, v_parent_depth
            FROM registry_derived.{closure}
            WHERE descendant = v_moved.new_parent;

            IF v_parent_depth + 1 + v_subtree_depth > v_max_allowed THEN
                RAISE EXCEPTION 'hierarchy exceeds maximum depth'
                    USING ERRCODE = '23514', CONSTRAINT = {depth_constraint};
            END IF;
        END IF;

        v_total_rewritten := v_total_rewritten
            + (v_subtree_count * v_old_anc_count)
            + (v_subtree_count * v_new_anc_count);
        IF v_total_rewritten > v_limit THEN
            RAISE EXCEPTION 'hierarchy move exceeds closure row limit'
                USING ERRCODE = '23514', CONSTRAINT = {size_constraint};
        END IF;

        IF v_old_anc_count > 0 THEN
            DELETE FROM registry_derived.{closure} c
            USING registry_derived.{closure} d
            WHERE d.ancestor = v_moved.record_id
              AND c.descendant = d.descendant
              AND c.ancestor IN (
                  SELECT a.ancestor
                  FROM registry_derived.{closure} a
                  WHERE a.descendant = v_moved.record_id
                    AND a.depth > 0
              );
        END IF;

        IF v_moved.new_parent IS NOT NULL THEN
            INSERT INTO registry_derived.{closure} (ancestor, descendant, depth)
            SELECT a.ancestor, d.descendant, (a.depth + d.depth + 1)::smallint
            FROM registry_derived.{closure} a
            CROSS JOIN registry_derived.{closure} d
            WHERE a.descendant = v_moved.new_parent
              AND d.ancestor = v_moved.record_id;
        END IF;
        v_moved_nodes := v_moved_nodes || v_moved.record_id::text;
    END LOOP;

    PERFORM pg_catalog.set_config({setting_lit}, v_total_rewritten::text, true);
    PERFORM pg_catalog.set_config({moved_setting_lit}, pg_catalog.array_to_string(v_moved_nodes, ','), true);
    RETURN NULL;
END;
"#
    );
    format!(
        "CREATE FUNCTION registry_internal.{fn_name}() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS {}",
        quote_literal(&body)
    )
}

/// DDL for the `AFTER INSERT` statement trigger on a hierarchy Record table.
#[must_use]
pub fn insert_trigger_sql(entity: &CompiledEntity) -> String {
    let trigger = quote_identifier(&insert_trigger_name(&entity.id));
    let table = quote_identifier(&entity.physical_table);
    let fn_name = quote_identifier(&insert_trigger_function_name(&entity.id));
    format!(
        "CREATE TRIGGER {trigger} AFTER INSERT ON registry_data.{table} \
         REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT \
         EXECUTE FUNCTION registry_internal.{fn_name}()"
    )
}

/// DDL for the `AFTER UPDATE` statement trigger on a hierarchy Record table.
#[must_use]
pub fn update_trigger_sql(entity: &CompiledEntity) -> String {
    let trigger = quote_identifier(&update_trigger_name(&entity.id));
    let table = quote_identifier(&entity.physical_table);
    let fn_name = quote_identifier(&update_trigger_function_name(&entity.id));
    format!(
        "CREATE TRIGGER {trigger} AFTER UPDATE ON registry_data.{table} \
         REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT \
         EXECUTE FUNCTION registry_internal.{fn_name}()"
    )
}

/// Read-only check SQL verifying an existing table's parent links contain no
/// cycles and stay within `MAX_HIERARCHY_DEPTH`. Returns
/// `(has_cycle, max_depth, closure_rows)`.
#[must_use]
pub fn check_existing_hierarchy_sql(entity: &CompiledEntity, parent_col: &str) -> String {
    let table = quote_identifier(&entity.physical_table);
    let parent = quote_identifier(parent_col);
    format!(
        "WITH RECURSIVE walk(record_id, ancestor_id, depth) AS (
             SELECT record_id, record_id, 0
             FROM registry_data.{table}
             UNION ALL
             SELECT w.record_id, p.{parent}, w.depth + 1
             FROM walk w
             JOIN registry_data.{table} p ON p.record_id = w.ancestor_id
             WHERE p.{parent} IS NOT NULL AND w.depth <= {MAX_HIERARCHY_DEPTH}
         ) CYCLE ancestor_id SET is_cycle USING path
         SELECT COALESCE(bool_or(is_cycle), false),
                COALESCE(MAX(depth), 0)::integer,
                COUNT(*)::bigint
         FROM walk"
    )
}

/// SQL populating the closure table of a hierarchy entity from existing rows,
/// raising mapped constraint errors for cycles or depth.
#[must_use]
pub fn fill_closure_sql(entity: &CompiledEntity, parent_col: &str) -> String {
    let table = quote_identifier(&entity.physical_table);
    let closure = quote_identifier(&closure_table_name(&entity.id));
    let parent = quote_identifier(parent_col);
    format!(
        "INSERT INTO registry_derived.{closure} (ancestor, descendant, depth)
         WITH RECURSIVE walk(descendant, ancestor, depth) AS (
             SELECT record_id, record_id, 0
             FROM registry_data.{table}
             UNION ALL
             SELECT w.descendant, p.{parent}, w.depth + 1
             FROM walk w
             JOIN registry_data.{table} p ON p.record_id = w.ancestor
             WHERE p.{parent} IS NOT NULL AND w.depth < {MAX_HIERARCHY_DEPTH}
         ) CYCLE ancestor SET is_cycle USING path
         SELECT ancestor, descendant, depth::smallint
         FROM walk
         WHERE NOT is_cycle"
    )
}

/// The `within` test of a caller's list filter: whether a reference names the
/// node bound at `parameter`, or a node below it, in the tree as it is now.
///
/// The subtree is read once, before the rows, so an index on the reference
/// serves the filter. An unknown node has no subtree and matches nothing.
/// `None` when the field is not a reference.
#[cfg(feature = "runtime")]
pub(crate) fn within_filter_sql(
    field_type: &crate::contract::FieldTypeSource,
    field_sql: &str,
    parameter: usize,
) -> Option<String> {
    let crate::contract::FieldTypeSource::Reference { target, .. } = field_type else {
        return None;
    };
    let closure = quote_identifier(&closure_table_name(target));
    Some(format!(
        "{field_sql} = ANY (ARRAY(SELECT node.descendant FROM registry_derived.{closure} AS node \
         WHERE node.ancestor = ${parameter}::text::uuid))"
    ))
}

/// Reads the closure rows rewritten by the most recent update trigger in the
/// current transaction, or `0` if none ran.
#[cfg(feature = "runtime")]
pub(crate) async fn last_closure_rows_rewritten(
    client: &impl GenericClient,
) -> Result<u64, tokio_postgres::Error> {
    let raw: Option<String> = client
        .query_one(
            "SELECT NULLIF(pg_catalog.current_setting($1, true), '')",
            &[&LAST_CLOSURE_ROWS_SETTING],
        )
        .await?
        .get(0);
    Ok(raw
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0))
}

/// Result of checking an existing table before installing a hierarchy closure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HierarchyFillCheck {
    pub has_cycle: bool,
    pub max_depth: i32,
    pub closure_rows: i64,
}

/// Checks an existing table for cycles, over-depth chains, and closure row count.
#[cfg(feature = "runtime")]
pub(crate) async fn check_existing_hierarchy(
    client: &impl GenericClient,
    entity: &CompiledEntity,
) -> Result<HierarchyFillCheck, tokio_postgres::Error> {
    let Some(parent_id) = parent_field_id(entity) else {
        return Ok(HierarchyFillCheck {
            has_cycle: false,
            max_depth: 0,
            closure_rows: 0,
        });
    };
    let parent_col = entity.fields[parent_id].physical_name.as_str();
    let parent_stored: bool = client
        .query_one(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_attribute a
                 JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'registry_data' AND c.relname = $1
                   AND a.attname = $2 AND NOT a.attisdropped
             )",
            &[&entity.physical_table, &parent_col],
        )
        .await?
        .get(0);
    if !parent_stored {
        // The activation adds the parent field, so every existing record is
        // the top of its own tree.
        let rows: i64 = client
            .query_one(
                &format!(
                    "SELECT count(*)::bigint FROM registry_data.{}",
                    quote_identifier(&entity.physical_table)
                ),
                &[],
            )
            .await?
            .get(0);
        return Ok(HierarchyFillCheck {
            has_cycle: false,
            max_depth: 0,
            closure_rows: rows,
        });
    }
    let row = client
        .query_one(&check_existing_hierarchy_sql(entity, parent_col), &[])
        .await?;
    Ok(HierarchyFillCheck {
        has_cycle: row.get(0),
        max_depth: row.get(1),
        closure_rows: row.get(2),
    })
}

/// Matches a PostgreSQL constraint name against the hierarchy entity's
/// cycle, depth, and move-size constraints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HierarchyConstraintKind {
    Cycle,
    TooDeep,
    MoveTooLarge,
}

#[must_use]
pub fn classify_constraint(entity_id: &str, constraint: &str) -> Option<HierarchyConstraintKind> {
    if constraint == cycle_constraint_name(entity_id) {
        Some(HierarchyConstraintKind::Cycle)
    } else if constraint == depth_constraint_name(entity_id) {
        Some(HierarchyConstraintKind::TooDeep)
    } else if constraint == move_too_large_constraint_name(entity_id) {
        Some(HierarchyConstraintKind::MoveTooLarge)
    } else {
        None
    }
}

/// What a change of `parent` moved, as the audit entry holds it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HierarchyMoveSummary {
    pub moved_nodes: u64,
    pub closure_rows: u64,
    pub records: std::collections::BTreeMap<String, u64>,
}

/// What a change of `parent` moved, as the write's answer tells it. It leaves
/// out the closure rows: divided by the moved nodes they give the depth of the
/// area above the node, which a caller bounded to an area may not read.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HierarchyMoveAnswer {
    pub moved_nodes: u64,
    pub records: std::collections::BTreeMap<String, u64>,
}

#[cfg(feature = "runtime")]
impl HierarchyMoveAnswer {
    fn add(&mut self, other: Self) {
        self.moved_nodes = self.moved_nodes.saturating_add(other.moved_nodes);
        add_record_counts(&mut self.records, other.records);
    }
}

#[cfg(feature = "runtime")]
fn add_record_counts(
    totals: &mut std::collections::BTreeMap<String, u64>,
    records: std::collections::BTreeMap<String, u64>,
) {
    for (record_type, count) in records {
        let total = totals.entry(record_type).or_default();
        *total = total.saturating_add(count);
    }
}

#[cfg(feature = "runtime")]
impl HierarchyMoveSummary {
    fn add(&mut self, other: Self) {
        self.moved_nodes = self.moved_nodes.saturating_add(other.moved_nodes);
        self.closure_rows = self.closure_rows.saturating_add(other.closure_rows);
        add_record_counts(&mut self.records, other.records);
    }
}

/// The moves one request made, summed. A node moved twice counts twice.
#[cfg(feature = "runtime")]
#[derive(Default)]
pub(crate) struct HierarchyMoves {
    /// Every count, for the audit entry.
    pub(crate) audited: Option<HierarchyMoveSummary>,
    /// The counts the caller's own profile may see, for the response.
    pub(crate) visible: Option<HierarchyMoveAnswer>,
}

#[cfg(feature = "runtime")]
impl HierarchyMoves {
    /// Measure the move the last statement made, add it to the totals and
    /// return the part of it the caller may see.
    pub(crate) async fn measure(
        &mut self,
        client: &impl GenericClient,
        hierarchy_entity_id: &str,
        ref_entities: &[(String, std::collections::BTreeSet<String>)],
        moved_record_id: Uuid,
        profile_id: &str,
    ) -> Result<HierarchyMoveAnswer, tokio_postgres::Error> {
        let ref_ids = ref_entities
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        let summary =
            measure_hierarchy_move_by_refs(client, hierarchy_entity_id, &ref_ids, moved_record_id)
                .await?;
        let visible = move_answer(&summary, ref_entities, profile_id);
        match &mut self.audited {
            Some(total) => total.add(summary),
            None => self.audited = Some(summary),
        }
        self.visible.get_or_insert_default().add(visible.clone());
        Ok(visible)
    }
}

/// Returns `true` when `entity` declares a hierarchy and its `parent` field
/// changed between `before` and `after` (treating absent and `null` as equal).
#[must_use]
pub fn parent_changed(
    entity: &CompiledEntity,
    before: Option<&serde_json::Map<String, serde_json::Value>>,
    after: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Some(parent_id) = parent_field_id(entity) else {
        return false;
    };
    fn normalize<'a>(
        map: Option<&'a serde_json::Map<String, serde_json::Value>>,
        parent_id: &str,
    ) -> Option<&'a serde_json::Value> {
        map.and_then(|m| m.get(parent_id)).filter(|v| !v.is_null())
    }
    normalize(before, parent_id) != normalize(Some(after), parent_id)
}

/// Collects each referencing Record type (excluding self) together with the
/// access profiles that may learn how many of its records a move touched.
///
/// The count covers every record under the moved node, so only a profile whose
/// own list grant counts every record of the type may see it. A profile whose
/// rows are bounded, or that a condition can withhold a record from, would
/// learn how many records exist beyond the ones it reads.
#[must_use]
pub fn collect_move_ref_entities(
    entities: &std::collections::BTreeMap<String, CompiledEntity>,
    hierarchy_entity_id: &str,
) -> Vec<(String, std::collections::BTreeSet<String>)> {
    entities
        .values()
        .filter(|entity| {
            entity.id != hierarchy_entity_id
                && !referencing_columns(entity, hierarchy_entity_id).is_empty()
        })
        .map(|entity| {
            let count_profiles = entity
                .access_profiles
                .iter()
                .filter(|(id, profile)| counts_every_record(entity, id, profile))
                .map(|(id, _)| id.clone())
                .collect();
            (entity.id.clone(), count_profiles)
        })
        .collect()
}

fn counts_every_record(
    entity: &CompiledEntity,
    profile_id: &str,
    profile: &crate::contract::AccessProfileSource,
) -> bool {
    profile.allow_count
        && profile
            .operations
            .contains(&crate::contract::Operation::List)
        && profile.required_filters.is_empty()
        && profile.row_boundaries.is_empty()
        && crate::membership::row_probes(entity, profile_id).is_empty()
        && !crate::disclosure::plan(entity, profile_id)
            .conditions()
            .iter()
            .any(|condition| matches!(condition.withhold, crate::model::DisclosureWithhold::Record))
}

/// The part of `summary` a writer's HTTP response tells: the moved nodes, and
/// the counts of referencing Record types whose every record `profile_id` may
/// count.
#[must_use]
pub fn move_answer(
    summary: &HierarchyMoveSummary,
    ref_entities: &[(String, std::collections::BTreeSet<String>)],
    profile_id: &str,
) -> HierarchyMoveAnswer {
    let allowed: std::collections::BTreeSet<&str> = ref_entities
        .iter()
        .filter(|(_, profiles)| profiles.contains(profile_id))
        .map(|(id, _)| id.as_str())
        .collect();
    let records = summary
        .records
        .iter()
        .filter(|(entity_id, _)| allowed.contains(entity_id.as_str()))
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    HierarchyMoveAnswer {
        moved_nodes: summary.moved_nodes,
        records,
    }
}

#[cfg(feature = "runtime")]
async fn call_move_count(
    client: &impl GenericClient,
    function: &str,
    moved_record_id: Uuid,
) -> Result<i64, tokio_postgres::Error> {
    let function = quote_identifier(function);
    Ok(client
        .query_one(
            &format!("SELECT registry_internal.{function}($1::uuid)"),
            &[&moved_record_id],
        )
        .await?
        .get(0))
}

/// Computes `moved_nodes`, `closure_rows`, and active record counts across all
/// Record types referencing `hierarchy_entity`.
#[cfg(feature = "runtime")]
async fn measure_hierarchy_move_by_refs(
    client: &impl GenericClient,
    hierarchy_entity_id: &str,
    ref_entity_ids: &[String],
    moved_record_id: Uuid,
) -> Result<HierarchyMoveSummary, tokio_postgres::Error> {
    let closure_rows = last_closure_rows_rewritten(client).await?;
    let moved_nodes = call_move_count(
        client,
        &moved_nodes_function_name(hierarchy_entity_id),
        moved_record_id,
    )
    .await?;
    let mut records = std::collections::BTreeMap::new();
    for ref_entity_id in ref_entity_ids {
        let count = call_move_count(
            client,
            &move_count_function_name(hierarchy_entity_id, ref_entity_id),
            moved_record_id,
        )
        .await?;
        records.insert(
            ref_entity_id.clone(),
            u64::try_from(count.max(0)).unwrap_or(0),
        );
    }
    Ok(HierarchyMoveSummary {
        moved_nodes: u64::try_from(moved_nodes.max(0)).unwrap_or(0),
        closure_rows,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_bounded_distinct_and_deterministic() {
        let ids = [
            "org-unit",
            "cooperative-group",
            "a-very-long-record-type-identifier-used-to-verify-postgres-identifier-bounds",
        ];
        for id in ids {
            let names = [
                closure_table_name(id),
                closure_descendant_index_name(id),
                depth_constraint_name(id),
                cycle_constraint_name(id),
                move_too_large_constraint_name(id),
                insert_trigger_function_name(id),
                update_trigger_function_name(id),
                moved_nodes_function_name(id),
            ];
            for name in &names {
                assert!(name.len() <= 63, "name exceeds 63 bytes: {name}");
            }
            assert_eq!(closure_table_name(id), closure_table_name(id));
            assert_eq!(
                classify_constraint(id, &cycle_constraint_name(id)),
                Some(HierarchyConstraintKind::Cycle)
            );
            assert_eq!(
                classify_constraint(id, &depth_constraint_name(id)),
                Some(HierarchyConstraintKind::TooDeep)
            );
            assert_eq!(
                classify_constraint(id, &move_too_large_constraint_name(id)),
                Some(HierarchyConstraintKind::MoveTooLarge)
            );
            assert_eq!(classify_constraint(id, "other"), None);
        }
        assert_ne!(
            closure_table_name("org-unit"),
            closure_table_name("cooperative-group")
        );
    }
}

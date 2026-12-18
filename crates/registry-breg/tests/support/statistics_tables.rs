// SPDX-License-Identifier: Apache-2.0
//! Shared helpers for inspecting v2 tabled statistics JSON documents in tests.

use serde_json::Value;

/// Return the table object with `id` from a v2 statistics JSON document.
pub fn table<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["tables"]
        .as_array()
        .expect("statistics document carries tables array")
        .iter()
        .find(|table| table["id"] == id)
        .unwrap_or_else(|| panic!("table `{id}` not found in {document}"))
}

/// Return the cells array of table `id` from a v2 statistics JSON document.
pub fn table_cells<'a>(document: &'a Value, id: &str) -> &'a [Value] {
    table(document, id)["cells"]
        .as_array()
        .expect("table carries cells array")
}

/// Return the cells array of the `_total` table.
pub fn total_cells(document: &Value) -> &[Value] {
    table_cells(document, "_total")
}

/// Return all table ids in document order.
pub fn table_ids(document: &Value) -> Vec<&str> {
    document["tables"]
        .as_array()
        .expect("statistics document carries tables array")
        .iter()
        .map(|table| table["id"].as_str().expect("table id is string"))
        .collect()
}

/// Flatten every cell across all tables in document order.
pub fn all_cells(document: &Value) -> Vec<&Value> {
    document["tables"]
        .as_array()
        .expect("statistics document carries tables array")
        .iter()
        .flat_map(|table| table["cells"].as_array().expect("table cells"))
        .collect()
}

/// Find the cell in `table_id` matching `period`, `dims`, and `measure`.
pub fn cell_in_table<'a>(
    document: &'a Value,
    table_id: &str,
    period: &str,
    dims: &[(&str, &str)],
    measure: &str,
) -> &'a Value {
    table_cells(document, table_id)
        .iter()
        .find(|cell| {
            cell["period"] == period
                && cell["measure"] == measure
                && cell["dimensions"].as_object().is_some_and(|map| {
                    map.len() == dims.len()
                        && dims.iter().all(|(field, code)| {
                            map.get(*field).and_then(Value::as_str) == Some(*code)
                        })
                })
        })
        .unwrap_or_else(|| {
            panic!("cell ({period}, {dims:?}, {measure}) not found in table `{table_id}`")
        })
}

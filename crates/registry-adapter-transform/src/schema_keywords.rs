// SPDX-License-Identifier: Apache-2.0

//! Schema positions shared by the exact reader, validation and reference
//! rebasing. Keys inside data such as const or examples have no schema role.

pub(crate) const SINGLE: [&str; 11] = [
    "additionalProperties",
    "unevaluatedProperties",
    "propertyNames",
    "contains",
    "items",
    "unevaluatedItems",
    "if",
    "then",
    "else",
    "not",
    "contentSchema",
];

pub(crate) const LIST: [&str; 4] = ["allOf", "anyOf", "oneOf", "prefixItems"];

pub(crate) const MAP: [&str; 5] = [
    "$defs",
    "definitions",
    "properties",
    "patternProperties",
    "dependentSchemas",
];

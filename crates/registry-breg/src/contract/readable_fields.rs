// SPDX-License-Identifier: Apache-2.0

use registry_platform_yaml::{shape_union, LocalId};
use serde::{Deserialize, Serialize};

use super::{Classification, ReadPathPermissionSource, UniqueSet};

/// Include stored fields classified at or below this level.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReadableFieldsCeiling {
    pub up_to_classification: Classification,
}

impl ReadableFieldsCeiling {
    pub(crate) fn select<'a, T: Clone + Ord + 'a>(
        self,
        fields: impl Iterator<Item = (&'a T, Classification)>,
    ) -> UniqueSet<T> {
        fields
            .filter(|(_, classification)| *classification <= self.up_to_classification)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

macro_rules! readable_fields {
    ($name:ident, $id:ty) => {
        /// An explicit field list or an inclusive ceiling on stored field classification.
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
        #[serde(untagged)]
        pub enum $name {
            Explicit(UniqueSet<$id>),
            Ceiling(ReadableFieldsCeiling),
        }

        shape_union!($name { list => Explicit, mapping => Ceiling });
    };
}

readable_fields!(ReadableFields, String);
readable_fields!(ExternalReadableFields, LocalId);

impl Default for ReadableFields {
    fn default() -> Self {
        Self::Explicit(UniqueSet::new())
    }
}

impl ReadableFields {
    pub(super) fn into_parts(self) -> (UniqueSet<String>, Option<ReadableFieldsCeiling>) {
        match self {
            Self::Explicit(fields) => (fields, None),
            Self::Ceiling(ceiling) => (UniqueSet::new(), Some(ceiling)),
        }
    }

    pub(super) fn from_parts(
        fields: UniqueSet<String>,
        ceiling: Option<ReadableFieldsCeiling>,
    ) -> Self {
        match ceiling {
            Some(ceiling) => Self::Ceiling(ceiling),
            None => Self::Explicit(fields),
        }
    }
}

impl From<ReadPathPermissionSource<ReadableFields>> for ReadPathPermissionSource {
    fn from(authored: ReadPathPermissionSource<ReadableFields>) -> Self {
        let (readable_fields, readable_fields_ceiling) = authored.readable_fields.into_parts();
        Self {
            path: authored.path,
            readable_fields,
            readable_fields_ceiling,
            filterable_fields: authored.filterable_fields,
            sortable_fields: authored.sortable_fields,
            allow_count: authored.allow_count,
        }
    }
}

impl From<ReadPathPermissionSource> for ReadPathPermissionSource<ReadableFields> {
    fn from(source: ReadPathPermissionSource) -> Self {
        Self {
            path: source.path,
            readable_fields: ReadableFields::from_parts(
                source.readable_fields,
                source.readable_fields_ceiling,
            ),
            readable_fields_ceiling: None,
            filterable_fields: source.filterable_fields,
            sortable_fields: source.sortable_fields,
            allow_count: source.allow_count,
        }
    }
}

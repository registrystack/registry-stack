// SPDX-License-Identifier: Apache-2.0

//! Move historical presentation members only at declared BReg object sites.

use std::collections::BTreeMap;

use registry_platform_yaml::{Diagnostic, Document, Severity};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::entries_mut;

#[derive(Clone, Copy)]
pub(crate) enum LegacyDisplay {
    Text,
    Title,
    OptionalTitle,
    Grouping,
    Guard,
}

impl LegacyDisplay {
    fn members(self) -> &'static [&'static str] {
        match self {
            Self::Text => &["label", "description"],
            Self::Title | Self::OptionalTitle => &["label", "description", "titleField"],
            Self::Grouping => &["label", "description", "titleField", "purpose", "group"],
            Self::Guard => &["label"],
        }
    }

    fn replacement(self, path: &str) -> &'static str {
        if path == "/project" {
            return "Move label and description to project.label and project.description.";
        }
        match self {
            Self::Text | Self::Title | Self::OptionalTitle => {
                "Write label and description directly on this element."
            }
            Self::Grouping => {
                "Write label, description and titleField directly on this element. Move purpose and group under presentation."
            }
            Self::Guard => "Write label directly on this Submit guard.",
        }
    }
}

const CONVERTER_ACTION: &str =
    "Or run `python3 products/breg/scripts/convert-display.py FILE...` (with PyYAML) to preview and add `--write` to convert.";

/// Takes every `display` block out of `root`. A sealed predecessor's block
/// becomes the flat members, and the answer says whether any did. Every block
/// that cannot become them is added to `errors`, as is each block an author
/// wrote.
pub(super) fn read_display_sites(
    root: &mut Value,
    document: &Document,
    predecessor: bool,
    errors: &mut Vec<Diagnostic>,
) -> bool {
    let mut translated = false;
    visit_authored(root, |element, path, layout| {
        if element.get("display").is_none() {
            return;
        }
        let at = format!("{path}/display");
        if !predecessor {
            element
                .as_object_mut()
                .expect("an element with a display member is an object")
                .remove("display");
            let action = format!("{} {CONVERTER_ACTION}", layout.replacement(path));
            errors.push(document.diagnostic_at_key(
                Severity::Error,
                "config.removed-key",
                &at,
                "The display block has moved.",
                &action,
            ));
        } else {
            match promote_archived_display(element, layout) {
                Ok(changed) => translated |= changed,
                Err(()) => errors.push(document.diagnostic_at_value(
                    Severity::Error,
                    "breg.presentation.mixed-spelling",
                    &at,
                    "The archived display block is invalid or mixed with flat presentation members.",
                    "Use the original sealed predecessor package.",
                )),
            }
        }
    });
    translated
}

/// Refuses `titleField` on an element that has no fields or inputs to name.
/// A Record type, an external Record type and an Action have them, and the
/// compiler checks the name there. A sealed package keeps the member.
pub(super) fn refuse_unused_title_fields(
    root: &mut Value,
    document: &Document,
    errors: &mut Vec<Diagnostic>,
) {
    visit_authored(root, |element, path, layout| {
        if matches!(
            layout,
            LegacyDisplay::Grouping | LegacyDisplay::Text | LegacyDisplay::Guard
        ) || path.starts_with("/externalRecordTypes/")
        {
            return;
        }
        if element
            .as_object_mut()
            .is_some_and(|members| members.remove("titleField").is_some())
        {
            errors.push(document.diagnostic_at_key(
                Severity::Error,
                "breg.title-field.unused",
                &format!("{path}/titleField"),
                "nothing reads `titleField` here",
                "Remove `titleField`. To choose the field that names a Record for people, write `titleField` on its Record type.",
            ));
        }
    });
}

pub(crate) fn promote_archived_display(
    value: &mut Value,
    layout: LegacyDisplay,
) -> Result<bool, ()> {
    let Some(element) = value.as_object_mut() else {
        return Ok(false);
    };
    let Some(display) = element.remove("display") else {
        return Ok(false);
    };
    let Value::Object(display) = display else {
        return Err(());
    };
    if display
        .keys()
        .any(|key| !layout.members().contains(&key.as_str()))
        || layout
            .members()
            .iter()
            .any(|key| element.contains_key(*key))
        || matches!(layout, LegacyDisplay::Grouping) && element.contains_key("presentation")
    {
        return Err(());
    }
    let mut grouping = Map::new();
    for (key, value) in display {
        if matches!(key.as_str(), "purpose" | "group") {
            grouping.insert(key, value);
        } else {
            element.insert(key, value);
        }
    }
    if !grouping.is_empty() {
        element.insert("presentation".to_owned(), Value::Object(grouping));
    }
    Ok(true)
}

/// Module locks retain the original normalized display shape, including the
/// empty display objects written for Record fields and Action inputs.
pub(crate) fn retain_module_lock_display(root: &mut Value) {
    visit_authored(root, |node, _, layout| {
        retain_compiled_display(node, layout)
    });
}

pub(crate) fn retain_compiled_display(node: &mut Value, layout: LegacyDisplay) {
    let Some(element) = node.as_object_mut() else {
        return;
    };
    let mut display = Map::new();
    if matches!(layout, LegacyDisplay::Grouping) {
        if let Some(Value::Object(grouping)) = element.remove("presentation") {
            display.extend(grouping);
        }
    }
    for key in layout.members() {
        if let Some(value) = element.remove(*key) {
            display.insert((*key).to_owned(), value);
        }
    }
    if !display.is_empty() || matches!(layout, LegacyDisplay::Title | LegacyDisplay::Grouping) {
        element.insert("display".to_owned(), Value::Object(display));
    }
}

/// The schema of an element in the form that [`retain_compiled_display`] gives it.
#[cfg(feature = "schema")]
pub(crate) struct CompiledDisplay<T>(std::marker::PhantomData<T>);

#[cfg(feature = "schema")]
impl<T: schemars::JsonSchema> schemars::JsonSchema for CompiledDisplay<T> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("Compiled{}", T::schema_name()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = T::json_schema(generator);
        let members = schema
            .get_mut("properties")
            .and_then(Value::as_object_mut)
            .expect("an element with presentation members is an object");
        for member in LegacyDisplay::Title.members() {
            members.remove(*member);
        }
        members.insert(
            "display".to_owned(),
            generator
                .subschema_for::<crate::contract::DisplaySource>()
                .to_value(),
        );
        schema
    }
}

// These fields use authored types internally while retaining their compiled
// wire shape in effective models and the manifest's migration baseline.
macro_rules! compiled_display_map {
    ($module:ident, $element:ty, $layout:expr) => {
        pub(crate) mod $module {
            use super::*;

            pub(crate) fn serialize<S: Serializer>(
                elements: &BTreeMap<String, $element>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                let mut entries =
                    serde_json::to_value(elements).map_err(serde::ser::Error::custom)?;
                for entry in entries
                    .as_object_mut()
                    .expect("compiled entries are a map")
                    .values_mut()
                {
                    retain_compiled_display(entry, $layout);
                }
                entries.serialize(serializer)
            }

            pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<BTreeMap<String, $element>, D::Error> {
                let mut entries = Map::<String, Value>::deserialize(deserializer)?;
                for entry in entries.values_mut() {
                    promote_archived_display(entry, $layout).map_err(|()| {
                        serde::de::Error::custom(
                            "compiled display is invalid or mixed with flat presentation members",
                        )
                    })?;
                }
                serde_json::from_value(Value::Object(entries)).map_err(serde::de::Error::custom)
            }
        }
    };
}

compiled_display_map!(
    compiled_hooks,
    crate::contract::HookSource,
    LegacyDisplay::Text
);
compiled_display_map!(
    compiled_external_records,
    crate::external_views::ExternalRecordTypeSource,
    LegacyDisplay::Title
);

fn visit_authored(root: &mut Value, mut visit: impl FnMut(&mut Value, &str, LegacyDisplay)) {
    use LegacyDisplay::{Grouping, Guard, OptionalTitle, Text, Title};

    if let Some(project) = root.get_mut("project") {
        visit(project, "/project", Title);
    }
    for (collection, layout) in [
        ("datasets", Title),
        ("reviewAuthorities", Title),
        ("externalRecordTypes", Title),
        ("accessProfiles", Text),
    ] {
        for (path, node) in entries_mut(root, collection, "") {
            visit(node, &path, layout);
        }
    }
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (path, record) in entries_mut(root, collection, "") {
            if collection == "recordTypes" {
                visit(record, &path, Grouping);
            }
            for (member, layout) in [("fields", Title), ("hooks", Text), ("accessProfiles", Text)] {
                for (site, item) in entries_mut(record, member, &path) {
                    visit(item, &site, layout);
                }
            }
            for (site, relation) in entries_mut(record, "derived", &path) {
                for (field, item) in entries_mut(relation, "fields", &site) {
                    visit(item, &field, OptionalTitle);
                }
            }
        }
    }
    for (path, action) in entries_mut(root, "actions", "") {
        visit(action, &path, Grouping);
        for (site, input) in entries_mut(action, "inputs", &path) {
            visit(input, &site, Title);
        }
        if let Some(proposal) = action.pointer_mut("/execution/proposal") {
            let path = format!("{path}/execution/proposal");
            for (site, form) in entries_mut(proposal, "additionalForms", &path) {
                for (site, input) in entries_mut(form, "inputs", &site) {
                    visit(input, &site, Title);
                }
            }
            for (site, hook) in entries_mut(proposal, "hooks", &path) {
                visit(hook, &site, Text);
            }
            if let Some(guards) = proposal.get_mut("submitGuards") {
                for (site, guard) in
                    entries_mut(guards, "identity", &format!("{path}/submitGuards"))
                {
                    visit(guard, &site, Guard);
                }
            }
        }
    }
    for (site, dataset) in entries_mut(root, "statisticalDatasets", "") {
        visit(dataset, &site, Text);
        for (site, measure) in entries_mut(dataset, "measures", &site) {
            visit(measure, &site, Text);
        }
    }
}

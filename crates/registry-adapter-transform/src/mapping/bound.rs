// SPDX-License-Identifier: Apache-2.0

//! Generate field construction and conversions for the checked selection.
//! Slot numbers are fixed by the model. The only entry point to the slots
//! accepts a native prepared snapshot, unavailable to an ordinary script.

use super::*;

pub(super) fn generate(
    model: &AdapterMapping,
    reference: &str,
    digest: &str,
) -> Result<String, Vec<Diagnostic>> {
    let mut program = Program::default();
    program.row(&model.assignments, "")?;
    let entrypoint = model.entrypoint();
    let mut script = script_prelude(reference, digest, &program.used);
    script.push_str(&program.functions);
    let body = "mapping_row_0(mapping_bound(source))";
    match model.mapping.ingestion_mode {
        Some(mode) => {
            let value = format!("{entrypoint}_input(exchange.body)");
            let result = if mode == IngestionMode::Proposal {
                format!("#{{startInput: #{{input: {value}}}, submitBody: #{{}}}}")
            } else {
                value
            };
            script.push_str(&format!("\nfn {entrypoint}_input(source) {{ {body} }}\n\nfn {entrypoint}(exchange) {{ {result} }}\n"));
        }
        None => script.push_str(&format!("\nfn {entrypoint}(source) {{ {body} }}\n")),
    }
    checked_script(script)
}

impl AdapterMapping {
    pub(crate) fn entrypoint(&self) -> &str {
        if self.mapping.target == MappingTarget::Document {
            "project_document"
        } else {
            &self.mapping.entrypoint
        }
    }
}

#[derive(Default)]
struct Program {
    functions: String,
    used: HelperUse,
    next: usize,
}

impl Program {
    fn row(&mut self, assignments: &[Assignment], prefix: &str) -> Result<usize, Vec<Diagnostic>> {
        let number = self.next;
        self.next += 1;
        let mut fields = Vec::new();
        let mut lists = String::new();
        let mut optional = String::new();
        for (i, a) in assignments.iter().enumerate() {
            let pointer = format!("/assignments/{i}");
            let target = parse_target_path(&a.target).map_err(|_| unreachable_parse())?;
            let path = format!("{prefix}{}", render_path(&target));
            let slot = format!("row[\"{i}\"]");
            let value = if let Some(each) = &a.each {
                let function = self.row(&each.assignments, &format!("{path}[]."))?;
                lists.push_str(&format!(
                    "    let items_{i} = [];\n    for item in {slot} {{ items_{i}.push(mapping_row_{function}(item)); }}\n"
                ));
                format!("items_{i}")
            } else if let Some(constant) = &a.constant {
                constant_literal(constant, &pointer)?
            } else if let Some(helper) = conversion_call(a.convert.unwrap_or_default()) {
                mark_conversion(a.convert.unwrap_or_default(), &mut self.used);
                format!("{helper}({slot}, {})", literal(&path, &pointer)?)
            } else {
                slot
            };
            let ok = if a.when_missing == WhenMissing::Omit {
                let mut accessor = String::new();
                for key in &target {
                    accessor.push_str(&format!("[{}]", literal(key, &pointer)?));
                }
                optional.push_str(&format!(
                    "    if row.contains(\"{i}\") {{ out{accessor} = {value}; }}\n"
                ));
                insert(&mut fields, &target[..target.len() - 1], None)
            } else {
                insert(&mut fields, &target, Some(value))
            };
            if !ok {
                return Err(vec![clash(&pointer)]);
            }
        }
        let body = render_object(&fields, 4)?;
        self.functions.push_str(&format!(
            "\nfn mapping_row_{number}(row) {{\n{lists}    let out = {body};\n{optional}    out\n}}\n"
        ));
        Ok(number)
    }
}

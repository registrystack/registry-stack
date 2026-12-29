#!/usr/bin/env python3
from __future__ import annotations

import dataclasses
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "products" / "platform" / "scripts" / "check-config-conformance.py"

spec = importlib.util.spec_from_file_location("check_config_conformance", SCRIPT)
assert spec is not None and spec.loader is not None
gate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)

CANONICAL = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Registry Stack shared runtime configuration blocks",
    "$defs": {
        "ListenerBind": {"type": "string", "maxLength": 64},
        "ListenerConfig": {
            "type": "object",
            "properties": {"bind": {"$ref": "#/$defs/ListenerBind"}},
            "required": ["bind"],
        },
        "PackageConfig": {
            "type": "object",
            "properties": {"root": {"type": "string"}},
            "required": ["root"],
        },
    },
}

LOADER_SOURCE = """
use registry_platform_config::RuntimeConfigLoader;

pub fn load() {
    let _ = RuntimeConfigLoader::new(ENVELOPE);
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_reference_refuses_substitution() {}

    #[test]
    #[should_panic]
    fn an_authored_file_refuses_substitution() {}

    #[test]
    fn a_package_digest_mismatch_uses_the_shared_shape() {}
}
"""


def row(**changes: object) -> object:
    base = gate.Row(
        product="sample",
        loader_sources=("crates/sample/src",),
        runtime_schema="crates/sample/runtime.schema.json",
        shared_blocks=("ListenerBind", "ListenerConfig"),
        reference_refusal=gate.TestRef(
            "crates/sample/src/lib.rs", "a_reference_refuses_substitution"
        ),
        authored_refusal=gate.TestRef(
            "crates/sample/src/lib.rs", "an_authored_file_refuses_substitution"
        ),
        digest_mismatch=gate.TestRef(
            "crates/sample/src/lib.rs", "a_package_digest_mismatch_uses_the_shared_shape"
        ),
    )
    return dataclasses.replace(base, **changes)


class ConfigConformanceFixtureTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write_json(gate.CANONICAL_SCHEMA, CANONICAL)
        runtime = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "SampleRuntimeConfig",
            "type": "object",
            "$defs": {
                name: CANONICAL["$defs"][name]
                for name in ("ListenerBind", "ListenerConfig")
            }
            | {"AuditConfig": {"type": "object"}},
        }
        self.write_json("crates/sample/runtime.schema.json", runtime)
        self.write_text("crates/sample/src/lib.rs", LOADER_SOURCE)

    def write_json(self, relative: str, value: object) -> None:
        self.write_text(relative, json.dumps(value, indent=2) + "\n")

    def write_text(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def edit_runtime_schema(self, edit) -> None:
        path = self.root / "crates/sample/runtime.schema.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        edit(document["$defs"])
        self.write_json("crates/sample/runtime.schema.json", document)

    def problems(self, *rows: object) -> list[str]:
        return gate.check(self.root, rows or (row(),))

    def assert_one_problem(self, expected: str, *rows: object) -> None:
        problems = self.problems(*rows)
        self.assertEqual(1, len(problems), problems)
        self.assertIn(expected, problems[0])

    def test_a_conforming_product_passes(self) -> None:
        self.assertEqual([], self.problems())

    def test_an_altered_shared_block_is_refused(self) -> None:
        self.edit_runtime_schema(
            lambda defs: defs["ListenerBind"].update({"maxLength": 4096})
        )
        self.assert_one_problem(
            "sample: crates/sample/runtime.schema.json re-declares shared block "
            "ListenerBind instead of embedding it unchanged"
        )

    def test_a_missing_shared_block_is_refused(self) -> None:
        self.edit_runtime_schema(lambda defs: defs.pop("ListenerConfig"))
        self.assert_one_problem(
            "sample: crates/sample/runtime.schema.json does not embed shared "
            "block ListenerConfig"
        )

    def test_each_runtime_requires_its_representation_blocks(self) -> None:
        for product, missing in (
            ("adapter", "CallContextVerifierConfig"),
            ("breg", "CallContextVerifierConfig"),
            ("casework", "CallContextVerifierConfig"),
            ("documents", "CallContextVerifierConfig"),
            ("documents", "MandateCheckConfig"),
            ("notifications", "CallContextVerifierConfig"),
            ("document-generation", "CallContextVerifierConfig"),
            ("booking", "CallContextVerifierConfig"),
        ):
            with self.subTest(product=product, missing=missing):
                runtime = next(entry for entry in gate.ROWS if entry.product == product)
                canonical = {
                    name: {"type": "object"} for name in (*runtime.shared_blocks, missing)
                }
                defs = canonical.copy()
                del defs[missing]
                self.write_json(runtime.runtime_schema, {"$defs": defs})
                self.assertEqual(
                    [
                        f"{product}: {runtime.runtime_schema} does not embed "
                        f"shared block {missing}"
                    ],
                    gate.check_schema(self.root, runtime, canonical),
                )

    def test_an_undeclared_copy_of_a_shared_block_must_still_match(self) -> None:
        self.edit_runtime_schema(
            lambda defs: defs.update({"PackageConfig": {"type": "object"}})
        )
        self.assert_one_problem("re-declares shared block PackageConfig")

    def test_a_declared_block_the_platform_does_not_publish_is_refused(self) -> None:
        self.assert_one_problem(
            "sample: shared block AuditConfig is not in "
            "products/platform/generated/runtime-config-blocks.schema.json",
            row(shared_blocks=("ListenerBind", "ListenerConfig", "AuditConfig")),
        )

    def test_a_missing_runtime_schema_is_refused(self) -> None:
        (self.root / "crates/sample/runtime.schema.json").unlink()
        self.assert_one_problem(
            "sample: runtime schema crates/sample/runtime.schema.json is missing"
        )

    def test_a_product_without_the_shared_loader_is_refused(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            LOADER_SOURCE.replace("RuntimeConfigLoader::new(ENVELOPE)", "parse()"),
        )
        self.assert_one_problem(
            "sample: no source under crates/sample/src reads runtime.yaml through "
            "RuntimeConfigLoader"
        )

    def assert_loader_refused(self) -> None:
        self.assert_one_problem(
            "sample: no source under crates/sample/src reads runtime.yaml through "
            "RuntimeConfigLoader"
        )

    def without_loader(self) -> str:
        return LOADER_SOURCE.replace("RuntimeConfigLoader::new(ENVELOPE)", "parse()")

    def test_a_loader_call_inside_a_test_module_does_not_count(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            self.without_loader().replace(
                "fn a_reference_refuses_substitution() {}",
                "fn a_reference_refuses_substitution() {\n"
                "        let _ = RuntimeConfigLoader::new(ENVELOPE);\n    }",
            ),
        )
        self.assert_loader_refused()

    def test_a_loader_call_in_a_comment_or_a_string_does_not_count(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            self.without_loader()
            + "// RuntimeConfigLoader::new(ENVELOPE)\n"
            + "/* RuntimeConfigLoader::new(ENVELOPE) */\n"
            + 'const NOTE: &str = "RuntimeConfigLoader::new(ENVELOPE)";\n'
            + 'const RAW: &str = r#"RuntimeConfigLoader::new(ENVELOPE)"#;\n',
        )
        self.assert_loader_refused()

    def test_a_loader_call_in_a_test_only_module_file_does_not_count(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            self.without_loader()
            + "#[cfg(test)]\nmod loader_tests;\n"
            + '#[cfg(test)]\n#[path = "elsewhere/probe.rs"]\nmod probe;\n',
        )
        call = "fn t() { let _ = RuntimeConfigLoader::new(ENVELOPE); }\n"
        self.write_text("crates/sample/src/loader_tests.rs", call)
        self.write_text("crates/sample/src/elsewhere/probe.rs", call)
        self.assert_loader_refused()

    def test_a_loader_call_after_a_test_module_still_counts(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            self.without_loader()
            + "\npub fn late() { let _ = RuntimeConfigLoader::new(ENVELOPE); }\n",
        )
        self.assertEqual([], self.problems())

    def test_a_product_still_calling_the_legacy_expansion_is_refused(self) -> None:
        self.write_text(
            "crates/sample/src/legacy.rs",
            "fn read() { registry_platform_config::expand_config_env_vars(text) }\n",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/legacy.rs calls expand_config_env_vars"
        )

    def test_a_missing_reference_refusal_test_is_refused(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            LOADER_SOURCE.replace("a_reference_refuses_substitution", "renamed"),
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs has no test named "
            "a_reference_refuses_substitution (a *Ref field must refuse ${VAR})"
        )

    def test_a_refusal_function_that_is_not_a_test_is_refused(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            LOADER_SOURCE.replace(
                "#[test]\n    #[should_panic]\n    fn an_authored",
                "fn an_authored",
            ),
        )
        self.assert_one_problem(
            "has no test named an_authored_file_refuses_substitution "
            "(an authored project file must refuse ${VAR})"
        )

    def test_a_missing_test_file_is_refused(self) -> None:
        self.assert_one_problem(
            "sample: test file crates/sample/src/missing.rs is missing",
            row(
                reference_refusal=gate.TestRef(
                    "crates/sample/src/missing.rs", "a_reference_refuses_substitution"
                )
            ),
        )

    def test_a_missing_digest_mismatch_test_is_refused(self) -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            LOADER_SOURCE.replace(
                "a_package_digest_mismatch_uses_the_shared_shape", "renamed"
            ),
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs has no test named "
            "a_package_digest_mismatch_uses_the_shared_shape "
            "(a package digest mismatch must report the shared expected-and-found shape)"
        )

    def test_the_inventory_refuses_a_missing_product_row(self) -> None:
        rows = tuple(row for row in gate.ROWS if row.product != "evidence")
        self.assertEqual(
            ["missing conformance rows: evidence"], gate.check_inventory(rows)
        )

    def test_an_exemption_needs_a_reason(self) -> None:
        self.assert_one_problem(
            "sample: the authored_refusal exemption needs a reason",
            row(authored_refusal=gate.Exemption("")),
        )

    def test_a_digest_exemption_needs_a_reason(self) -> None:
        self.assert_one_problem(
            "sample: the digest_mismatch exemption needs a reason",
            row(digest_mismatch=gate.Exemption("")),
        )

    def test_a_runtime_without_a_package_can_explain_digest_non_applicability(self) -> None:
        self.assertEqual(
            [],
            self.problems(row(digest_mismatch=gate.Exemption("no installed package"))),
        )

    def test_a_runtime_holding_a_package_cannot_exempt_its_digest_proof(self) -> None:
        self.with_runtime_struct(self.RUNTIME_STRUCT)
        problems = self.problems(dataclasses.replace(
            self.block_row(), digest_mismatch=gate.Exemption("not tested")
        ))
        self.assertEqual(
            ["sample: a runtime holding PackageConfig must name a digest mismatch test"],
            problems,
        )

    def test_an_exempt_schema_declares_no_shared_blocks(self) -> None:
        self.assert_one_problem(
            "sample: a product without a runtime schema declares no shared blocks",
            row(runtime_schema=gate.Exemption("no generated runtime schema")),
        )

    def test_exemptions_with_reasons_pass(self) -> None:
        self.assertEqual(
            [],
            self.problems(
                row(
                    runtime_schema=gate.Exemption("no generated runtime schema"),
                    shared_blocks=(),
                    reference_refusal=gate.Exemption("no *Ref field"),
                    authored_refusal=gate.Exemption("no authored project file"),
                )
            ),
        )

    def block_row(self, *blocks: object) -> object:
        return row(
            rust_blocks=blocks
            or (
                gate.RustBlock(
                    "crates/sample/src/lib.rs", "SampleRuntime", "package", "PackageConfig"
                ),
            )
        )

    def with_runtime_struct(self, declaration: str, imports: str = "PackageConfig") -> None:
        self.write_text(
            "crates/sample/src/lib.rs",
            f"use registry_platform_config::{{{imports}, RuntimeConfigLoader}};\n"
            + declaration
            + LOADER_SOURCE.replace(
                "use registry_platform_config::RuntimeConfigLoader;\n", ""
            ),
        )

    RUNTIME_STRUCT = """
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SampleRuntime {
    pub listener: ListenerRuntime,
    /// The sealed package.
    pub package: PackageConfig,
    #[serde(default)]
    pub limits: Limits,
}
"""

    def test_a_runtime_struct_holding_the_shared_type_passes(self) -> None:
        self.with_runtime_struct(self.RUNTIME_STRUCT)
        self.assertEqual([], self.problems(self.block_row()))

    def test_an_optional_shared_block_still_requires_the_shared_type(self) -> None:
        block = gate.RustBlock(
            "crates/sample/src/lib.rs", "SampleRuntime", "package", "PackageConfig",
            optional=True,
        )
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace("package: PackageConfig", "package: Option<PackageConfig>")
        )
        self.assertEqual([], self.problems(self.block_row(block)))
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace("package: PackageConfig", "package: Option<PackageRuntime>")
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs SampleRuntime.package is not typed "
            "Option<PackageConfig>",
            self.block_row(block),
        )

    def test_a_runtime_field_of_another_type_is_refused(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace(
                "pub package: PackageConfig", "pub package: PackageRuntime"
            )
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs SampleRuntime.package is not typed "
            "PackageConfig",
            self.block_row(),
        )

    def test_a_runtime_list_of_the_shared_type_passes(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace(
                "pub package: PackageConfig", "pub packages: Vec<PackageConfig>"
            )
        )
        self.assertEqual(
            [],
            self.problems(
                self.block_row(
                    gate.RustBlock(
                        "crates/sample/src/lib.rs",
                        "SampleRuntime",
                        "packages",
                        "PackageConfig",
                        repeated=True,
                    )
                )
            ),
        )

    def test_a_runtime_list_of_another_type_is_refused(self) -> None:
        for written in ("Vec<PackageRuntime>", "PackageConfig"):
            with self.subTest(written=written):
                self.with_runtime_struct(
                    self.RUNTIME_STRUCT.replace(
                        "pub package: PackageConfig", f"pub packages: {written}"
                    )
                )
                self.assert_one_problem(
                    "sample: crates/sample/src/lib.rs SampleRuntime.packages is not "
                    "typed Vec<PackageConfig>",
                    self.block_row(
                        gate.RustBlock(
                            "crates/sample/src/lib.rs",
                            "SampleRuntime",
                            "packages",
                            "PackageConfig",
                            repeated=True,
                        )
                    ),
                )

    def test_a_local_copy_of_a_shared_type_is_refused(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT + "pub struct PackageConfig { pub root: String }\n",
            imports="ListenerBind",
        )
        problems = self.problems(self.block_row())
        self.assertIn(
            "sample: crates/sample/src/lib.rs declares its own PackageConfig "
            "instead of using the shared block",
            problems,
        )
        self.assertIn(
            "sample: crates/sample/src/lib.rs does not import PackageConfig from "
            "registry_platform_config",
            problems,
        )

    def test_a_shared_type_named_by_its_full_path_passes(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace(
                "pub package: PackageConfig",
                "pub package: registry_platform_config::PackageConfig",
            ),
            imports="ListenerBind",
        )
        self.assertEqual([], self.problems(self.block_row()))

    def test_a_posture_gated_shared_type_passes(self) -> None:
        for written in (
            "Gated<PackageConfig>",
            "registry_platform_config::Gated<PackageConfig>",
        ):
            with self.subTest(written=written):
                self.with_runtime_struct(
                    self.RUNTIME_STRUCT.replace(
                        "pub package: PackageConfig", f"pub package: {written}"
                    ),
                    imports="Gated, PackageConfig",
                )
                self.assertEqual([], self.problems(self.block_row()))

    def test_a_posture_gated_field_of_another_type_is_refused(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace(
                "pub package: PackageConfig", "pub package: Gated<PackageRuntime>"
            ),
            imports="Gated, PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs SampleRuntime.package is not typed "
            "PackageConfig",
            self.block_row(),
        )

    def test_an_attribute_holding_an_array_does_not_hide_later_fields(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace(
                "    pub listener: ListenerRuntime,\n",
                "    #[cfg_attr(feature = \"schema\", schemars(extend("
                "\"x-registry-development-only\" = [\"sample.posture.http-origin\"])))]\n"
                "    pub listener: ListenerRuntime,\n",
            )
        )
        self.assertEqual([], self.problems(self.block_row()))

    def test_a_missing_runtime_struct_is_refused(self) -> None:
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs has no struct SampleRuntime",
            self.block_row(),
        )

    def test_a_runtime_struct_inside_a_test_module_does_not_count(self) -> None:
        self.with_runtime_struct(
            "#[cfg(test)]\nmod fixtures {\n" + self.RUNTIME_STRUCT + "}\n"
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs has no struct SampleRuntime",
            self.block_row(),
        )

    def test_a_rust_block_the_platform_does_not_publish_is_refused(self) -> None:
        self.with_runtime_struct(
            self.RUNTIME_STRUCT.replace("PackageConfig", "AuditConfig"),
            imports="AuditConfig",
        )
        self.assert_one_problem(
            "sample: shared block AuditConfig is not in "
            "products/platform/generated/runtime-config-blocks.schema.json",
            self.block_row(
                gate.RustBlock(
                    "crates/sample/src/lib.rs", "SampleRuntime", "package", "AuditConfig"
                )
            ),
        )

    TAGGED_UNION = """
#[derive(Deserialize)]
#[serde(remote = "Self", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RawSource {
    Database {},
    /// The sealed package.
    Sealed(PackageConfig),
}
registry_platform_yaml::tagged_union!(RawSource);
"""

    def variant_row(self) -> object:
        return self.block_row(
            gate.RustBlock(
                "crates/sample/src/lib.rs",
                "RawSource",
                "Sealed",
                "PackageConfig",
                variant=True,
            )
        )

    def test_a_tagged_variant_holding_the_shared_type_passes(self) -> None:
        self.with_runtime_struct(self.TAGGED_UNION, imports="PackageConfig")
        self.assertEqual([], self.problems(self.variant_row()))

    def test_a_tagged_variant_of_another_type_is_refused(self) -> None:
        self.with_runtime_struct(
            self.TAGGED_UNION.replace("Sealed(PackageConfig)", "Sealed(LocalStorage)"),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs RawSource::Sealed is not typed "
            "PackageConfig",
            self.variant_row(),
        )

    def test_a_tagged_variant_with_inline_members_is_refused(self) -> None:
        self.with_runtime_struct(
            self.TAGGED_UNION.replace(
                "Sealed(PackageConfig)", "Sealed { url: String, bucket: String }"
            ),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs RawSource::Sealed is not typed "
            "PackageConfig",
            self.variant_row(),
        )

    def test_a_missing_tagged_union_is_refused(self) -> None:
        self.with_runtime_struct(self.RUNTIME_STRUCT, imports="PackageConfig")
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs has no enum RawSource",
            self.variant_row(),
        )

    def test_a_variant_of_a_union_that_is_not_internally_tagged_is_refused(self) -> None:
        self.with_runtime_struct(
            self.TAGGED_UNION.replace(
                "registry_platform_yaml::tagged_union!(RawSource);\n", ""
            ),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs enum RawSource is not an internally "
            "tagged union; read it through tagged_union! or #[serde(tag = ...)]",
            self.variant_row(),
        )

    def test_a_variant_of_a_serde_internally_tagged_union_passes(self) -> None:
        self.with_runtime_struct(
            self.TAGGED_UNION.replace(
                "registry_platform_yaml::tagged_union!(RawSource);\n", ""
            ).replace('remote = "Self"', 'tag = "type"'),
            imports="PackageConfig",
        )
        self.assertEqual([], self.problems(self.variant_row()))

    def test_a_variant_of_an_adjacently_tagged_or_untagged_union_is_refused(
        self,
    ) -> None:
        for attribute in ('tag = "type", content = "spec"', "untagged"):
            with self.subTest(attribute=attribute):
                self.with_runtime_struct(
                    self.TAGGED_UNION.replace(
                        "registry_platform_yaml::tagged_union!(RawSource);\n", ""
                    ).replace('remote = "Self"', attribute),
                    imports="PackageConfig",
                )
                self.assert_one_problem(
                    "sample: crates/sample/src/lib.rs enum RawSource is not an "
                    "internally tagged union; read it through tagged_union! or "
                    "#[serde(tag = ...)]",
                    self.variant_row(),
                )

    STRUCT_VARIANT_UNION = """
#[derive(Deserialize)]
#[serde(remote = "Self", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RawStore {
    Database {},
    /// The sealed package, beside its own bound.
    Sealed {
        /// The package, flattened beside the tag.
        #[serde(rename(deserialize = "registry-platform-yaml/shared-block/package"))]
        #[cfg_attr(feature = "schema", schemars(flatten))]
        settings: Box<PackageConfig>,
        maximum_bytes: u64,
    },
}
registry_platform_yaml::tagged_union!(RawStore);
"""

    def member_row(self) -> object:
        return self.block_row(
            gate.RustBlock(
                "crates/sample/src/lib.rs",
                "RawStore",
                "Sealed",
                "PackageConfig",
                variant=True,
                member="settings",
            )
        )

    def test_a_struct_variant_flattening_the_shared_type_passes(self) -> None:
        for written in ("Box<PackageConfig>", "PackageConfig"):
            with self.subTest(written=written):
                self.with_runtime_struct(
                    self.STRUCT_VARIANT_UNION.replace("Box<PackageConfig>", written),
                    imports="PackageConfig",
                )
                self.assertEqual([], self.problems(self.member_row()))

    def test_a_struct_variant_member_of_another_type_is_refused(self) -> None:
        self.with_runtime_struct(
            self.STRUCT_VARIANT_UNION.replace("Box<PackageConfig>", "Box<LocalStorage>"),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs RawStore::Sealed.settings is not typed "
            "PackageConfig",
            self.member_row(),
        )

    def test_a_struct_variant_without_the_member_is_refused(self) -> None:
        self.with_runtime_struct(
            self.STRUCT_VARIANT_UNION.replace("settings:", "package:"),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs RawStore::Sealed.settings is not typed "
            "PackageConfig",
            self.member_row(),
        )

    def test_a_struct_variant_member_that_is_not_flattened_is_refused(self) -> None:
        self.with_runtime_struct(
            self.STRUCT_VARIANT_UNION.replace(
                '#[serde(rename(deserialize = "registry-platform-yaml/shared-block/package"))]\n',
                "",
            ),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs RawStore::Sealed.settings does not "
            "place the shared block beside the tag; mark it with the "
            "registry-platform-yaml/shared-block/ deserialize rename",
            self.member_row(),
        )

    def test_a_struct_variant_of_a_union_that_is_not_internally_tagged_is_refused(
        self,
    ) -> None:
        self.with_runtime_struct(
            self.STRUCT_VARIANT_UNION.replace(
                "registry_platform_yaml::tagged_union!(RawStore);\n", ""
            ),
            imports="PackageConfig",
        )
        self.assert_one_problem(
            "sample: crates/sample/src/lib.rs enum RawStore is not an internally "
            "tagged union; read it through tagged_union! or #[serde(tag = ...)]",
            self.member_row(),
        )

    HAND_LISTENER = {
        "type": "object",
        "required": ["bind"],
        "properties": {
            "bind": {
                "type": "string",
                "maxLength": 64,
                "description": "A socket address literal.",
                "allOf": [{"pattern": ":[0-9]+$"}],
            }
        },
    }

    def hand_row(self) -> object:
        return row(
            hand_schemas=(
                gate.HandSchema(
                    "crates/sample/hand.schema.json",
                    ("properties", "listener"),
                    "ListenerConfig",
                ),
            )
        )

    def write_hand_schema(self, listener: object) -> None:
        self.write_json(
            "crates/sample/hand.schema.json",
            {"type": "object", "properties": {"listener": listener}},
        )

    def test_a_hand_written_block_that_only_narrows_passes(self) -> None:
        self.write_hand_schema(self.HAND_LISTENER)
        self.assertEqual([], self.problems(self.hand_row()))

    def assert_hand_drift(self, listener: object, detail: str) -> None:
        self.write_hand_schema(listener)
        self.assert_one_problem(
            "sample: crates/sample/hand.schema.json at /properties/listener does "
            f"not match shared block ListenerConfig: {detail}",
            self.hand_row(),
        )

    def test_a_hand_written_block_with_a_changed_bound_is_refused(self) -> None:
        listener = json.loads(json.dumps(self.HAND_LISTENER))
        listener["properties"]["bind"]["maxLength"] = 4096
        self.assert_hand_drift(listener, "maxLength differs at /properties/bind")

    def test_a_hand_written_block_with_an_extra_member_is_refused(self) -> None:
        listener = json.loads(json.dumps(self.HAND_LISTENER))
        listener["properties"]["port"] = {"type": "integer"}
        self.assert_hand_drift(listener, "properties differ at /")

    def test_a_hand_written_block_that_drops_a_requirement_is_refused(self) -> None:
        listener = json.loads(json.dumps(self.HAND_LISTENER))
        listener["required"] = []
        self.assert_hand_drift(listener, "required differs at /")

    def test_a_hand_written_block_that_widens_is_refused(self) -> None:
        listener = json.loads(json.dumps(self.HAND_LISTENER))
        listener["properties"]["bind"]["anyOf"] = [{"type": "integer"}]
        self.assert_hand_drift(
            listener, "anyOf is not a narrowing keyword at /properties/bind"
        )

    def test_a_missing_hand_written_block_is_refused(self) -> None:
        self.write_json("crates/sample/hand.schema.json", {"type": "object"})
        self.assert_one_problem(
            "sample: crates/sample/hand.schema.json has no schema at "
            "/properties/listener",
            self.hand_row(),
        )

    def test_a_missing_canonical_schema_is_refused(self) -> None:
        (self.root / gate.CANONICAL_SCHEMA).unlink()
        problems = self.problems()
        self.assertEqual(
            [f"{gate.CANONICAL_SCHEMA} is missing; run {gate.GENERATOR_COMMAND}"],
            problems,
        )

    def fake_generator(self, rendered: str | None):
        def generate(output: Path) -> None:
            if rendered is None:
                raise gate.GeneratorFailed("generator exited with status 101")
            (output / Path(gate.CANONICAL_SCHEMA).name).write_text(
                rendered, encoding="utf-8"
            )

        return generate

    def test_a_fresh_canonical_schema_passes(self) -> None:
        committed = (self.root / gate.CANONICAL_SCHEMA).read_text(encoding="utf-8")
        self.assertEqual(
            [],
            gate.check_canonical_freshness(self.root, self.fake_generator(committed)),
        )

    def test_a_stale_canonical_schema_is_refused(self) -> None:
        self.assertEqual(
            [
                f"{gate.CANONICAL_SCHEMA} differs from its generator; run "
                f"{gate.GENERATOR_COMMAND}"
            ],
            gate.check_canonical_freshness(self.root, self.fake_generator("{}\n")),
        )

    def test_a_failing_generator_is_refused(self) -> None:
        self.assertEqual(
            [
                f"{gate.CANONICAL_SCHEMA} could not be regenerated: generator "
                "exited with status 101"
            ],
            gate.check_canonical_freshness(self.root, self.fake_generator(None)),
        )

    def test_main_reports_problems_and_fails(self) -> None:
        self.edit_runtime_schema(lambda defs: defs.pop("ListenerConfig"))
        completed = subprocess.run(
            (sys.executable, str(SCRIPT), "--root", str(self.root)),
            check=False,
            capture_output=True,
            text=True,
        )
        # The fixture root carries no product rows of its own, so every real
        # row reports its missing inputs; the exit status is what matters.
        self.assertEqual(1, completed.returncode)
        self.assertIn("runtime configuration conformance failed", completed.stderr)


class ConfigConformanceRepositoryTest(unittest.TestCase):
    def test_the_repository_conforms(self) -> None:
        self.assertEqual([], gate.check(ROOT, gate.ROWS))

    def test_every_row_names_a_distinct_product(self) -> None:
        products = [entry.product for entry in gate.ROWS]
        self.assertEqual(len(products), len(set(products)))


if __name__ == "__main__":
    unittest.main()

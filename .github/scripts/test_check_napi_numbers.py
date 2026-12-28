#!/usr/bin/env python3
"""Tests for the gate on the numbers that a Node.js binding takes."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import check_napi_numbers as gate


class NapiNumbersTest(unittest.TestCase):
    def problems(self, source: str, dependency: str = "napi-derive.workspace = true") -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            crate = Path(directory) / "crates" / "example"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text(f"[dependencies]\n{dependency}\n")
            (crate / "src" / "lib.rs").write_text(source)
            return gate.problems(Path(directory))[1]

    def assert_refused(self, item: str, integer: str, source: str) -> None:
        found = self.problems(source)
        self.assertEqual(1, len(found), found)
        self.assertIn(f"{item} takes `{integer}` from JavaScript", found[0])

    def test_every_integer_type_is_refused(self) -> None:
        for integer in ("u8", "i8", "u16", "i16", "u32", "i32", "i64", "u64", "usize", "isize", "f32", "NonZeroU32"):
            with self.subTest(integer=integer):
                self.assert_refused("fn `page`", integer, f"#[napi]\npub fn page(limit: {integer}) {{}}\n")

    def test_a_float_a_buffer_and_a_result_pass(self) -> None:
        self.assertEqual(
            [],
            self.problems(
                """
                #[napi(ts_args_type = "limit: number /* u32 */")]
                pub async fn page(&self, limit: Option<f64>, body: Buffer, raw: &[u8]) -> Result<Option<u32>> {
                    let limit: u32 = whole_number(limit)?;
                }
                """
            ),
        )

    def test_a_signature_on_several_lines_is_refused_at_its_line(self) -> None:
        source = """#[napi(
    ts_return_type = "Promise<Page>"
)]
#[allow(clippy::too_many_arguments)]
/// Read (one) page.
pub(crate) async fn page(
    &self,
    bounds: (f64, String), // not a u32
    limit: Option<
        u32,
    >,
) -> Result<Page> {}
"""
        self.assert_refused("fn `page`", "u32", source)
        self.assertIn("crates/example/src/lib.rs:10:", self.problems(source)[0])

    def test_a_method_a_setter_and_a_callback_are_refused(self) -> None:
        self.assert_refused("fn `seek`", "i64", "#[napi]\nimpl Page {\n #[napi]\n pub fn seek(&mut self, to: i64) {}\n}")
        self.assert_refused("fn `size`", "u32", "#[napi(setter)]\npub fn size(&mut self, size: u32) {}")
        self.assert_refused("fn `each`", "u32", "#[napi]\npub fn each(next: Function<String, u32>) {}")
        self.assert_refused("fn `each`", "u32", "#[napi]\npub fn each<F: Fn(f64) -> f64>(next: F, size: u32) {}")

    def test_an_object_a_tuple_and_an_enum_are_refused(self) -> None:
        self.assert_refused("struct `Page`", "u32", "#[napi(object)]\nstruct Page {\n cursor: String,\n limit: Option<u32>,\n}")
        self.assert_refused("struct `Range`", "i64", "#[napi(array)]\npub struct Range(pub f64, pub i64);")
        self.assert_refused("enum `Step`", "u8", '#[napi(discriminant = "kind")]\npub enum Step {\n Wait { days: u8 },\n Stop,\n}')

    def test_a_list_of_bytes_is_refused(self) -> None:
        self.assert_refused("fn `send`", "u8", "#[napi]\npub fn send(body: Vec<u8>) {}")

    def test_an_alias_of_an_integer_is_refused(self) -> None:
        self.assert_refused(
            "fn `read`",
            "Revision",
            "type Wide = i64;\ntype Revision = Option<Wide>;\n#[napi]\npub fn read(revision: Revision) {}",
        )

    def test_every_way_to_write_the_attribute_is_read(self) -> None:
        for attribute in ("#[napi_derive::napi]", '#[cfg_attr(feature = "node", napi(catch_unwind))]', "# [ napi ]"):
            with self.subTest(attribute=attribute):
                self.assert_refused("fn `page`", "u32", f"{attribute}\npub fn page(limit: u32) {{}}")

    def test_what_javascript_cannot_set_passes(self) -> None:
        for source in (
            "#[napi(object, object_from_js = false)]\npub struct Page { pub total: u32 }",
            "#[napi]\npub struct Client { attempts: u32, pub name: String }",
            "#[napi]\npub struct Client { #[napi(readonly)] pub attempts: u32 }",
            "fn internal(limit: u32) {}\npub struct Page { limit: u32 }",
            "#[napi]\npub struct Marker;\nfn internal(limit: u32) {}",
        ):
            with self.subTest(source=source):
                self.assertEqual([], self.problems(source))
        self.assert_refused("struct `Client`", "u32", "#[napi]\npub struct Client { pub attempts: u32 }")

    def test_a_crate_without_the_binding_macro_is_not_read(self) -> None:
        self.assertEqual([], self.problems("#[napi]\npub fn page(limit: u32) {}", 'serde = "1"'))

    def test_the_repository_passes(self) -> None:
        crates, found = gate.problems(gate.ROOT)
        bindings = list(gate.ROOT.glob("crates/registry-*-client-node/Cargo.toml"))
        self.assertTrue(bindings)
        self.assertEqual(len(bindings), crates)
        self.assertEqual([], found)


if __name__ == "__main__":
    unittest.main()

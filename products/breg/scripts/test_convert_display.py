# SPDX-License-Identifier: Apache-2.0
"""Verify the display conversion through its public file interface."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

SCRIPT = Path(__file__).with_name("convert-display.py")
REPO = Path(__file__).resolve().parents[3]
PROJECT = "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\n"
MODULE = "apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\n"

# Independent site specification matching the pre-conversion BReg authoring
# layout so maintained examples can be folded back to their retained display
# shape and round-tripped through convert-display.py.
_WORDS = frozenset(("label", "description"))
_DISPLAY = _WORDS | {"titleField"}
_GROUPING = frozenset(("presentation",))
_MODEL = _DISPLAY | _GROUPING
_RECORD_SITES = {
    ("fields", "[]"): _DISPLAY,
    ("derived", "[]", "fields", "[]"): _DISPLAY,
    ("accessProfiles", "*"): _WORDS,
    ("hooks", "[]"): _WORDS,
}
_COMMON_SITES = {
    ("recordTypes", "*"): _MODEL,
    **{("recordTypes", "*", *path): keys for path, keys in _RECORD_SITES.items()},
    ("actions", "*"): _MODEL,
    ("actions", "*", "inputs", "[]"): _DISPLAY,
    ("actions", "*", "execution", "proposal", "additionalForms", "*", "inputs", "[]"): _DISPLAY,
    ("actions", "*", "execution", "proposal", "hooks", "[]"): _WORDS,
    ("actions", "*", "execution", "proposal", "submitGuards", "identity", "[]"): {"label"},
}
_PROJECT_SITES = {
    ("project",): _DISPLAY,
    ("datasets", "*"): _DISPLAY,
    ("reviewAuthorities", "*"): _DISPLAY,
    ("externalRecordTypes", "*"): _DISPLAY,
    ("accessProfiles", "*"): _WORDS,
    ("statisticalDatasets", "*"): _WORDS,
    ("statisticalDatasets", "*", "measures", "*"): _WORDS,
}
_MODULE_SITES = {
    ("extendRecordTypes", "*", *path): keys for path, keys in _RECORD_SITES.items()
}


def _walk_nodes(node, pattern):
    if not pattern:
        yield node
        return
    segment, *rest = pattern
    if segment == "[]":
        if isinstance(node, yaml.SequenceNode):
            for child in node.value:
                yield from _walk_nodes(child, rest)
    elif isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if segment == "*" or key.value == segment:
                yield from _walk_nodes(value, rest)


def _line_start(text, index):
    return text.rfind("\n", 0, index) + 1


def _after_line(text, index):
    end = text.find("\n", index)
    return len(text) if end < 0 else end + 1


def _indent_block(block, amount=2):
    prefix = " " * amount
    return "".join(
        prefix + line if line.strip() else line for line in block.splitlines(keepends=True)
    )


def _to_retained_display(text):
    """Fold flat presentation members in a current authored file into display blocks."""
    root = yaml.compose(text, Loader=yaml.BaseLoader)
    kind = None
    for key, value in root.value:
        if key.value == "kind":
            kind = value.value
            break
    sites = _COMMON_SITES | (_PROJECT_SITES if kind == "BRegProject" else _MODULE_SITES)
    edits = []
    for pattern, allowed in sites.items():
        for parent in _walk_nodes(root, pattern):
            if not isinstance(parent, yaml.MappingNode) or parent.flow_style:
                continue
            entries = parent.value
            matched = [
                index
                for index, (key, _) in enumerate(entries)
                if key.value in allowed
            ]
            if not matched:
                continue
            assert matched == list(range(matched[0], matched[-1] + 1)), (
                f"expected contiguous presentation keys: {[entries[i][0].value for i in matched]}"
            )
            first_key = entries[matched[0]][0]
            indent = " " * first_key.start_mark.column
            span_start = _line_start(text, first_key.start_mark.index)
            if matched[-1] + 1 < len(entries):
                span_end = _line_start(text, entries[matched[-1] + 1][0].start_mark.index)
            else:
                last_end_mark = entries[matched[-1]][1].end_mark
                span_end = (
                    last_end_mark.index
                    if last_end_mark.column == 0
                    else _after_line(text, last_end_mark.index)
                )
            body_parts = []
            for idx in matched:
                key, value = entries[idx]
                item_start = _line_start(text, key.start_mark.index)
                if idx + 1 < len(entries):
                    item_end = _line_start(text, entries[idx + 1][0].start_mark.index)
                else:
                    item_end = span_end
                if key.value == "presentation" and isinstance(value, yaml.MappingNode):
                    first_child = value.value[0][0]
                    child_start = _line_start(text, first_child.start_mark.index)
                    body_parts.append(text[child_start:item_end])
                else:
                    body_parts.append(_indent_block(text[item_start:item_end], 2))
            replacement = f"{indent}display:\n" + "".join(body_parts)
            edits.append((span_start, span_end, replacement))
    retained = text
    for start, end, replacement in sorted(edits, reverse=True):
        retained = retained[:start] + replacement + retained[end:]
    return retained


class ConvertDisplayTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def authored(self, text, name="registry.yaml"):
        source = self.root / name
        source.write_bytes(text.encode("utf-8"))
        return source

    def convert(self, *files, write=True):
        options = ["--write"] if write else []
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *options, *map(str, files)],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_project_moves_only_legacy_presentation_at_declared_paths(self):
        contents = PROJECT + """
project:
  id: directory
  version: '1'
  canonicalBaseIri: https://directory.example.invalid
  defaultLanguage: en
  timezone: UTC
  display: {label: Directory, description: Service directory, titleField: name}
datasets:
  entries: {display: {label: Entries}}
reviewAuthorities:
  intake: {protocol: review-v1, display: {titleField: id}}
externalRecordTypes:
  reference: {display: {description: Outside reference}}
accessProfiles:
  reader: {display: {label: Reader}}
recordTypes:
  entry:
    display: {label: Entry, group: Records, titleField: name, purpose: domain}
    fields:
      - display: {label: Name, description: Office name}
        id: name
        type: string
    derived:
      - fields: [{id: key, display: {description: Derived key}}]
    accessProfiles:
      local-reader: {display: {description: Local readership}}
    hooks:
      - id: count
        display: {label: Count records}
actions:
  update:
    display: {group: Changes, purpose: processing, label: Update}
    execution:
      mode: proposal
      proposal:
        additionalForms:
          correction:
            inputs: [{id: note, display: {description: Optional note}}]
        hooks:
          - id: decided
            display: {label: Decision hook}
        submitGuards:
          identity: [{id: confirmed, display: {label: Confirmed identity}}]
    inputs: [{id: entry, display: {label: Desired entry}}]
    plan:
      type: fixed
      effects:
        - id: write
          set:
            display: {literal: {display: {label: Keep this payload}}}
statisticalDatasets:
  counts:
    display: {label: Counts}
    measures:
      total: {type: count, display: {description: Total per period}}
"""
        source = self.authored(contents)
        proposed = self.convert(source, write=False)
        self.assertEqual(proposed.returncode, 0, proposed.stderr)
        self.assertIn("would convert", proposed.stdout)
        self.assertEqual(source.read_bytes(), contents.encode("utf-8"))

        result = self.convert(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        after = yaml.safe_load(source.read_text())
        self.assertEqual(
            after["project"],
            {
                "id": "directory",
                "version": "1",
                "canonicalBaseIri": "https://directory.example.invalid",
                "defaultLanguage": "en",
                "timezone": "UTC",
                "label": "Directory",
                "description": "Service directory",
                "titleField": "name",
            },
        )
        self.assertEqual(after["datasets"]["entries"], {"label": "Entries"})
        self.assertEqual(after["reviewAuthorities"]["intake"]["titleField"], "id")
        self.assertEqual(after["externalRecordTypes"]["reference"]["description"], "Outside reference")
        self.assertEqual(after["accessProfiles"]["reader"], {"label": "Reader"})
        record = after["recordTypes"]["entry"]
        self.assertNotIn("display", record)
        self.assertEqual(record["presentation"], {"purpose": "domain", "group": "Records"})
        self.assertEqual(record["titleField"], "name")
        self.assertEqual(
            record["fields"][0],
            {"id": "name", "type": "string", "label": "Name", "description": "Office name"},
        )
        self.assertEqual(record["derived"][0]["fields"][0]["description"], "Derived key")
        self.assertEqual(record["accessProfiles"]["local-reader"]["description"], "Local readership")
        self.assertEqual(record["hooks"][0]["label"], "Count records")
        action = after["actions"]["update"]
        self.assertNotIn("display", action)
        self.assertEqual(action["presentation"], {"purpose": "processing", "group": "Changes"})
        self.assertEqual(action["inputs"][0]["label"], "Desired entry")
        proposal = action["execution"]["proposal"]
        self.assertEqual(
            proposal["additionalForms"]["correction"]["inputs"][0]["description"], "Optional note"
        )
        self.assertEqual(proposal["hooks"][0]["label"], "Decision hook")
        self.assertEqual(proposal["submitGuards"]["identity"][0]["label"], "Confirmed identity")
        before = yaml.safe_load(contents)
        self.assertEqual(action["plan"], before["actions"]["update"]["plan"])
        self.assertIn(
            "            display: {literal: {display: {label: Keep this payload}}}\n",
            source.read_text(),
        )
        counts = after["statisticalDatasets"]["counts"]
        self.assertEqual(counts["label"], "Counts")
        self.assertEqual(counts["measures"]["total"]["description"], "Total per period")

        migrated = source.read_bytes()
        second = self.convert(source)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(source.read_bytes(), migrated)

    def test_module_extensions_rewrite_fields_derived_fields_profiles_and_hooks(self):
        source = self.authored(
            MODULE + """
id: directory-extension
version: '1'
dependencies: [directory-base]
extendRecordTypes:
  entry:
    fields: [{id: note, classification: internal, display: {label: Note}}]
    derived: [{fields: [{id: key, display: {titleField: name}}]}]
    accessProfiles:
      extension-reader: {display: {description: Read extension fields}}
    hooks: [{id: refresh, display: {label: Refresh}}]
recordTypes:
  new-entry: {display: {}}  # A standalone Record type
""",
            "module.yaml",
        )
        result = self.convert(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        after = yaml.safe_load(source.read_text())
        extension = after["extendRecordTypes"]["entry"]
        self.assertEqual(after["dependencies"], ["directory-base"])
        self.assertEqual(extension["fields"][0]["label"], "Note")
        self.assertEqual(extension["derived"][0]["fields"][0]["titleField"], "name")
        self.assertEqual(extension["accessProfiles"]["extension-reader"]["description"], "Read extension fields")
        self.assertEqual(extension["hooks"][0]["label"], "Refresh")
        self.assertEqual(after["recordTypes"]["new-entry"], {})
        self.assertIn("# A standalone Record type", source.read_text())

    def test_block_spans_preserve_comments_quotes_line_endings_and_scalar_value(self):
        plain = "\ufeff" + PROJECT + """# A project for a local office
project:
  id: directory
  # About the registry
  display: # Kept beside the presentation text
    # This comment names the owner
    label: 'Café: office #4'  # The quoted hash is literal
    description: |-
      The first line
      and the second.
  version: "2026.1" # Original spelling
recordTypes:
  entry:
    display:
      purpose: domain  # Keep the purpose comment
      label: Entry
      group: Primary
    route: entries  # Keep the untouched member bytes
"""
        source = self.authored(plain.replace("\n", "\r\n"))
        result = self.convert(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        after = source.read_bytes()
        self.assertTrue(after.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\n", after.replace(b"\r\n", b""))
        self.assertIn("  label: 'Café: office #4'  # The quoted hash is literal\r\n".encode(), after)
        self.assertIn(b"  # This comment names the owner\r\n", after)
        self.assertIn(b"  # Kept beside the presentation text\r\n", after)
        self.assertIn(b"  version: \"2026.1\" # Original spelling\r\n", after)
        self.assertIn(b"      purpose: domain  # Keep the purpose comment\r\n", after)
        self.assertIn(b"    route: entries  # Keep the untouched member bytes\r\n", after)
        document = yaml.safe_load(after)
        self.assertEqual(document["project"]["description"], "The first line\nand the second.")
        self.assertEqual(document["recordTypes"]["entry"]["presentation"], {"purpose": "domain", "group": "Primary"})

    def test_invalid_or_colliding_input_refuses_entire_write_batch(self):
        acceptable = PROJECT + "project: {id: directory, display: {label: Directory}}\n"
        good = self.authored(acceptable, "good.yaml")
        cases = [
            ("project: {id: directory, label: Already, display: {label: Old}}\n", "/project/label"),
            (
                "recordTypes: {entry: {presentation: {group: Existing}, display: {group: Old}}}\n",
                "/recordTypes/entry/presentation",
            ),
            ("project: {id: directory, display: {unfamiliar: Secret phrase}}\n", "/project/display"),
            ("project: {id: directory, display: &shared {label: Secret phrase}}\n", "anchor"),
            ("project: {id: directory, display: {label: One, label: Two}}\n", "duplicate key"),
            ("project: {id: directory, display: [Broken}\n", "invalid YAML"),
        ]
        for body, message in cases:
            with self.subTest(message=message):
                bad = self.authored(PROJECT + body, "bad.yaml")
                result = self.convert(good, bad)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("Secret phrase", result.stderr)
                self.assertEqual(bad.read_bytes(), (PROJECT + body).encode("utf-8"))
                self.assertEqual(good.read_bytes(), acceptable.encode("utf-8"))

    def test_refuses_a_document_outside_the_authored_envelopes(self):
        cases = (
            "kind: BRegRecord\nrecord: {display: {label: A payload}}\n",
            PROJECT.replace("kind: BRegProject", "kind: [BRegProject]"),
            PROJECT.replace("kind: BRegProject", "kind: {BRegProject: true}"),
        )
        for contents in cases:
            with self.subTest(contents=contents):
                source = self.authored(contents)
                result = self.convert(source)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("BRegProject or BRegModule", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(source.read_bytes(), contents.encode("utf-8"))

    def test_refuses_an_authored_snapshot_inside_a_sealed_package(self):
        contents = PROJECT + "project: {id: directory, display: {label: Directory}}\n"
        package = self.root / "package"
        (package / "source").mkdir(parents=True)
        (package / "SHA256SUMS").touch()
        (package / "package.json").touch()
        source = self.authored(contents, "package/source/registry.yaml")
        result = self.convert(source)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("outside the sealed package", result.stderr)
        self.assertEqual(source.read_bytes(), contents.encode("utf-8"))

    def test_refuses_to_write_a_result_that_exceeds_the_reader_limit(self):
        document = PROJECT + "recordTypes: {entry: {display: {group: Directory}}}\n"
        contents = document + "#" + "x" * (1024 * 1024 - len(document) - 1)
        source = self.authored(contents)
        result = self.convert(source)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("converted file would exceed 1 MiB", result.stderr)
        self.assertEqual(source.read_bytes(), contents.encode("utf-8"))

    def test_grouping_preserves_json_flow_spelling(self):
        document = yaml.safe_load(PROJECT)
        document["recordTypes"] = {"entry": {"display": {"label": "Entry", "group": "Records"}}}
        source = self.authored(json.dumps(document, indent=2), "registry.json")
        result = self.convert(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(source.read_text())["recordTypes"]["entry"],
            {"label": "Entry", "presentation": {"group": "Records"}},
        )

    def test_grouping_preserves_block_file_without_final_newline(self):
        source = self.authored(PROJECT + """recordTypes:
  entry:
    display:
      purpose: domain
      label: Entry
      group: Records""")
        result = self.convert(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(source.read_bytes().endswith(b"\n"))
        self.assertEqual(
            yaml.safe_load(source.read_text())["recordTypes"]["entry"],
            {"label": "Entry", "presentation": {"purpose": "domain", "group": "Records"}},
        )

    def test_representative_retained_examples_and_modules_match_current_and_reconvert_empty(self):
        projects = [
            "products/breg/examples/minimal",
            "products/breg/examples/facility",
            "products/breg/examples/external-views",
            "products/breg/examples/organisation-stewardship",
            "products/breg/examples/reviewed-change",
            "products/breg/fixtures/authoring-display",
            "products/platform/conformance/projects/breg",
            "products/breg/fixtures/generic-operator-workflows",
            "products/breg/fixtures/facility-registry-actions",
        ]
        for relative in projects:
            with self.subTest(project=relative):
                source_dir = REPO / relative
                target_dir = self.root / relative
                current_files = [source_dir / "registry.yaml"]
                modules_dir = source_dir / "modules"
                if modules_dir.is_dir():
                    current_files.extend(sorted(modules_dir.glob("*/module.yaml")))

                staged = []
                expected_changes = 0
                for current in current_files:
                    rel = current.relative_to(source_dir)
                    dest = target_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    current_text = current.read_text(encoding="utf-8")
                    retained_text = _to_retained_display(current_text)
                    if retained_text != current_text:
                        expected_changes += 1
                    dest.write_text(retained_text, encoding="utf-8")
                    staged.append((dest, current_text, retained_text))

                if relative.startswith("products/breg/examples/") or relative in (
                    "products/breg/fixtures/authoring-display",
                    "products/platform/conformance/projects/breg",
                ):
                    self.assertGreater(expected_changes, 0, f"{relative} should exercise display conversion")

                paths = [dest for dest, _, _ in staged]
                preview = self.convert(*paths, write=False)
                self.assertEqual(preview.returncode, 0, preview.stderr)
                self.assertIn(f"{expected_changes} file(s) would change", preview.stdout)
                for dest, _, retained_text in staged:
                    self.assertEqual(dest.read_text(encoding="utf-8"), retained_text)

                converted = self.convert(*paths, write=True)
                self.assertEqual(converted.returncode, 0, converted.stderr)
                self.assertIn(f"{expected_changes} file(s) converted", converted.stdout)
                for dest, current_text, _ in staged:
                    actual_text = dest.read_text(encoding="utf-8")
                    self.assertEqual(yaml.safe_load(actual_text), yaml.safe_load(current_text))
                    self.assertEqual(actual_text, current_text)

                second_preview = self.convert(*paths, write=False)
                self.assertEqual(second_preview.returncode, 0, second_preview.stderr)
                self.assertEqual(second_preview.stdout, "0 file(s) would change\n")

                second_write = self.convert(*paths, write=True)
                self.assertEqual(second_write.returncode, 0, second_write.stderr)
                self.assertEqual(second_write.stdout, "0 file(s) converted\n")
                for dest, current_text, _ in staged:
                    self.assertEqual(dest.read_text(encoding="utf-8"), current_text)

    def test_retained_module_files_convert_alongside_project_and_reconvert_empty(self):
        # Exercise a maintained project and module pair where both the project
        # and module files carry legacy display blocks, alongside an Action
        # effect whose payload legitimately writes a `label` field.
        conformance_project = REPO / "products/platform/conformance/projects/breg/registry.yaml"
        conformance_module = REPO / "products/platform/conformance/projects/breg/modules/contact-notes/module.yaml"
        action_module = REPO / "products/breg/fixtures/facility-registry-actions/modules/facility-registry-actions-core/module.yaml"

        flat_contact_module = conformance_module.read_text(encoding="utf-8").replace(
            "      note-editor:\n",
            "      note-editor:\n"
            "        label: Note editor\n"
            "        description: Edits internal contact notes.\n",
            1,
        )
        flat_action_module = action_module.read_text(encoding="utf-8").replace(
            "  facility:\n",
            "  facility:\n"
            "    label: Facility\n"
            "    presentation:\n"
            "      purpose: domain\n"
            "      group: Facilities\n",
            1,
        )
        self.assertIn("fromInput: label", flat_action_module)

        cases = [
            ("registry.yaml", conformance_project.read_text(encoding="utf-8")),
            ("modules/contact-notes/module.yaml", flat_contact_module),
            ("modules/facility-registry-actions-core/module.yaml", flat_action_module),
        ]
        staged = []
        for rel, flat_text in cases:
            dest = self.root / "with-modules" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            retained_text = _to_retained_display(flat_text)
            self.assertNotEqual(retained_text, flat_text, rel)
            self.assertIn("display:", retained_text, rel)
            dest.write_text(retained_text, encoding="utf-8")
            staged.append((dest, flat_text))

        paths = [dest for dest, _ in staged]
        result = self.convert(*paths, write=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{len(staged)} file(s) converted", result.stdout)
        for dest, flat_text in staged:
            actual_text = dest.read_text(encoding="utf-8")
            self.assertEqual(yaml.safe_load(actual_text), yaml.safe_load(flat_text))
            self.assertEqual(actual_text, flat_text)

        second_preview = self.convert(*paths, write=False)
        self.assertEqual(second_preview.returncode, 0, second_preview.stderr)
        self.assertEqual(second_preview.stdout, "0 file(s) would change\n")

        second_write = self.convert(*paths, write=True)
        self.assertEqual(second_write.returncode, 0, second_write.stderr)
        self.assertEqual(second_write.stdout, "0 file(s) converted\n")


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: Apache-2.0
"""Exercise an installed flow, using only the Python standard library.

python3 -IB authoring.py /path/to/flow [--export provider.json] [--target target.json]

Only supply public artefacts. The export is for discovery in a separate blank
project. The target is for the permit template. Omitted checks stay visible.
Exit 0 means the requested checks passed, 1 a discrepancy, 2 incorrect driver
usage and 3 a setup failure. No host or product service is started.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


STATUSES = ("complete", "domain-refusal", "usage-error", "operational-failure")
CODE = r"(?:flow|config|yaml|cli)(?:\.[a-z][a-z0-9]*(?:-[a-z0-9]+)*)+"
LITERAL = "Local baseline, approval unverified."


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def inventory(directory):
    """Include the relative names and bytes of files, and empty directories."""
    items = []
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError("Unexpected link")
        items.append((path.relative_to(directory).as_posix(),
                      digest(path.read_bytes()) if path.is_file() else "directory"))
    return digest(json.dumps(items, separators=(",", ":")).encode())


def document(raw):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("Duplicate key")
        return obj

    def invalid(_):
        raise ValueError("Non-JSON number")

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    if not isinstance(data, dict):
        raise ValueError("Expected one object")
    return data


def text_codes(text):
    return sorted(re.findall(r"(?:error|warning)\[(" + CODE + r")\]", text))


def public_file(path):
    limit = 1024 * 1024
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Public file too large")
    return data


def edit(path, old, new):
    data = path.read_text(encoding="utf-8")
    if data.count(old) != 1:
        raise ValueError("Starter changed")
    path.write_text(data.replace(old, new), encoding="utf-8")


class Walkthrough:
    def __init__(self, root, evidence):
        self.root = root
        self.work = root / "projects"
        self.work.mkdir()
        self.evidence = evidence

    def require(self, case, condition, problem):
        if not condition:
            self.evidence["failures"].append(f"{case}: {problem}")

    def run(self, case, args, expected):
        """Keep only stable public codes and hashes. Never log subprocess output."""
        before = inventory(self.work)
        with tempfile.TemporaryDirectory(dir=self.root) as home:
            result = subprocess.run(
                [self.root / "flow", *args], cwd=self.work, env={"HOME": home},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
            )
        after = inventory(self.work)
        run = {
            "case": case, "command": " ".join(("flow", *args)),
            "exit": result.returncode, "expected": expected, "codes": [],
            "stdoutDigest": digest(result.stdout), "stderrDigest": digest(result.stderr),
            "beforeDigest": before, "afterDigest": after,
        }
        self.evidence["runs"].append(run)
        self.require(case, result.returncode == expected, "unexpected exit")
        if args[0] != "init" and before != after:
            self.require(case, False, "command changed the sources")
            raise ValueError("Changed sources")
        if "--format" not in args:
            output = (result.stdout + b"\n" + result.stderr).decode("utf-8")
            run["codes"] = text_codes(output)
            self.require(case, output.strip(), "empty text")
            return run, output

        self.require(case, not result.stderr, "unexpected JSON stderr")
        try:
            report = document(result.stdout)
        except (ValueError, RecursionError):
            self.require(case, False, "expected one JSON object on stdout")
            return run, {}
        if args[0] != "help":
            self.require(case, report.get("status") == STATUSES[expected]
                         and report.get("ok") is (expected == 0), "inconsistent report status")
            findings = report.get("diagnostics")
            if isinstance(findings, list):
                codes = [d.get("code") for d in findings if isinstance(d, dict)]
                run["codes"] = sorted(c for c in codes if isinstance(c, str) and re.fullmatch(CODE, c))
                self.require(case, len(run["codes"]) == len(findings), "invalid diagnostic code")
            else:
                self.require(case, False, "missing diagnostics")
            if expected:
                self.require(case, run["codes"], "refusal without a diagnostic")
        return run, report

    def pair(self, case, command, expected=0, terms=(), text_terms=()):
        args = command.split()
        plain, text = self.run(case, args, expected)
        machine, report = self.run(case + "-json", [*args, "--format", "json"], expected)
        self.require(case, plain["exit"] == machine["exit"] and plain["codes"] == machine["codes"],
                     "text and JSON disagree")
        for phrase in text_terms:
            self.require(case, phrase in text, "missing human explanation")
        for term in terms:
            self.require(case, term in text and term in json.dumps(report),
                         f"missing shared detail {term}")
        return report, machine["codes"]

    def test(self, case, project, counts, expected=0):
        report, codes = self.pair(case, "test " + project, expected)
        fields = ("discovered", "run", "passed", "failed", "skipped")
        summary = report.get("simulation")
        self.require(case, isinstance(summary, dict) and summary.get("mode") == "synthetic"
                     and all(type(summary.get(k)) is int and summary[k] == v
                             for k, v in zip(fields, counts, strict=True)), "wrong synthetic example counts")
        return codes

    def copy(self, name, source="permits"):
        return Path(shutil.copytree(self.work / source, self.work / name))

    def opening(self):
        _, version = self.run("version", ["--version"], 0)
        self.require("version", re.fullmatch(r"flow \S+", version.strip()), "expected one version line")
        _, help_doc = self.run("help", ["help", "--format", "json"], 0)
        names = set(re.findall(r'[a-z][a-z0-9-]*', json.dumps(help_doc)))
        self.require("help", {"inspect", "at", "scaffold", "against", "target"} <= names,
                     "missing authoring options")
        self.run("blank", ["init", "draft"], 0)
        self.test("blank-test", "draft", (1, 1, 1, 0, 0))
        cases = list((self.work / "draft/examples").glob("*.json"))
        example = document(cases[0].read_bytes()) if len(cases) == 1 else {}
        self.require("blank", example.get("process") == "request"
                     and example.get("input") == example.get("responses") == {}
                     and example.get("expect") == {"calls": [], "route": ["start", "received"],
                                                   "end": "received", "output": {}},
                     "expected a single received example")
        self.run("permit", ["init", "permits", "--template", "permit"], 0)
        self.pair("discovery", "inspect permits", terms=("permit_issue", "offices.review"))
        self.pair("origin", "inspect permits --at permit_issue issue",
                  terms=("approval", "review.receipt"))
        self.pair("scaffold", "inspect permits --at permit_issue review --scaffold offices.review",
                  terms=("offices.review", "street_event", "read.application",
                         "read.venue", "read.day", "fee.band"))
        self.pair("check", "check permits")
        self.test("examples", "permits", (5, 5, 5, 0, 0))
        self.pair("proposal", "review permits")
        self.copy("previous")
        self.pair("comparison", "review permits --against previous", terms=(LITERAL,))

    def refusals(self):
        self.pair("syntax", "inspect permits --at permit_issue", 2)
        bad = self.copy("wrong-origin")
        edit(bad / "processes/issue.bpmn", 'name="approval" from="review.receipt"',
             'name="approval" from="read.application"')
        _, codes = self.pair("wrong-origin", "check wrong-origin", 1)
        self.require("wrong-origin", any("origin" in code for code in codes),
                     "missing origin finding")

        empty = self.copy("empty")
        shutil.rmtree(empty / "examples")
        codes = self.test("empty", "empty", (0, 0, 0, 0, 0), 1)
        self.require("empty", "flow.test.empty" in codes, "zero examples went unreported")

        # Count failing examples, even when one has more than one wrong assertion.
        wrong = self.copy("assertions")
        for name, end in (("approved", "refused"), ("refused", "issued")):
            path = wrong / f"examples/{name}.json"
            case = document(path.read_bytes())
            case["expect"].update(end=end, calls=[])
            path.write_text(json.dumps(case), encoding="utf-8")
        self.test("assertions", "assertions", (5, 5, 3, 2, 0), 1)

        missing = self.copy("no-export")
        (missing / "contracts/providers/casework.municipal.json").unlink()
        self.pair("no-export", "check no-export", 3)
        self.pair("no-baseline", "review permits --against absent", 3)

        malformed = self.copy("invalid")
        (malformed / "flow.yaml").write_bytes(b"project: [\n")
        _, source_codes = self.pair("malformed", "check invalid", 1)
        _, target_codes = self.pair("no-target", "check permits --target absent.json", 3)
        _, combined = self.pair("simultaneous", "check invalid --target absent.json", 3)
        self.require("simultaneous", source_codes and target_codes
                     and Counter(source_codes + target_codes) <= Counter(combined),
                     "missing one of the two independent failures")

    def export(self, content):
        # Declare the offer in a separate local project. Grant it no service role.
        provider = document(content)
        name = provider.get("provider")
        api = provider.get("apiVersion")
        if not isinstance(api, str) or not api.startswith("id.registrystack.org/formats/flow/provider/"):
            raise ValueError("Invalid provider format")
        version = api.rsplit("/", 1)[-1]
        if (provider.get("kind") != "FlowProvider" or not isinstance(name, str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*", name)
                or len(name) > 240 or version not in {"v1alpha1", "v1alpha2"}):
            raise ValueError("Invalid export")
        offered = self.copy("offered", "draft")
        providers = offered / "contracts/providers"
        providers.mkdir(parents=True, exist_ok=True)
        (providers / f"{name}.json").write_bytes(content)
        manifest = offered / "flow.yaml"
        if version == "v1alpha2":
            # Version 2 is implicit in this format. Its examples use a timeline.
            edit(manifest, "capabilityVersion: 2\n", "")
            edit(manifest, "project.v1alpha1.schema.json", "project.v1alpha2.schema.json")
            edit(manifest, "/project/v1alpha1\n", "/project/v1alpha2\n")
            for path in (offered / "examples").glob("*.json"):
                edit(path, "/example/v1alpha1", "/example/v1alpha2")
                edit(path, '"responses": {}', '"events": []')
        with manifest.open("a", encoding="utf-8") as file:
            file.write(f"\nconnections:\n  offered: {name}\n")
        report, _ = self.pair("public-export", "inspect offered")
        self.require("public-export", name in json.dumps(report), "export unavailable for discovery")
        self.evidence["optional"]["export"] = digest(content)

    def target(self, content):
        revision = document(content).get("installationRevision")
        if not isinstance(revision, str) or not re.fullmatch("sha256:[0-9a-f]{64}", revision):
            raise ValueError("Invalid snapshot revision")
        (self.work / "target.json").write_bytes(content)
        report, _ = self.pair("target", "check permits --target target.json",
                              terms=(revision,),
                              text_terms=("Matches snapshot. Live access still needs checking.",))
        target = report.get("target")
        self.require("target", isinstance(target, dict) and target.get("status") == "match"
                     and target.get("liveChecks"),
                     "expected static permit match")
        self.evidence["optional"]["target"] = digest(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flow", type=Path, help="installed flow executable")
    parser.add_argument("--export", type=Path, help="public FlowProvider to discover in a blank project")
    parser.add_argument("--target", type=Path, help="public FlowTarget expected to match the permit template")
    args = parser.parse_args()
    evidence = {"runs": [], "failures": [], "optional": {"export": "omitted", "target": "omitted"}}
    phase = "binary"
    try:
        with tempfile.TemporaryDirectory(prefix="flow-authoring-") as directory:
            root = Path(directory)
            binary = root / "flow"
            shutil.copyfile(args.flow, binary)
            binary.chmod(0o700)
            with binary.open("rb") as file:
                evidence["binaryDigest"] = "sha256:" + hashlib.file_digest(file, "sha256").hexdigest()
            checks = Walkthrough(root, evidence)
            phase = "opening"
            checks.opening()
            phase = "refusals"
            checks.refusals()
            if args.export:
                phase = "export"
                checks.export(public_file(args.export))
            if args.target:
                phase = "target"
                checks.target(public_file(args.target))
        code = 1 if evidence["failures"] else 0
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        evidence["failures"].append(f"{phase}: unable to complete check")
        code = 3
    evidence["ok"] = code == 0
    print(json.dumps(evidence, sort_keys=True, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

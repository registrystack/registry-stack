# SPDX-License-Identifier: Apache-2.0
"""Read-only, model-free consumer for the public authoring corpus.

Only a trusted host chooses the executable and the project. The question never
contains a path, an executable, authority facts or caller-supplied file bytes.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SITE = HERE / "harbour"
PROTOCOL = "registry-authoring/v1"
SCOPE = "local"
RECOVERY = "Build the matching registry-language-server with registry-authoring/v1."
STATES = {"complete", "partial", "stale", "ambiguous", "unavailable"}


class Refused(Exception):
    """A fixed reason suitable for returning without disclosing tool output."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def span(text, token, inside=None):
    """Select a unique literal, optionally within a unique longer fragment."""
    context = inside if inside is not None else token
    require(text.count(context) == 1 and context.count(token) == 1,
            "The expected source token is missing or ambiguous.")
    before = text[:text.index(context) + context.index(token)]
    line = before.count("\n")
    column = len(before.rsplit("\n", 1)[-1].encode("utf-16-le")) // 2
    return {
        "start": {"line": line, "character": column},
        "end": {"line": line, "character": column + len(token.encode("utf-16-le")) // 2},
    }


def validate(reply):
    require(isinstance(reply, dict) and reply.get("protocol") == PROTOCOL, RECOVERY)
    require(all(k in reply for k in ("build", "revision", "scope", "operation",
                                     "position", "basis", "target", "coverage"))
            and all(isinstance(reply.get(k), list) for k in (
                "locations", "completions", "facts", "enabled", "diagnostics")),
            "Incomplete response. Check the tool version.")
    require(isinstance(reply["coverage"], dict)
            and reply["coverage"].get("status") in STATES
            and all(isinstance(reply["coverage"].get(k), list)
                    for k in ("relationships", "reasons"))
            and isinstance(reply["revision"], str)
            and re.fullmatch("[0-9a-f]{64}", reply["revision"])
            and reply["basis"] in ("saved", "editing", "review"),
            "Unknown coverage or source revision. Refresh the selection.")


def same_json(first, second):
    # JSON true and 1 compare equal with ordinary Python equality.
    return json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def compare(first, second):
    """Require unmodified v1 payloads from the same request and source revision."""
    for reply in (first, second):
        validate(reply)
        require(reply["coverage"]["status"] in ("complete", "partial"),
                "A missing or stale answer cannot establish parity.")
    require(first["revision"] == second["revision"], "Input revisions differ.")
    require(same_json(first, second), "Consumers disagree on this revision.")


def server_environment():
    """Allow only the macOS library directory identified by the host's Cargo build."""
    runtime = os.environ.get("REGISTRY_CARGO_RUNTIME_LIBRARY_PATH")
    if sys.platform != "darwin" or runtime is None:
        return {}
    require(Path(runtime).is_absolute() and os.pathsep not in runtime, RECOVERY)
    return {"DYLD_FALLBACK_LIBRARY_PATH": runtime}


def invoke(binary, root, args, payload=None):
    """Run the pinned command without exposing stderr, paths or malformed output."""
    try:
        run = subprocess.run([binary, *args], cwd=root, env=server_environment(),
                             input=b"" if payload is None else json.dumps(payload).encode(),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                             check=False)
        require(not run.stderr and len(run.stdout) <= 16 * 1024 * 1024, RECOVERY)
        data = json.loads(run.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise Refused(RECOVERY) from exc
    require(isinstance(data, dict) and data.get("protocol") == PROTOCOL, RECOVERY)
    return run.returncode, data


def discover(binary, root):
    code, info = invoke(binary, root, ["--authoring-capabilities"])
    require(code == 0 and info.get("build") and
            {"definition", "references", "completion", "diagnostics"}
            .issubset(info.get("operations", [])), RECOVERY)
    return info


def request(operation, **selector):
    return {"protocol": PROTOCOL, "scope": SCOPE, "operation": operation, **selector}


def saved(binary, root, entry, question, build):
    code, reply = invoke(binary, root, ["--authoring-query", entry], question)
    require(code == 0, "Query refused. Refresh the admitted project and retry.")
    validate(reply)
    require(reply["build"] == build and reply["scope"] == SCOPE
            and reply["basis"] == "saved" and reply["operation"] == question["operation"]
            and reply["position"] == question.get("position"),
            "The result does not match the saved request.")
    expected = question.get("expectedRevision")
    if expected is not None and reply["coverage"]["status"] != "stale":
        require(reply["revision"] == expected, "Source changed. Ask again.")
    return reply


def explain(reply, cases):
    """Only answer this particular question from this particular declaration."""
    validate(reply)
    require(reply["scope"] == SCOPE and reply["operation"] == "access"
            and reply["basis"] == "saved" and reply["target"] == cases["identity"]
            and reply["revision"] == cases["revision"] and reply["position"] == cases["position"]
            and reply["coverage"]["status"] in ("complete", "partial"),
            "No current declaration. Refresh the selection.")
    declarations = [f for f in reply["facts"] if f.get("kind") == "accessDeclaration"]
    require(len(declarations) == 1 and same_json(declarations[0], cases["declaration"])
            and declarations[0].get("checked") is False,
            "No unique matching declaration. Ask the owner to review the change.")
    for citation in cases["citations"]:
        require(any(location.get("provider") in ("service-compiler", "breg-declaration")
                    and all(location.get(k) == v for k, v in citation.items())
                    for location in reply["locations"]), "Missing source evidence.")
    declaration = declarations[0]
    minimum = declaration["requiredFilters"][0]["minimumLength"]
    return {
        "question": "Can visitors search by holder name?",
        "answer": (
            "No. Public searcher uses Public search to list active licences. "
            "Holder name can be returned. Only licence number is filterable. "
            f"A licence number of at least {minimum} characters is required. "
            "Adding holder name as a filter would widen public access and still require "
            "a licence number. The service identity needs the required scope. "
            "The owner must decide on any change. "
            "The handler is empty, so runtime results are unknown."
        ),
        "basis": reply["basis"], "revision": reply["revision"],
        "coverage": reply["coverage"]["status"], "provider": declaration["provider"],
        "checked": False, "handler": declaration["handler"],
        "conditions": declaration["conditions"] | {
            "requiresConsent": declaration["requiresConsent"], "publicBrowse": declaration["publicBrowse"],
        },
        "citations": cases["citations"],
        "samples": [{"length": n, "meetsMinimum": n >= minimum}
                    for n in declaration["suggestedTests"][0]["lengths"]],
        "proposedLicenceNumbers": ["Q17", "Q174", "Q1748"],
        "sampleBasis": "Proposed examples against the declaration only. No product run.",
    }


def queries(binary, cases, *, root=SITE):
    """A fixed set of saved queries. Callers cannot change the admitted inventory."""
    info = discover(binary, root)
    answers = {}
    operations = ("definition", "references", "completion", "hover", "diagnostics",
                  "symbols", "schema", "impact", "access")
    for operation in operations:
        require(operation in info["operations"], RECOVERY)
        question = request(operation, position=cases["position"], expectedRevision=cases["revision"])
        result = saved(binary, root, cases["selection"], question, info["build"])
        require(result["revision"] == cases["revision"]
                and result["coverage"]["status"] != "stale", "Source changed. Ask again.")
        require(result["coverage"]["status"] in ("complete", "partial"),
                f"No current {operation} result. Check the selected project and tool.")
        answers[operation] = result
    return answers


def navigation(answers, cases):
    for operation, relation, ranges in [
        ("definition", "definition", [cases["definition"]]),
        ("references", "reference", cases["references"]),
    ]:
        result = answers[operation]
        require(result["target"] == cases["identity"]
                and result["coverage"]["status"] in ("complete", "partial")
                and result["locations"] == [
                    {"file": cases["identity"]["project"], "target": cases["identity"],
                     "range": r, "relationship": relation, "provider": "native"} for r in ranges
                ], "Unexpected target, use, provider or range.")
    completions = answers["completion"]["completions"]
    require([item["label"] for item in completions] == cases["completion"]
            and all(item["range"] == cases["replacement"] and item["provider"] == "native"
                    and item["insertText"] == item["label"] for item in completions),
            "Unexpected configuration completion.")
    require(answers["hover"]["target"] == cases["identity"]
            and not answers["diagnostics"]["diagnostics"],
            "Unexpected hover target or reference diagnostic.")


def compare_capture(path, answers):
    other = json.loads(path.read_bytes())
    require(isinstance(other, dict) and other.keys() == answers.keys(), "Different operation sets.")
    for operation, reply in answers.items():
        compare(reply, other[operation])


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Trusted local registry-language-server build")
    parser.add_argument("--compare", type=Path, help="Raw saved replies keyed by operation")
    options = parser.parse_args()
    try:
        cases = json.loads((HERE / "cases.json").read_bytes())
        answers = queries(options.binary.resolve(), cases)
        navigation(answers, cases)
        result = explain(answers["access"], cases)
        if options.compare is not None:
            compare_capture(options.compare, answers)
            result["matched"] = list(answers)
        print(json.dumps(result, indent=2))
        return 0
    except Refused as exc:
        message = str(exc)
    except (ValueError, TypeError, AttributeError, OSError, KeyError):
        message = RECOVERY
    print(json.dumps({"unavailable": message}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

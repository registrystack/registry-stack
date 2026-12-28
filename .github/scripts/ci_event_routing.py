#!/usr/bin/env python3
"""Select CI from event commit endpoints, or request an explicit full sweep."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Iterable, Mapping

from ci_changes import (
    BREG_ENGINE_LANE, LockChange, ManifestChange, Workspace, classify, lock_change,
    manifest_change, write_github_outputs,
)
from ci_evidence import (
    CI_WORKFLOW_PATH, EvidenceError, collect, collect_queue_runs, git, proofs, queue_chain,
    read_collected, selection_record,
)
from ci_workflow import (
    Outputs, Workflow, WorkflowError, changed_jobs, remaining_outputs, select_jobs, split_unit,
)


@dataclass(frozen=True)
class TreeChange:
    """The difference between two trees, as far as routing reads it."""

    paths: tuple[str, ...]
    # Cargo.lock, ci.yml and the root Cargo.toml at both sides when they changed;
    # None marks a side where the file is absent or unreadable.
    lock_texts: tuple[str | None, str | None] | None = None
    workflow_texts: tuple[str | None, str | None] | None = None
    manifest_texts: tuple[str | None, str | None] | None = None


@dataclass(frozen=True)
class ProvenRun:
    """Work an earlier run proved, and what changed since."""

    run_id: int
    units: frozenset[str]
    # Between the trees both runs test, and between the bases they compare with.
    change: TreeChange
    base_change: TreeChange
    # When each unit ran, for a run whose work a pull request may pass on.
    times: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class QueueLink:
    """A merge queue run that tested one entry of a push to main."""

    run_id: int
    # What the entry changed, and what the later and the earlier entries did.
    entry: TreeChange
    later: TreeChange
    earlier: TreeChange


@dataclass(frozen=True)
class EventSelection:
    paths: tuple[str, ...]
    full_sweep: bool
    archive_base_ref: str
    archive_comparison_required: bool
    reason: str
    # Review defers broad assurance and the heavy integration tier to the
    # merge queue and the nightly sweep; a `ci:full` label opts a pull request
    # back into the heavy tier. A push to main runs platform line coverage.
    pull_request: bool = False
    ci_full: bool = False
    main_push: bool = False
    # Cargo.lock at the base and head commits when it changed; None marks a
    # side where it is absent or unreadable, which selects the complete matrix.
    lock_texts: tuple[str | None, str | None] | None = None
    # The root Cargo.toml at the same commits, on the same terms.
    manifest_texts: tuple[str | None, str | None] | None = None
    # The merge queue runs that together tested exactly this push to main.
    queue_links: tuple[QueueLink, ...] = ()
    event_name: str = ""
    # ci.yml at both sides of the comparison when it changed, and at its head.
    workflow_texts: tuple[str | None, str | None] | None = None
    workflow_text: str | None = None
    # Earlier runs of the same pull request, for a pull request or merge queue run.
    proven_runs: tuple[ProvenRun, ...] = ()

    @property
    def change(self) -> TreeChange:
        return TreeChange(
            self.paths, self.lock_texts, self.workflow_texts, self.manifest_texts
        )


# Product tests that hold the shape of another job of ci.yml: a contracts lane
# of the Base Registry Engine, and the docs suite. test_ci_event_routing.py
# finds a new reader of ci.yml. The release tooling checks run on every edit.
BREG_SHAPE_LANE = "contracts"
BREG_SHAPE_JOBS = frozenset({"breg-postgres-18", "docs"})
DOCS_SHAPE_JOBS = frozenset({"evidence-anchors"})


def read_queue_runs(path: Path | None) -> list[Any]:
    """Read the Actions API answer; an unusable one selects the ordinary run."""
    if path is None or not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        print(f"Merge queue runs cannot be read: {exc}")
        return []
    runs = document.get("workflow_runs") if isinstance(document, dict) else None
    return runs if isinstance(runs, list) else []


def commit_ref(repo: Path, ref: str) -> str:
    if not ref:
        return ""
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        cwd=repo, capture_output=True, text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def file_at(repo: Path, commit: str, path: str) -> str | None:
    result = subprocess.run(
        ["git", "show", f"{commit}:{path}"], cwd=repo, capture_output=True, text=True,
        check=False,
    )
    return result.stdout if result.returncode == 0 else None


def tree_change(repo: Path, base: str, head: str) -> TreeChange | None:
    """Compare two commits or trees, or return None when Git cannot."""
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head],
        cwd=repo, capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        return None
    paths = tuple(path for path in result.stdout.split("\0") if path)

    def both(path: str) -> tuple[str | None, str | None] | None:
        return (file_at(repo, base, path), file_at(repo, head, path)) if path in paths else None

    return TreeChange(paths, both("Cargo.lock"), both(CI_WORKFLOW_PATH), both("Cargo.toml"))


def proven_runs(
    repo: Path, event_name: str, collected: Any, base: str, head: str
) -> tuple[ProvenRun, ...]:
    """Check the collected evidence against the trees of this event."""
    runs = []
    for proof in proofs(repo, collected, event_name, base):
        change = tree_change(repo, proof.tree, head)
        base_change = tree_change(repo, proof.base, base)
        if change is None or base_change is None:
            print(f"Run {proof.run_id} gives no evidence: its tree cannot be compared")
            continue
        runs.append(ProvenRun(proof.run_id, proof.units, change, base_change, proof.times))
    return tuple(runs)


def queue_links(repo: Path, runs: Iterable[Any], base: str, head: str) -> tuple[QueueLink, ...]:
    """Return the runs that tested every entry of the push, or none at all."""
    links = []
    for run_id, before, after in queue_chain(runs, base, head):
        changes = [
            tree_change(repo, *pair) for pair in ((before, after), (after, head), (base, before))
        ]
        if None in changes:
            print(f"Merge queue run {run_id} cannot be compared with this push")
            return ()
        links.append(QueueLink(run_id, *changes))
    return tuple(links)


def select_event(
    repo: Path, event_name: str, event: dict[str, Any], head_sha: str,
    queue_runs: Iterable[Any] = (), evidence: Any = None,
) -> EventSelection:
    if event_name == "schedule":
        # A periodic reconstruction validates current locked bytes. It has no
        # before/after comparison and must not pretend HEAD proves immutability.
        return EventSelection((), True, "", False, "scheduled full sweep")
    pull_request = event.get("pull_request") or {}
    if event_name == "workflow_dispatch":
        base = "origin/main"
        head = head_sha
        full = event.get("inputs", {}).get("full", True)
        if full not in (True, False, "true", "false"):
            raise ValueError("workflow_dispatch full must be a boolean")
        full = full in (True, "true")
    elif event_name == "pull_request":
        base = (pull_request.get("base") or {}).get("sha", "")
        head = head_sha
        full = False
    elif event_name == "push":
        base, head, full = event.get("before", ""), head_sha, False
    elif event_name == "merge_group":
        base = event["merge_group"]["base_sha"]
        head = event["merge_group"]["head_sha"]
        full = False
    else:
        raise ValueError(f"unsupported CI event: {event_name}")
    flags = {
        "pull_request": event_name == "pull_request",
        "ci_full": event_name == "pull_request" and any(
            label.get("name") == "ci:full"
            for label in pull_request.get("labels", [])
        ),
        "main_push": event_name == "push",
        "event_name": event_name,
    }

    base_commit = commit_ref(repo, base)
    head_commit = commit_ref(repo, head)
    if not base_commit or not head_commit:
        # Run every gate, but leave the archive comparison visibly blocked if
        # its actual baseline is unavailable. Never substitute HEAD or HEAD^.
        return EventSelection(
            (), True, base_commit, True, "unavailable event comparison", **flags
        )
    if full:
        return EventSelection((), True, base_commit, True, "manual full sweep", **flags)
    if event_name == "pull_request":
        # Compare the tree CI tests with its base. A stale topic branch alone
        # would also count changes that have already landed on the base.
        topic = (pull_request.get("head") or {}).get("sha", "")
        merge = subprocess.run(
            ["git", "--no-optional-locks", "rev-list", "--parents", "-n", "1", "HEAD"],
            cwd=repo, capture_output=True, text=True,
            check=False,
        )
        if merge.returncode != 0 or merge.stdout.split() != [head_sha, base, topic]:
            return EventSelection(
                (), True, base_commit, True, "unverified pull request merge", **flags
            )
    change = tree_change(repo, base_commit, head_commit)
    if change is None:
        return EventSelection(
            (), True, base_commit, True, "failed event comparison", **flags
        )
    links = (
        queue_links(repo, queue_runs, base_commit, head_commit) if event_name == "push" else ()
    )
    reason = (
        "affected event paths"
        if not links
        else f"push already tested by merge queue runs {[link.run_id for link in links]}"
    )
    return EventSelection(
        change.paths, False, base_commit, True, reason,
        **flags, lock_texts=change.lock_texts, queue_links=links,
        workflow_texts=change.workflow_texts, manifest_texts=change.manifest_texts,
        workflow_text=file_at(repo, head_commit, CI_WORKFLOW_PATH),
        proven_runs=(
            proven_runs(repo, event_name, evidence, base_commit, head_commit)
            if event_name in ("pull_request", "merge_group") else ()
        ),
    )


def selection_lock_change(
    workspace: Workspace, selection: EventSelection | TreeChange
) -> LockChange | None:
    if selection.lock_texts is None:
        return None
    return lock_change(*selection.lock_texts, workspace)


def selection_manifest_change(
    workspace: Workspace, selection: EventSelection | TreeChange
) -> ManifestChange | None:
    if selection.manifest_texts is None:
        return None
    return manifest_change(*selection.manifest_texts, workspace)


def complete_outputs(workspace: Workspace) -> Outputs:
    """The widest selection a change can make, with every package and lane."""
    return classify(workspace, (), run_all=True, main_push=True)


def change_outputs(
    workspace: Workspace, change: TreeChange, event_name: str, **tier: Any
) -> Outputs:
    """Select the work of one change, routing an edit of ci.yml by its jobs.

    ``tier`` takes the event flags of ``classify``. A changed job runs in every
    tier, so an edit of a heavy job is proven before it reaches the merge
    queue. An edit that cannot be attributed keeps the complete matrix.
    """
    tier["lock_change"] = selection_lock_change(workspace, change)
    tier["manifest_change"] = selection_manifest_change(workspace, change)
    if change.workflow_texts is not None:
        try:
            base, head = (Workflow(text or "") for text in change.workflow_texts)
            jobs = changed_jobs(base, head)
            outputs = classify(
                workspace, [path for path in change.paths if path != CI_WORKFLOW_PATH],
                **tier,
            )
            outputs["release_tool"] = True
            outputs = select_jobs(head, outputs, jobs, event_name, complete_outputs(workspace))
            if BREG_SHAPE_JOBS & set(jobs) and not outputs["breg_contracts"]:
                outputs.update(breg_contracts=True, breg_contracts_lanes=[BREG_SHAPE_LANE])
            if (
                "breg-contracts" in jobs
                and "registry-breg" not in outputs["rust_packages"]
                and BREG_ENGINE_LANE not in outputs["breg_contracts_lanes"]
            ):
                outputs["breg_contracts_lanes"] = [
                    *outputs["breg_contracts_lanes"], BREG_ENGINE_LANE,
                ]
            if DOCS_SHAPE_JOBS & set(jobs):
                outputs["docs"] = True
            print(f"ci.yml selection: changed jobs {jobs}")
            return outputs
        except WorkflowError as error:
            print(f"ci.yml selection: complete matrix; {error}")
    return classify(workspace, change.paths, **tier)


def affected_units(
    workspace: Workspace, workflow: Workflow, units: frozenset[str], change: TreeChange,
    event_name: str,
) -> frozenset[str]:
    """Return the proven units a change can invalidate."""
    if not change.paths or not units:
        return frozenset()
    # Main selects the most of all events, and coverage besides.
    changed = change_outputs(workspace, change, event_name, main_push=True)
    if set(changed["rust_packages"]) >= workspace.package_names:
        # A shared build or CI input changed. It can also change what the
        # units mean, so nothing stays proven.
        return units
    if BREG_ENGINE_LANE in changed["breg_contracts_lanes"]:
        # An earlier run may have done the work of this lane in the Rust job.
        changed["rust_packages"] = sorted({*changed["rust_packages"], "registry-breg"})
    # Any change can affect the work that no path selects.
    changed.update({
        name: True for name, value in complete_outputs(workspace).items() if value is False
    })
    return workflow.affected_units(units, changed)


def reuse_outputs(
    workspace: Workspace, workflow: Workflow, selected: Outputs,
    runs: Iterable[ProvenRun], event_name: str,
) -> tuple[Outputs, dict[int, frozenset[str]]]:
    """Leave out of ``selected`` what earlier runs proved.

    A unit of work runs when this event selects it, and either no earlier run
    did it or a change since that run selects it. The second result names what
    each run supplied. This reads no repository and no network.
    """
    wanted = workflow.units(selected, event_name)
    compares = workflow.base_units(wanted)
    supplied: dict[int, frozenset[str]] = {}
    for run in runs:
        units = run.units & wanted
        supplied[run.run_id] = (
            units
            - affected_units(workspace, workflow, units, run.change, event_name)
            # A base that moved matters only to the jobs that compare with it.
            - affected_units(workspace, workflow, units & compares, run.base_change, event_name)
        )
    proven = frozenset().union(*supplied.values())
    if not proven:
        return selected, {}
    outputs = remaining_outputs(workflow, selected, proven, event_name)
    left_out = (wanted - workflow.units(outputs, event_name)) & proven
    return outputs, {run: units & left_out for run, units in supplied.items() if units & left_out}


def queue_proofs(
    workspace: Workspace, workflow: Workflow, links: Iterable[QueueLink]
) -> list[ProvenRun]:
    """Return what the merge queue runs of one push proved.

    A successful queue run stands for everything its entry selects. Where
    several entries merged together, the last run selects by its own entry
    only, so each run answers for its entry and a later entry that selects the
    same work answers for it again.
    """
    runs = []
    for link in links:
        queued = change_outputs(workspace, link.entry, "merge_group")
        # Main publishes coverage, whether or not the queue measured it too.
        queued["platform_coverage"] = False
        units = workflow.units(queued, "merge_group")
        runs.append(ProvenRun(link.run_id, units, link.later, link.earlier))
    return runs


def route(
    workspace: Workspace, selection: EventSelection
) -> tuple[Outputs, dict[int, frozenset[str]]]:
    """Return the routing outputs, and what each earlier run supplied."""
    if selection.full_sweep:
        outputs = classify(
            workspace, (), full_sweep=True, pull_request=selection.pull_request,
            ci_full=selection.ci_full, main_push=selection.main_push,
        )
    else:
        outputs = change_outputs(
            workspace, selection.change, selection.event_name,
            pull_request=selection.pull_request, ci_full=selection.ci_full,
            main_push=selection.main_push,
        )
    supplied: dict[int, frozenset[str]] = {}
    if not selection.full_sweep and (selection.proven_runs or selection.queue_links):
        try:
            workflow = Workflow(selection.workflow_text or "")
            runs = selection.proven_runs or queue_proofs(workspace, workflow, selection.queue_links)
            outputs, supplied = reuse_outputs(
                workspace, workflow, outputs, runs, selection.event_name
            )
        except WorkflowError as error:
            print(f"Earlier runs are not used: {error}")
    outputs = {
        **outputs,
        "archive_base_ref": selection.archive_base_ref,
        "archive_comparison_required": selection.archive_comparison_required,
    }
    return outputs, supplied


def selection_outputs(workspace: Workspace, selection: EventSelection) -> Outputs:
    return route(workspace, selection)[0]


def write_record(
    path: Path, repo: Path, selection: EventSelection, event: dict[str, Any],
    outputs: Outputs, supplied: dict[int, frozenset[str]], run_id: int,
) -> None:
    """Record what this run does itself, and what it takes from earlier runs."""
    if selection.event_name not in ("pull_request", "merge_group") or selection.full_sweep:
        return
    try:
        workflow = Workflow(selection.workflow_text or "")
        executes = workflow.units(outputs, selection.event_name)
        tree = git(repo, "rev-parse", "HEAD^{tree}")
    except (WorkflowError, EvidenceError) as error:
        print(f"This run publishes no evidence: {error}")
        return
    pull_request = event.get("pull_request") or {}
    head = pull_request["head"]["sha"] if pull_request else event["merge_group"]["head_sha"]
    record = selection_record(
        run_id=run_id, event_name=selection.event_name,
        pull_request=pull_request.get("number"), base=selection.archive_base_ref,
        head=head,
        tree=tree, executes=executes,
        inherits={
            unit: run.times[unit]
            for run in selection.proven_runs for unit in supplied.get(run.run_id, ())
        },
        outputs=outputs,
    )
    path.write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")


def summarize(units: Iterable[str]) -> str:
    """Name left-out work on one line, with the packages and lanes of each job."""
    jobs: dict[str, list[str]] = {}
    for unit in sorted(units):
        name, item, flag = split_unit(unit)
        jobs.setdefault(name, []).extend(part for part in (item, flag and f"+{flag}") if part)
    return ", ".join(
        f"{name} ({len(parts)} parts)" if len(parts) > 4
        else f"{name} ({' '.join(parts)})" if parts else name
        for name, parts in jobs.items()
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--github-output", type=Path)
    parser.add_argument(
        "--collect-evidence", type=Path,
        help="ask GitHub for the earlier runs this event can use, write them here and stop",
    )
    parser.add_argument(
        "--collect-queue-runs", type=Path,
        help="ask GitHub for the merge queue runs of this push, write them here and stop",
    )
    parser.add_argument("--evidence", type=Path, help="what --collect-evidence wrote")
    parser.add_argument("--record", type=Path, help="where to describe this selection")
    parser.add_argument(
        "--queue-runs", type=Path,
        help="what --collect-queue-runs wrote",
    )
    args = parser.parse_args()
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    event_name = os.environ["GITHUB_EVENT_NAME"]
    run_id = int(os.environ.get("GITHUB_RUN_ID") or 0)
    if args.collect_evidence is not None:
        collected = collect(
            Path.cwd(), os.environ["GITHUB_REPOSITORY"], event_name, event, run_id
        )
        args.collect_evidence.write_text(json.dumps(collected), encoding="utf-8")
        print(f"Earlier runs with a selection record: {[run['run_id'] for run in collected['runs']]}")
        return
    if args.collect_queue_runs is not None:
        runs = collect_queue_runs(
            os.environ["GITHUB_REPOSITORY"], event["before"], os.environ["GITHUB_SHA"]
        )
        args.collect_queue_runs.write_text(json.dumps({"workflow_runs": runs}), encoding="utf-8")
        print(f"Merge queue runs of this push: {[run.get('id') for run in runs]}")
        return
    if args.metadata is None or args.github_output is None:
        parser.error("--metadata and --github-output are required")
    selection = select_event(
        Path.cwd(), event_name, event, os.environ.get("GITHUB_SHA", ""),
        queue_runs=read_queue_runs(args.queue_runs), evidence=read_collected(args.evidence),
    )
    workspace = Workspace(json.loads(args.metadata.read_text(encoding="utf-8")))
    outputs, supplied = route(workspace, selection)
    write_github_outputs(
        args.github_output,
        {
            **outputs,
            "evidence_runs": " ".join(map(str, supplied)),
            "left_out": summarize(frozenset().union(*supplied.values())),
        },
    )
    if args.record is not None:
        write_record(args.record, Path.cwd(), selection, event, outputs, supplied, run_id)
    print(f"CI selection: {selection.reason}; changed paths: {len(selection.paths)}")
    if (change := selection_lock_change(workspace, selection)) is not None:
        routed = "complete matrix" if change.members is None else "affected packages"
        print(f"Cargo.lock selection: {routed}; {change.reason!r}")
    if (change := selection_manifest_change(workspace, selection)) is not None:
        routed = "complete matrix" if change.members is None else "affected packages"
        print(f"Cargo.toml selection: {routed}; {change.reason!r}")
    for run, units in supplied.items():
        print(f"Run {run} already proved: {summarize(units)}")
    print(json.dumps(outputs, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

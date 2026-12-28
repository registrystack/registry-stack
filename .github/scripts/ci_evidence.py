#!/usr/bin/env python3
"""Find earlier runs that already tested this change, and check their records.

Every run of a pull request or of the merge queue publishes a small record of
the tree it tested and the work it did. A later run may leave that work out.

What a run may trust depends on who reviewed the workflow that made the claim:

- The merge queue trusts only what a successful run executed at the exact head
  commit it merges. Reviewers approved that commit, its workflow and its
  scripts, and the queue would run the same ones.
- It never trusts what such a run inherited. That work ran in an earlier push,
  whose workflow nobody approved. It could have skipped every test and still
  published a passing record.
- A pull request run may use both, because the merge queue does not rely on
  its verdict for inherited work. It may also use the jobs that passed in a run
  that failed: the failed ones run again, and the merge queue still wants a
  successful run. A cancelled run gives no evidence.

Work counts for MAX_AGE from the moment it ran. A run that takes work from an
earlier one records when that work ran, so passing it on never renews it.

Anything missing, expired, malformed or mismatching gives no evidence, and the
run then selects its work as usual.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Iterable, Mapping
import urllib.parse
import zipfile

from ci_workflow import Workflow, WorkflowError, split_unit


CI_WORKFLOW_PATH = ".github/workflows/ci.yml"
SCHEMA = "registry-stack-ci-selection/v2"
ARTIFACT = "ci-selection"
RECORD_FILE = "ci-selection.json"
MAX_RECORD_BYTES = 1 << 20
# Advisories, tools and images move, so older work is done again. The records
# expire after the same time: ci.yml names it in days.
MAX_AGE = timedelta(days=7)
# A pull request seldom has more than two runs at one head: its last push, and
# the run a label started.
MAX_RUNS = 3
MAX_JOB_PAGES = 3
# The merge queue groups at most this many entries into one push that this
# routing follows. Each needs one request.
MAX_ENTRIES = 10
SHA = re.compile(r"[0-9a-f]{40}")
QUEUE_REF = re.compile(
    r"refs/heads/gh-readonly-queue/main/pr-([1-9][0-9]*)-([0-9a-f]{40})"
)

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

Api = Callable[[str], bytes]


class EvidenceError(ValueError):
    """The evidence is missing or does not show what it claims."""


@dataclass(frozen=True)
class Proof:
    """Work one earlier run proved for one tree."""

    run_id: int
    base: str
    tree: str
    # When each unit of work ran, which may be before this run.
    times: Mapping[str, str]

    @property
    def units(self) -> frozenset[str]:
        return frozenset(self.times)


def git(repo: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments], cwd=repo, capture_output=True, text=True, timeout=60, check=False,
    )
    if result.returncode != 0:
        raise EvidenceError(f"git {arguments[0]} failed")
    return result.stdout.strip()


def now() -> datetime:
    return datetime.now(timezone.utc)


def github_api(path: str) -> bytes:
    result = subprocess.run(["gh", "api", path], capture_output=True, timeout=30, check=False)
    if result.returncode != 0:
        raise EvidenceError("GitHub did not answer")
    return result.stdout


# --- Collection: needs the network and a token ------------------------------


def finished_run(run: Any, event: str, *conclusions: str) -> bool:
    return (
        isinstance(run, dict)
        and type(run.get("id")) is int
        and run.get("path") == CI_WORKFLOW_PATH
        and run.get("event") == event
        and run.get("status") == "completed"
        and run.get("conclusion") in conclusions
    )


def queue_entry(runs: Iterable[Any], head: str) -> tuple[int, str] | None:
    """Return the successful queue run of one commit, and the commit it was built on.

    The queue pushes the commit it tested. GitHub ends a queue branch with the
    commit that branch was built on.
    """
    for run in runs:
        if not finished_run(run, "merge_group", "success") or run.get("head_sha") != head:
            continue
        if match := QUEUE_REF.fullmatch(f"refs/heads/{run.get('head_branch')}"):
            return run["id"], match.group(2)
    return None


def queue_chain(runs: Iterable[Any], base: str, head: str) -> list[tuple[int, str, str]]:
    """Return the queue runs that lead from ``base`` to ``head``, newest first.

    Entries that merge together reach main in one push, and the last run covers
    only its own change. Each run must have succeeded on the commit the next
    one was built on. A gap proves nothing about the push.
    """
    runs = list(runs)
    chain = []
    commit = head
    while commit != base:
        entry = queue_entry(runs, commit)
        if entry is None or len(chain) == MAX_ENTRIES:
            return []
        run_id, before = entry
        chain.append((run_id, before, commit))
        commit = before
    return chain


def collect_queue_runs(
    repository: str, base: str, head: str, api: Api = github_api
) -> list[dict[str, Any]]:
    """List the queue runs of each entry of a push, as far as they link up."""
    listed: list[dict[str, Any]] = []
    commit = head
    for _ in range(MAX_ENTRIES):
        answer = json.loads(api(
            f"repos/{repository}/actions/workflows/ci.yml/runs"
            f"?event=merge_group&head_sha={commit}&per_page=100"
        ))
        listed += answer["workflow_runs"]
        entry = queue_entry(answer["workflow_runs"], commit)
        if entry is None or entry[1] == base:
            break
        commit = entry[1]
    return listed


def read_record(api: Api, repository: str, run_id: int) -> Any:
    answer = json.loads(
        api(f"repos/{repository}/actions/runs/{run_id}/artifacts?name={ARTIFACT}&per_page=2")
    )
    artifacts = answer["artifacts"]
    if len(artifacts) != 1:
        raise EvidenceError(f"run {run_id} has no single selection record")
    [artifact] = artifacts
    if (
        type(artifact.get("id")) is not int
        or artifact.get("name") != ARTIFACT
        or artifact.get("expired") is not False
        or (artifact.get("workflow_run") or {}).get("id") != run_id
        or not 0 < artifact.get("size_in_bytes", 0) <= MAX_RECORD_BYTES
    ):
        raise EvidenceError(f"the selection record of run {run_id} cannot be used")
    content = api(f"repos/{repository}/actions/artifacts/{artifact['id']}/zip")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        with archive.open(RECORD_FILE) as record:
            text = record.read(MAX_RECORD_BYTES + 1)
    if len(text) > MAX_RECORD_BYTES:
        raise EvidenceError(f"the selection record of run {run_id} is too large")
    return json.loads(text)


def read_jobs(api: Api, repository: str, run_id: int) -> list[list[str]]:
    """List the name and the conclusion of every job in a run's last attempt."""
    jobs: list[list[str]] = []
    for page in range(1, MAX_JOB_PAGES + 1):
        answer = json.loads(api(
            f"repos/{repository}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}"
        ))
        jobs += [[str(job["name"]), str(job["conclusion"])] for job in answer["jobs"]]
        if len(jobs) >= answer["total_count"]:
            return jobs
    raise EvidenceError(f"run {run_id} has too many jobs")


def collect(
    repo: Path, repository: str, event_name: str, event: dict[str, Any], own_run: int,
    api: Api = github_api,
) -> dict[str, Any]:
    """List the runs that may prove work of this event, with their records."""
    conclusions = ("success",)
    runs_path = f"repos/{repository}/actions/workflows/ci.yml/runs?event=pull_request"
    if event_name == "merge_group":
        group = event["merge_group"]
        match = QUEUE_REF.fullmatch(group["head_ref"])
        if match is None or match.group(2) != group["base_sha"]:
            raise EvidenceError("the merge queue branch does not name its pull request")
        number = int(match.group(1))
        git(repo, "fetch", "--quiet", "--no-tags", "origin", f"refs/pull/{number}/head")
        head = git(repo, "rev-parse", "--verify", "FETCH_HEAD^{commit}")
        query = f"{runs_path}&head_sha={head}&status=success&per_page=100"

        def same(run: dict[str, Any]) -> bool:
            return run.get("head_sha") == head
    elif event_name == "pull_request":
        number = event["pull_request"]["number"]
        source = event["pull_request"]["head"]
        head = source["sha"]
        branch = urllib.parse.quote(source["ref"], safe="")
        query = f"{runs_path}&branch={branch}&status=completed&per_page=50"
        conclusions = ("success", "failure")

        def same(run: dict[str, Any]) -> bool:
            return (
                run.get("head_branch") == source["ref"]
                and (run.get("head_repository") or {}).get("id") == source["repo"]["id"]
            )
    else:
        raise EvidenceError(f"{event_name} uses no earlier run")
    runs = [
        run for run in json.loads(api(query))["workflow_runs"]
        if finished_run(run, "pull_request", *conclusions) and run["id"] != own_run and same(run)
    ]
    collected = []
    for run in sorted(runs, key=lambda run: run["id"], reverse=True)[:MAX_RUNS]:
        try:
            record = read_record(api, repository, run["id"])
            failed = run["conclusion"] != "success"
            jobs = read_jobs(api, repository, run["id"]) if failed else None
            if event_name == "pull_request":
                # A rebased topic branch no longer reaches its earlier head.
                fetch_commit(repo, run["head_sha"])
        except (EvidenceError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
            print(f"Run {run['id']} gives no evidence: {type(error).__name__}")
            continue
        collected.append({
            "run_id": run["id"], "head": run["head_sha"], "record": record,
            "conclusion": run["conclusion"], "jobs": jobs, "created_at": run.get("created_at"),
        })
    return {
        "event": event_name, "pull_request": number, "head": head, "runs": collected,
        "collected_at": now().strftime(TIME_FORMAT),
    }


def fetch_commit(repo: Path, sha: Any) -> None:
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise EvidenceError("a run has no head commit")
    try:
        git(repo, "cat-file", "-e", f"{sha}^{{commit}}")
    except EvidenceError:
        git(repo, "fetch", "--quiet", "--no-tags", "origin", sha)


# --- Verification: needs only the repository --------------------------------


def moment(value: Any) -> datetime:
    if not isinstance(value, str):
        raise EvidenceError("a time is missing")
    return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)


def inherited_times(value: Any, ran: datetime) -> dict[str, str]:
    """Read when the work that a run took from earlier runs was done."""
    if not isinstance(value, dict):
        raise EvidenceError("a selection record names its work in an unknown way")
    if any(moment(time) > ran for time in value.values()):
        raise EvidenceError("its record takes work from a later run")
    return value


def names(value: Any) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise EvidenceError("a selection record names its work in an unknown way")
    return frozenset(value)


def passed_units(workflow: Workflow, units: frozenset[str], jobs: Any) -> frozenset[str]:
    """Keep the work of the jobs that passed as a whole in a run that failed.

    GitHub reports the displayed name of each job. ``workflow`` is the one the
    run used, so its titles name them. One failed, skipped or cancelled part of
    a matrix leaves the whole job unproven, and so does a name that more than
    one title fits.
    """
    titles = {
        name: re.compile(".+".join(map(re.escape, re.split(r"\$\{\{.*?\}\}", job.title))))
        for name, job in workflow.jobs.items()
    }
    passed: set[str] = set()
    spoiled: set[str] = set()
    for title, conclusion in jobs:
        fitting = [name for name, pattern in titles.items() if pattern.fullmatch(title)]
        (passed if conclusion == "success" and len(fitting) == 1 else spoiled).update(fitting)
    done = passed - spoiled
    # A job that asks whether a package is tested leaves part of its work to the
    # Rust jobs of the same run.
    testers = {job.name for job in workflow.jobs.values() if "rust_matrix" in job.reads}
    if not testers <= done:
        done -= {job.name for job in workflow.jobs.values() if job.asks}
    return frozenset(unit for unit in units if split_unit(unit)[0] in done)


def verify(repo: Path, collected: dict[str, Any], found: dict[str, Any], base: str) -> Proof:
    """Check one record against the repository, and return what it proves."""
    record = found["record"]
    run_id = found["run_id"]
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        raise EvidenceError("it has an unknown record format")
    if (
        record.get("run_id") != run_id
        or record.get("event") != "pull_request"
        or record.get("pull_request") != collected["pull_request"]
        or record.get("head") != found["head"]
    ):
        raise EvidenceError("its record describes another run")
    queue = collected["event"] == "merge_group"
    if queue and found["head"] != collected["head"]:
        raise EvidenceError("it tested another head commit")
    tested_base, tree = record.get("base"), record.get("tree")
    for value in (tested_base, tree):
        if not isinstance(value, str) or not SHA.fullmatch(value):
            raise EvidenceError("its record names no exact tree")
    # A pull request that changed its target compares with another history.
    git(repo, "merge-base", "--is-ancestor", tested_base, base)
    # Rebuild the tree instead of believing the record.
    if git(repo, "merge-tree", "--write-tree", tested_base, found["head"]) != tree:
        raise EvidenceError("its tree is not the merge of its commits")
    ran = moment(found.get("created_at"))
    executed, inherited = names(record.get("executes")), inherited_times(record.get("inherits"), ran)
    if found.get("conclusion") != "success":
        if queue or found.get("conclusion") != "failure":
            raise EvidenceError("it did not succeed")
        workflow = Workflow(git(repo, "show", f"{tree}:{CI_WORKFLOW_PATH}"))
        executed = passed_units(workflow, executed, found["jobs"])
    times = {} if queue else dict(inherited)
    times |= dict.fromkeys(executed, found["created_at"])
    oldest = moment(collected.get("collected_at")) - MAX_AGE
    return Proof(
        run_id, tested_base, tree,
        {unit: time for unit, time in times.items() if moment(time) >= oldest},
    )


def proofs(repo: Path, collected: Any, event_name: str, base: str) -> list[Proof]:
    """Return what the collected runs prove for this event, newest first.

    The merge queue adds up the runs of its exact head commit. A pull request
    uses its latest usable run, whose record already includes the earlier ones.
    """
    if not isinstance(collected, dict) or collected.get("event") != event_name:
        return []
    verified = []
    for found in collected.get("runs", []):
        try:
            verified.append(verify(repo, collected, found, base))
        except (
            EvidenceError, WorkflowError, KeyError, TypeError, ValueError,
            subprocess.SubprocessError,
        ) as error:
            print(f"Run {found.get('run_id')!r} gives no evidence: {error}")
            continue
        if event_name == "pull_request":
            break
    return verified


def read_collected(path: Path | None) -> Any:
    if path is None or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        print("The collected evidence cannot be read")
        return None


def selection_record(
    *, run_id: int, event_name: str, pull_request: int | None, base: str, head: str, tree: str,
    executes: Iterable[str], inherits: Mapping[str, str], outputs: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "run_id": run_id,
        "event": event_name,
        "pull_request": pull_request,
        "base": base,
        "head": head,
        "tree": tree,
        "executes": sorted(executes),
        "inherits": dict(inherits),
        "outputs": outputs,
    }

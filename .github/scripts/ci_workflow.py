#!/usr/bin/env python3
"""Read which routing outputs run which jobs of ci.yml, without a YAML parser.

The routing job has only the runner's system Python, so this splits the
workflow by its fixed indentation. Anything it does not recognise raises
WorkflowError, and its callers then keep the ordinary, wider selection.
test_ci_workflow.py holds the split equal to a full YAML parse.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Callable, Iterable

from ci_changes import rust_test_matrix


class WorkflowError(ValueError):
    """The workflow uses a construct that routing cannot attribute to a job."""


Outputs = dict[str, Any]
ROUTING_JOB = "changes"
# These name no work. The first marks the sweep, the others give a job the
# baseline it compares with.
CONTEXT_OUTPUTS = frozenset({"full_sweep", "archive_base_ref", "archive_comparison_required"})
RUST_LISTS = ("rust_packages", "rust_matrix")
EVENT_REFS = {
    "pull_request": "refs/pull/1/merge",
    "merge_group": "refs/heads/gh-readonly-queue/main/pr-1",
    "push": "refs/heads/main",
    "schedule": "refs/heads/main",
    "workflow_dispatch": "refs/heads/main",
}

JOB_KEY = re.compile(r"  ([A-Za-z_][A-Za-z0-9_-]*):\s*")
YAML_REFERENCE = re.compile(
    r"^\s*(?:- )?(?:[\w-]+:\s+)?[&*][A-Za-z_]|[\[{,]\s*[&*][A-Za-z_]|<<:", re.MULTILINE
)
OUTPUT_READ = re.compile(r"needs\.changes\.outputs\.(\w+)")
PACKAGE_QUESTION = re.compile(
    r"contains\(fromJSON\(needs\.changes\.outputs\.rust_packages\), '([A-Za-z0-9_-]+)'\)"
)
STATUS_FUNCTIONS = {"always": True, "success": True, "cancelled": False, "failure": False}
TOKEN = re.compile(r"\s*(?:(&&|\|\||==|!=|!|\(|\))|'([^']*)'|([A-Za-z_][A-Za-z0-9_.-]*))")


# --- Expressions -----------------------------------------------------------

Node = tuple[Any, ...]


def parse_expression(text: str) -> Node:
    """Parse the part of GitHub's expression language the job conditions use."""

    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(text):
        match = TOKEN.match(text, position)
        if match is None:
            raise WorkflowError(f"unknown expression: {text}")
        kind = ("operator", "string", "name")[match.lastindex - 1]
        tokens.append((kind, match.group(match.lastindex)))
        position = match.end()
    cursor = 0

    def take(*operators: str) -> str | None:
        nonlocal cursor
        if cursor < len(tokens) and tokens[cursor][0] == "operator" and tokens[cursor][1] in operators:
            cursor += 1
            return tokens[cursor - 1][1]
        return None

    def primary() -> Node:
        nonlocal cursor
        if take("!"):
            return ("not", primary())
        if take("("):
            node = either()
            if not take(")"):
                raise WorkflowError(f"unknown expression: {text}")
            return node
        if cursor >= len(tokens) or tokens[cursor][0] == "operator":
            raise WorkflowError(f"unknown expression: {text}")
        kind, value = tokens[cursor]
        cursor += 1
        if kind == "string":
            return ("string", value)
        if take("("):
            if value not in STATUS_FUNCTIONS or not take(")"):
                raise WorkflowError(f"unknown expression: {text}")
            return ("status", value)
        return ("name", value)

    def comparison() -> Node:
        left = primary()
        operator = take("==", "!=")
        return (operator, left, primary()) if operator else left

    def chain(operator: str, operand: Callable[[], Node]) -> Node:
        nodes = [operand()]
        while take(operator):
            nodes.append(operand())
        return nodes[0] if len(nodes) == 1 else (operator, *nodes)

    def both() -> Node:
        return chain("&&", comparison)

    def either() -> Node:
        return chain("||", both)

    node = either()
    if cursor != len(tokens):
        raise WorkflowError(f"unknown expression: {text}")
    return node


def walk(node: Node) -> Iterable[Node]:
    yield node
    for child in node[1:]:
        if isinstance(child, tuple):
            yield from walk(child)


def evaluate(node: Node, lookup: Callable[[str], str], deferring: bool) -> Any:
    """Evaluate a condition. ``deferring`` ignores ``output != 'true'`` guards."""

    kind = node[0]
    if kind in ("&&", "||"):
        values = (bool(evaluate(child, lookup, deferring)) for child in node[1:])
        return all(values) if kind == "&&" else any(values)
    if kind == "not":
        return not evaluate(node[1], lookup, deferring)
    if kind == "string":
        return node[1]
    if kind == "status":
        return STATUS_FUNCTIONS[node[1]]
    if kind == "name":
        return lookup(node[1])
    if kind == "!=" and deferring and output_name(node[1]):
        return True
    left, right = (evaluate(child, lookup, deferring) for child in node[1:])
    if not isinstance(left, str) or not isinstance(right, str):
        raise WorkflowError("a condition compares something other than strings")
    return (left == right) == (kind == "==")


def output_name(node: Node) -> str | None:
    match = OUTPUT_READ.fullmatch(node[1]) if node[0] == "name" else None
    return match.group(1) if match else None


# --- Jobs ------------------------------------------------------------------


@dataclass(frozen=True)
class Job:
    name: str
    text: str
    title: str
    needs: tuple[str, ...]
    condition: Node | None
    # Outputs whose 'true' the condition requires, or whose 'true' lets
    # another job of the same run do this one's work.
    selects: frozenset[str] = field(default_factory=frozenset)
    defers: frozenset[str] = field(default_factory=frozenset)
    # Outputs that only add steps, that any other expression reads, and the
    # packages this job asks about.
    adds: frozenset[str] = field(default_factory=frozenset)
    reads: frozenset[str] = field(default_factory=frozenset)
    asks: frozenset[str] = field(default_factory=frozenset)

    @property
    def aggregate(self) -> bool:
        return self.condition == ("status", "always")

    @property
    def unconditional(self) -> bool:
        return self.condition is None and not self.needs

    @property
    def needs_success(self) -> bool:
        """Whether a skipped or failed dependency skips this job."""
        return self.condition is None or not any(
            node[0] == "status" for node in walk(self.condition)
        )

    def lists(self, outputs: Outputs) -> list[str]:
        """The list outputs whose items this job runs one by one."""
        return sorted(name for name in self.reads if isinstance(outputs.get(name), (list, dict)))

    def items(self, outputs: Outputs) -> list[str] | None:
        names = self.lists(outputs)
        if not names:
            return None
        if any(name in RUST_LISTS for name in names):
            return list(outputs["rust_packages"])
        if len(names) > 1 or not all(isinstance(item, str) for item in outputs[names[0]]):
            raise WorkflowError(f"{self.name} reads list outputs in an unknown way")
        return list(outputs[names[0]])


def job_value(name: str, lines: list[str], key: str) -> str | None:
    starts = [index for index, line in enumerate(lines) if line.startswith(f"    {key}:")]
    if len(starts) > 1:
        raise WorkflowError(f"{name} repeats {key}")
    if not starts:
        return None
    value = lines[starts[0]][len(key) + 5:].strip()
    if value == ">-":
        folded = []
        for line in lines[starts[0] + 1:]:
            if not line.startswith("      "):
                break
            folded.append(line.strip())
        return " ".join(folded)
    return value


def without_condition(lines: list[str]) -> str:
    kept: list[str] = []
    inside = False
    for line in lines:
        inside = line.startswith("    if:") or (inside and line.startswith("      "))
        if not inside:
            kept.append(line)
    return "\n".join(kept)


def job_needs(name: str, lines: list[str]) -> tuple[str, ...]:
    value = job_value(name, lines, "needs")
    if value is None:
        return ()
    if value:
        listed = value[1:-1].split(",") if value.startswith("[") and value.endswith("]") else [value]
        needs = [item.strip() for item in listed]
    else:
        start = next(index for index, line in enumerate(lines) if line.startswith("    needs:"))
        needs = []
        for line in lines[start + 1:]:
            if not line.startswith("      - "):
                break
            needs.append(line[8:].strip())
    if not needs or not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", item) for item in needs):
        raise WorkflowError(f"{name} has unreadable needs")
    return tuple(needs)


def parse_job(name: str, lines: list[str]) -> Job:
    text = "\n".join(lines).rstrip()
    title = job_value(name, lines, "name") or name
    needs = job_needs(name, lines)
    condition_text = job_value(name, lines, "if")
    condition = None if condition_text is None else parse_expression(condition_text)
    if name == ROUTING_JOB:
        return Job(name, text, title, needs, condition)
    selects: set[str] = set()
    defers: set[str] = set()
    if condition is not None:
        named = 0
        for node in walk(condition):
            if node[0] == "not" and any(output_name(child) for child in walk(node)):
                raise WorkflowError(f"{name} negates a routing output")
            if node[0] == "name" and output_name(node):
                named += 1
            if node[0] in ("==", "!=") and (output := output_name(node[1])):
                if node[2] != ("string", "true"):
                    raise WorkflowError(f"{name} compares {output} with an unknown value")
                (selects if node[0] == "==" else defers).add(output)
                named -= 1
        if named:
            raise WorkflowError(f"{name} reads a routing output in an unknown way")
    if condition == ("status", "always"):
        # An aggregate reads results and runs every time.
        return Job(name, text, title, needs, condition)
    body = without_condition(lines)
    if re.search(r"toJSON\(needs|needs\.changes\.outputs(?!\.\w)", body):
        raise WorkflowError(f"{name} reads every routing output")
    asks = frozenset(PACKAGE_QUESTION.findall(body))
    adds: set[str] = set()
    reads: set[str] = set()
    for line in PACKAGE_QUESTION.sub("", body).split("\n"):
        # Only a plain step condition is known to add work.
        plain = re.match(r"\s+if: ", line) and "!" not in line
        for match in OUTPUT_READ.finditer(line):
            added = plain and line[match.end():].startswith(" == 'true'")
            (adds if added else reads).add(match.group(1))
    return Job(
        name, text, title, needs, condition, frozenset(selects), frozenset(defers),
        frozenset(adds - reads - selects), frozenset(reads), asks,
    )


class Workflow:
    """The jobs of one ci.yml, and the outputs that select them."""

    def __init__(self, text: str) -> None:
        lines = text.split("\n")
        starts = [index for index, line in enumerate(lines) if line.rstrip() == "jobs:"]
        if len(starts) != 1:
            raise WorkflowError("the workflow has no single jobs key")
        if YAML_REFERENCE.search(text):
            raise WorkflowError("the workflow uses YAML anchors")
        self.header = "\n".join(lines[:starts[0]]).rstrip()
        bodies: dict[str, list[str]] = {}
        current: list[str] | None = None
        for line in lines[starts[0] + 1:]:
            indent = len(line) - len(line.lstrip(" "))
            if not line.strip():
                if current is not None:
                    current.append("")
            elif indent >= 4 and current is not None:
                current.append(line)
            elif line.lstrip(" ").startswith("#"):
                continue
            elif (match := JOB_KEY.fullmatch(line)) and match.group(1) not in bodies:
                current = bodies[match.group(1)] = []
            else:
                raise WorkflowError(f"the workflow has an unexpected line: {line!r}")
        self.jobs = {name: parse_job(name, body) for name, body in bodies.items()}
        if ROUTING_JOB not in self.jobs:
            raise WorkflowError("the workflow has no routing job")
        for job in self.jobs.values():
            if missing := set(job.needs) - self.jobs.keys():
                raise WorkflowError(f"{job.name} needs unknown jobs: {sorted(missing)}")
            if job.condition is None and job.needs:
                raise WorkflowError(f"{job.name} has dependencies and no condition")

    def routed(self) -> list[Job]:
        """The jobs a routing output or the event can leave out."""
        return [
            job for job in self.jobs.values()
            if job.name != ROUTING_JOB and not job.aggregate and not job.unconditional
        ]

    def runs(self, name: str, outputs: Outputs, event: str, *, deferring: bool = False) -> bool:
        job = self.jobs[name]
        if job.condition is None:
            return True

        def lookup(reference: str) -> str:
            if output := OUTPUT_READ.fullmatch(reference):
                value = outputs.get(output.group(1), "")
                return str(value).lower() if isinstance(value, bool) else str(value)
            if result := re.fullmatch(r"needs\.([\w-]+)\.result", reference):
                needed = result.group(1)
                if needed not in job.needs:
                    raise WorkflowError(f"{name} reads the result of {needed} without needing it")
                return "success" if self.runs(needed, outputs, event) else "skipped"
            if reference == "github.event_name":
                return event
            if reference == "github.ref":
                return EVENT_REFS[event]
            raise WorkflowError(f"{name} reads unknown {reference}")

        if not evaluate(job.condition, lookup, deferring):
            return False
        return not job.needs_success or all(
            self.runs(needed, outputs, event) for needed in job.needs
        )

    # --- Work units ---------------------------------------------------------
    # A unit is a job, one package or lane of a job that runs a list, or the
    # steps an output adds to a job. A name this workflow does not know proves
    # nothing, so a renamed or split job simply runs.

    def units(self, outputs: Outputs, event: str) -> frozenset[str]:
        """Name the work a run with these outputs does.

        A job that defers to another job of the same run is named too, because
        that run does its work.
        """
        units: set[str] = set()
        for job in self.routed():
            if not self.runs(job.name, outputs, event, deferring=True):
                continue
            items = job.items(outputs)
            units.update([job.name] if items is None else (f"{job.name}[{item}]" for item in items))
            units.update(f"{job.name}+{flag}" for flag in job.adds if outputs.get(flag) is True)
        return frozenset(units)

    def base_units(self, units: Iterable[str]) -> frozenset[str]:
        """Return the units whose job compares its input with the event's base."""
        return frozenset(
            unit for unit in units
            if "archive_base_ref" in self.jobs[split_unit(unit)[0]].reads
        )

    def affected_units(self, units: Iterable[str], changed: Outputs) -> frozenset[str]:
        """Return the units that a change selecting ``changed`` can invalidate."""
        affected: set[str] = set()
        packages = set(changed["rust_packages"])
        for unit in units:
            name, item, flag = split_unit(unit)
            job = self.jobs.get(name)
            if job is None or name == ROUTING_JOB or job.aggregate:
                affected.add(unit)
                continue
            if flag is not None:
                if flag not in job.adds or changed.get(flag, True):
                    affected.add(unit)
                continue
            selected = any(changed.get(output, True) is not False for output in job.selects)
            others = any(
                changed.get(output, True) is not False
                for output in job.defers | job.reads
                if output not in CONTEXT_OUTPUTS and not isinstance(changed.get(output), (str, list, dict))
            )
            items = job.items(changed)
            if item is not None:
                selected = items is None or (selected and item in items)
            elif items is not None:
                selected = True
            if selected or others or job.asks & packages:
                affected.add(unit)
        return frozenset(affected)

    def with_producers(self, outputs: Outputs, event: str) -> Outputs:
        """Select the jobs that build what a selected job downloads."""
        outputs = dict(outputs)
        while True:
            missing = {
                output
                for job in self.routed() if job.needs_success
                for needed in job.needs if needed != ROUTING_JOB
                for output in self.jobs[needed].selects
                if outputs.get(output) is not True
                and self.runs(job.name, self.satisfied(job, outputs), event)
            }
            if not missing:
                return outputs
            outputs.update(dict.fromkeys(missing, True))

    def satisfied(self, job: Job, outputs: Outputs) -> Outputs:
        """Assume the outputs of the jobs this one needs, but none of its own."""
        needed = {output for name in job.needs for output in self.jobs[name].selects}
        return {**outputs, **dict.fromkeys(needed - job.selects, True)}

    def producers(self, outputs: Outputs, event: str) -> frozenset[str]:
        """Name the jobs that only build what other selected jobs download."""
        return frozenset(
            needed
            for job in self.routed()
            if job.needs_success and self.runs(job.name, outputs, event)
            for needed in job.needs if needed != ROUTING_JOB
        )


def split_unit(unit: str) -> tuple[str, str | None, str | None]:
    if match := re.fullmatch(r"([\w-]+)\[(.*)\]", unit):
        return match.group(1), match.group(2), None
    name, separator, flag = unit.partition("+")
    return name, None, flag if separator else None


# --- Selections ------------------------------------------------------------


def rebuild_rust_matrix(outputs: Outputs) -> None:
    """Build the Rust test jobs again from the packages and lanes that remain.

    One lane of the engine runs the library tests of registry-breg. Its Rust
    job runs them when this selection does not start that lane.
    """
    lanes = outputs["breg_contracts_lanes"] if outputs["breg_contracts"] else ()
    outputs["rust_matrix"] = {"include": rust_test_matrix(outputs["rust_packages"], lanes)}


def remaining_outputs(
    workflow: Workflow, selected: Outputs, proven: Iterable[str], event: str
) -> Outputs:
    """Leave the proven work units out of a selection.

    ``selected`` holds the outputs the event selects, and ``proven`` the units
    an earlier run proved and nothing since then can have changed. The result
    selects every other unit of ``selected``. A shared output can bring a
    proven unit back; no unproven unit is ever left out.
    """
    needed = workflow.units(selected, event) - set(proven)
    # A builder runs exactly when a job that downloads its artifact does.
    builders = workflow.producers(selected, event)
    needed = frozenset(unit for unit in needed if split_unit(unit)[0] not in builders)
    routed = workflow.routed()
    outputs = dict(selected)
    items: dict[str, set[str]] = {}
    for job in routed:
        for output in job.selects | job.adds:
            if output not in CONTEXT_OUTPUTS and isinstance(outputs.get(output), bool):
                outputs[output] = False
        for name in job.lists(selected):
            items["rust_packages" if name in RUST_LISTS else name] = set()
    for unit in needed:
        name, item, flag = split_unit(unit)
        job = workflow.jobs[name]
        for output in job.selects | ({flag} if flag else set()):
            outputs[output] = selected[output]
        if item is not None:
            for name in job.lists(selected):
                items["rust_packages" if name in RUST_LISTS else name].add(item)
    for name, kept in items.items():
        outputs[name] = [item for item in outputs[name] if item in kept]
    outputs = workflow.with_producers(outputs, event)
    running = workflow.units(outputs, event)
    if not needed <= running or not running <= workflow.units(selected, event):
        raise WorkflowError(f"the reduced selection loses work: {sorted(needed - running)}")
    for job in routed:
        if workflow.runs(job.name, outputs, event) and job.items(outputs) == []:
            raise WorkflowError(f"the reduced selection runs {job.name} with an empty list")
    rebuild_rust_matrix(outputs)
    return outputs


def changed_jobs(base: Workflow, head: Workflow) -> list[str]:
    """Name the jobs an edit of ci.yml changes, or refuse to attribute it."""
    if base.header != head.header:
        raise WorkflowError("the workflow changed outside its jobs")
    if removed := base.jobs.keys() - head.jobs.keys():
        raise WorkflowError(f"jobs were removed: {sorted(removed)}")
    changed = [
        name for name, job in head.jobs.items()
        if name not in base.jobs or base.jobs[name].text != job.text
    ]
    for name in changed:
        if name == ROUTING_JOB or head.jobs[name].aggregate:
            raise WorkflowError(f"{name} decides what other jobs mean")
    return changed


def select_jobs(
    workflow: Workflow, outputs: Outputs, names: Iterable[str], event: str, complete: Outputs
) -> Outputs:
    """Add to ``outputs`` what runs each named job in full, in any tier.

    ``complete`` supplies every item of each list output.
    """
    outputs = dict(outputs)
    pending = list(names)
    seen = set(pending)
    for name in pending:
        job = workflow.jobs[name]
        if job.unconditional:
            continue
        # A changed builder is proven by the jobs that use what it builds.
        for user in workflow.routed():
            if name in user.needs and user.needs_success and user.name not in seen:
                seen.add(user.name)
                pending.append(user.name)
        wanted = job.selects | job.adds
        trial = workflow.with_producers({**outputs, **dict.fromkeys(wanted, True)}, event)
        if not workflow.runs(name, trial, event):
            anywhere = workflow.satisfied(job, trial)
            if any(workflow.runs(name, anywhere, other) for other in EVENT_REFS if other != event):
                # The event decides, so the complete matrix leaves it out too.
                continue
            raise WorkflowError(f"no selection runs {name}")
        if fixed := wanted & CONTEXT_OUTPUTS:
            raise WorkflowError(f"{name} runs only with {sorted(fixed)}")
        lists = job.lists(complete)
        if any(output in RUST_LISTS for output in lists):
            lists = [*RUST_LISTS]
        for output in lists:
            trial[output] = complete[output]
        outputs = trial
    rebuild_rust_matrix(outputs)
    return outputs

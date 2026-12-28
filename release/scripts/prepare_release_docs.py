"""Prepare documentation in an isolated canonical build and return a reviewable patch."""

from __future__ import annotations

import datetime
import json
import re
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

DOCS_INPUTS = (
    "docs/site/src/data/docsets.yaml",
    "docs/site/src/data/repo-docs.yaml",
    "docs/site/src/data/archive-lock.yaml",
)


class PreparationError(Exception):
    pass


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def validate_inputs(repo: Path, version: str, release_id: str, date: str) -> str:
    try:
        import yaml
    except ModuleNotFoundError as exc:
        raise PreparationError("PyYAML is required for documentation preparation") from exc
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
        raise PreparationError("version must be MAJOR.MINOR.PATCH")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", release_id):
        raise PreparationError("invalid release ID")
    if datetime.date.fromisoformat(date).isoformat() != date:
        raise PreparationError("date must be YYYY-MM-DD")
    if git(repo, "status", "--porcelain", "--untracked-files=no"):
        raise PreparationError("commit the prepared source inputs before preparing documentation")
    manifest_name = f"release/manifests/registry-stack-{release_id}.yaml"
    prepared_inputs = (
        "Cargo.toml", manifest_name, f"release/notes/v{version}.md",
        "docs/site/src/data/cli-reference.yaml", *DOCS_INPUTS,
    )
    for name in prepared_inputs:
        if (repo / name).is_symlink() or not (repo / name).is_file():
            raise PreparationError(f"expected regular tracked input: {name}")
        git(repo, "ls-files", "--error-unmatch", name)
    workspace = tomllib.loads((repo / "Cargo.toml").read_text())
    if workspace["workspace"]["package"]["version"] != version:
        raise PreparationError("workspace version must match the selected release")
    try:
        manifest = yaml.safe_load(
            (repo / manifest_name).read_text()
        )
    except yaml.YAMLError as exc:
        raise PreparationError("release manifest is not valid YAML") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("stack"), dict):
        raise PreparationError("release manifest must contain a stack object")
    if manifest.get("stack", {}).get("version") != version or manifest["stack"].get("release") != release_id:
        raise PreparationError("manifest must match the selected version and release ID")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        raise PreparationError("release manifest must contain an artifacts object")
    if artifacts.get("registry-docs") != version:
        raise PreparationError("manifest must include the selected registry-docs version")
    return git(repo, "rev-parse", "HEAD")


def validate_candidate_tag(source: Path, version: str, release_id: str, source_sha: str) -> None:
    import yaml

    tag = f"v{version}"
    manifest = yaml.safe_load((source / f"release/manifests/registry-stack-{release_id}.yaml").read_text())
    if manifest["stack"].get("source_ref", tag) != tag:
        return
    try:
        lock = yaml.safe_load((source / DOCS_INPUTS[2]).read_text())
    except yaml.YAMLError as exc:
        raise PreparationError("archive lock is not valid YAML") from exc
    if not isinstance(lock, dict) or not isinstance(lock.get("archives", {}), dict):
        raise PreparationError("archive lock must contain an archives object")
    # Frozen archives are verified against their existing lock and published tag.
    if tag in lock.get("archives", {}):
        return
    if git(source, "tag", "--list", tag):
        tagged_sha = git(source, "rev-parse", f"refs/tags/{tag}^{{commit}}")
        if tagged_sha != source_sha:
            raise PreparationError(
                f"local candidate tag {tag} conflicts with the prepared source; "
                "use a checkout with the intended refs before preparing a new archive lock"
            )


def patched_paths(source: Path, patch: Path) -> list[str]:
    """Return what the patch changes, or refuse it.

    Git applies the patch to the index of the disposable clone, so the answer is
    what the patch does and not what its headers or the container say.
    """
    if not patch.read_bytes():
        return []
    git(source, "apply", "--cached", str(patch))
    fields = git(source, "diff-index", "--cached", "--raw", "-z", "--no-renames", "HEAD").split("\0")
    names = []
    for change, name in zip(fields[::2], fields[1::2], strict=False):
        old_mode, new_mode, _, _, status = change.split()
        if name not in DOCS_INPUTS:
            raise PreparationError(f"the patch changes a file outside the documentation inputs: {name}")
        if (old_mode, new_mode, status) != (":100644", "100644", "M"):
            raise PreparationError(f"the patch does more than edit the text of {name}")
        if git(source, "diff", "--cached", "--numstat", "HEAD", "--", name).startswith("-"):
            raise PreparationError(f"the patch does more than edit the text of {name}: it writes binary content")
        names.append(name)
    return names


def apply_patch(repo: Path, source_sha: str, patch: Path) -> None:
    if git(repo, "rev-parse", "HEAD") != source_sha:
        raise PreparationError("source HEAD changed during preparation; review the patch against the new source")
    # Every tracked file can affect archive generation. Preserve the clean-source
    # precondition, including staged and unstaged edits outside the docs patch.
    if git(repo, "status", "--porcelain", "--untracked-files=no"):
        raise PreparationError("tracked source inputs changed during preparation; retain and review the patch")
    if not patch.read_bytes():
        return
    included = [f"--include={name}" for name in DOCS_INPUTS]
    git(repo, "apply", "--check", *included, str(patch))
    git(repo, "apply", *included, str(patch))


def prepare_docs(
    repo: Path, version: str, release_id: str, date: str,
    output_dir: Path | None = None, apply: bool = False,
) -> dict:
    repo = repo.resolve()
    source_sha = validate_inputs(repo, version, release_id, date)
    if output_dir is None:
        output = Path(tempfile.mkdtemp(prefix="registry-docs-prepare-"))
    else:
        output = output_dir.absolute()
        output.mkdir(parents=True, exist_ok=False)
    report = {
        "operation": "prepare-docs", "version": version, "release_id": release_id,
        "date": date, "source_sha": source_sha, "status": "preparing",
        "output_dir": str(output), "applied": False,
        "editorial_review": "Existing review dates and CLI publication metadata are preserved. Review release notes and migration guidance separately.",
    }
    started = time.monotonic()
    report_path = output / "report.json"
    print(f"Preparing v{version} documentation; log and recovery files: {output}", flush=True)
    try:
        source = output / "source"
        git(repo, "clone", "--no-local", "--no-checkout", str(repo), str(source))
        git(source, "checkout", "--detach", source_sha)
        git(source, "remote", "set-url", "origin", git(repo, "remote", "get-url", "origin"))
        validate_candidate_tag(source, version, release_id, source_sha)
        artifacts = output / "artifacts"
        artifacts.mkdir()
        command = [
            "docker", "run", "--rm", "--platform", "linux/amd64",
            "--mount", f"type=bind,src={source},dst=/input,readonly",
            "--mount", f"type=bind,src={artifacts},dst=/output",
            "--workdir", "/workspace",
            "--env", f"DOCS_VERSION={version}",
            "--env", f"DOCS_RELEASE_ID={release_id}",
            "--env", f"DOCS_DATE={date}",
            "--env", f"DOCS_SOURCE_SHA={source_sha}",
            "ubuntu:24.04", "bash", "/input/release/scripts/prepare-release-docs-container.sh",
        ]
        with (output / "prepare.log").open("w") as log:
            subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT)
        patch = artifacts / "documentation.patch"
        changed = patched_paths(source, patch)
        if patch.read_bytes():
            git(repo, "apply", "--check", str(patch))
        report.update(status="ready", changed_paths=changed, patch=str(patch),
                      archive=str(artifacts / f"v{version}.tar.gz"))
        if apply:
            apply_patch(repo, source_sha, patch)
            report["applied"] = True
        return report
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, PreparationError) as exc:
        report.update(status="failed", error=str(exc))
        raise PreparationError(
            f"documentation preparation failed; inspect {output / 'prepare.log'} and {report_path}. "
            "No generated patch was applied."
        ) from exc
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        report_path.write_text(json.dumps(report, indent=2) + "\n")


def run(repo: Path, version: str, release_id: str, date: str,
        output_dir: Path | None, apply: bool) -> int:
    try:
        report = prepare_docs(repo, version, release_id, date, output_dir, apply)
        print(json.dumps(report, indent=2))
        return 0
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, PreparationError) as exc:
        print(f"error: {exc}")
        return 1

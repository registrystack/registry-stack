"""Collect linked release-note source material without inferring upgrade guidance."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path


class NotesError(RuntimeError):
    """The requested draft could not be collected completely."""


HEX40 = re.compile(r"^[0-9a-f]{40}$")
FENCED_CODE_DELIMITER = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")


def uses_source_ref(source_ref: str | None) -> bool:
    return source_ref is not None and HEX40.fullmatch(source_ref) is not None


def read_listed_repo_text(
    repo_root: Path, rel_path: str, source_ref: str | None
) -> tuple[str | None, str | None]:
    if uses_source_ref(source_ref):
        rendered = subprocess.run(
            ["git", "show", f"{source_ref}:{rel_path}"],
            cwd=repo_root,
            capture_output=True,
            check=False,
        )
        if rendered.returncode != 0:
            return None, f"git show exited {rendered.returncode}"
        try:
            return rendered.stdout.decode("utf-8"), None
        except UnicodeError:
            return None, "not valid UTF-8"
    try:
        return (repo_root / rel_path).read_text(encoding="utf-8"), None
    except UnicodeError:
        return None, "not valid UTF-8"
    except OSError:
        return None, "unreadable"


def product_directory_names(
    repo_root: Path, source_ref: str | None
) -> tuple[set[str] | None, str | None]:
    if uses_source_ref(source_ref):
        listed = subprocess.run(
            ["git", "ls-tree", "-d", "--name-only", source_ref, "products/"],
            cwd=repo_root,
            text=True,
            capture_output=True,
            check=False,
        )
        if listed.returncode != 0:
            return (
                None,
                f"cannot list products/ at {source_ref} (git ls-tree exited {listed.returncode})",
            )
        names: set[str] = set()
        for raw_line in listed.stdout.splitlines():
            entry = raw_line.strip()
            if entry.startswith("products/"):
                product = entry[len("products/"):]
                if product and "/" not in product:
                    names.add(product)
        return names, None
    products_dir = repo_root / "products"
    if not products_dir.is_dir():
        return set(), None
    return {entry.name for entry in products_dir.iterdir() if entry.is_dir()}, None


def product_changelog_paths(
    repo_root: Path, product_names: set[str], source_ref: str | None
) -> tuple[list[str], str | None]:
    if not product_names:
        return [], None
    candidates = [f"products/{name}/CHANGELOG.md" for name in sorted(product_names)]
    if uses_source_ref(source_ref):
        listed = subprocess.run(
            ["git", "ls-tree", "--name-only", source_ref, "--", *candidates],
            cwd=repo_root,
            text=True,
            capture_output=True,
            check=False,
        )
        if listed.returncode != 0:
            return (
                [],
                f"cannot list product changelogs at {source_ref} (git ls-tree exited {listed.returncode})",
            )
        return sorted(line.strip() for line in listed.stdout.splitlines() if line.strip()), None
    return [
        rel
        for rel in candidates
        if (repo_root / rel).exists() or (repo_root / rel).is_symlink()
    ], None


def iter_non_fenced_markdown_lines(text: str):
    fence_char: str | None = None
    fence_len = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = FENCED_CODE_DELIMITER.match(line)
        if fence_char is None:
            if match is not None:
                marker = match.group(1)
                # Backtick info strings may not contain backticks per CommonMark.
                if marker[0] != "`" or "`" not in line[match.end():]:
                    fence_char = marker[0]
                    fence_len = len(marker)
                    continue
            yield line_number, line
        else:
            if (
                match is not None
                and match.group(1)[0] == fence_char
                and len(match.group(1)) >= fence_len
                and not line[match.end():].strip()
            ):
                fence_char = None
                fence_len = 0


UNRELEASED_HEADING = re.compile(r"^##[ \t]+(?:\[Unreleased\]|Unreleased)[ \t]*$")


def changelog_breaking_lines(text: str, version: str) -> tuple[list[tuple[int, str]], bool]:
    """Return (- BREAKING: lines, from_unreleased) for one product changelog.

    Uses the requested version section exclusively when present (even if empty
    or without breaking lines); otherwise falls back to Unreleased.
    """
    version_heading = re.compile(
        rf"^##[ \t]+(?:\[v?{re.escape(version)}\]|v?{re.escape(version)})"
        rf"(?:[ \t]+(?!to\b).*|[ \t]*)$"
    )
    has_version_section = False
    section: str | None = None
    version_matches: list[tuple[int, str]] = []
    unreleased_matches: list[tuple[int, str]] = []
    for line_number, line in iter_non_fenced_markdown_lines(text):
        if re.match(r"^##?[ \t]+", line) is not None:
            if version_heading.match(line) is not None:
                has_version_section = True
                section = "version"
            elif UNRELEASED_HEADING.match(line) is not None:
                section = "unreleased"
            else:
                section = None
            continue
        if line.startswith("- BREAKING:"):
            if section == "version":
                version_matches.append((line_number, line))
            elif section == "unreleased":
                unreleased_matches.append((line_number, line))
    if has_version_section:
        return version_matches, False
    return unreleased_matches, True


def collect_breaking_changelog_lines(
    repo_root: Path,
    version: str,
    source_ref: str | None,
    *,
    product_names: set[str] | None = None,
) -> tuple[list[tuple[str, str, int, str, bool]], list[tuple[str | None, str]]]:
    """Collect - BREAKING: lines per product (version section, else Unreleased)."""
    if product_names is None:
        product_names, dir_error = product_directory_names(repo_root, source_ref)
        if dir_error is not None or product_names is None:
            return [], [(None, dir_error or "cannot list products/")]
    changelog_paths, list_error = product_changelog_paths(repo_root, product_names, source_ref)
    if list_error is not None:
        return [], [(None, list_error)]
    entries: list[tuple[str, str, int, str, bool]] = []
    read_errors: list[tuple[str | None, str]] = []
    for changelog_rel in changelog_paths:
        product = changelog_rel.split("/")[1]
        changelog_text, changelog_error = read_listed_repo_text(
            repo_root, changelog_rel, source_ref
        )
        if changelog_error is not None or changelog_text is None:
            read_errors.append((changelog_rel, changelog_error or "unreadable"))
            continue
        matches, from_unreleased = changelog_breaking_lines(changelog_text, version)
        for line_number, line_text in matches:
            entries.append((product, changelog_rel, line_number, line_text, from_unreleased))
    return entries, read_errors


def command(repo: Path, *args: str) -> str:
    try:
        result = subprocess.run(args, cwd=repo, text=True, capture_output=True, check=False)
    except OSError as exc:
        raise NotesError(f"cannot run {args[0]}: {exc}") from exc
    if result.returncode:
        raise NotesError(f"{args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def commit(repo: Path, ref: str) -> str:
    sha = command(repo, "git", "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise NotesError(f"{ref!r} did not resolve to one exact commit")
    return sha


def markdown(text: str) -> str:
    # PR titles are data, including Markdown and HTML, rather than authored prose.
    text = " ".join(text.split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_{}\[\]()#!|])", r"\\\1", text)


def merged_prs(repo: Path, repository: str, sha: str, selected: set[str]) -> list[dict]:
    raw = command(
        repo, "gh", "api", "--paginate", "--slurp",
        f"repos/{repository}/commits/{sha}/pulls?per_page=100",
    )
    try:
        pages = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise NotesError("GitHub returned invalid pull-request JSON") from exc
    if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
        raise NotesError("GitHub returned malformed pull-request pages")
    matched = []
    for page in pages:
        for pr in page:
            if not isinstance(pr, dict):
                raise NotesError("GitHub returned a malformed pull request")
            if not pr.get("merged_at") or not isinstance(pr.get("merge_commit_sha"), str):
                continue
            if pr["merge_commit_sha"] not in selected:
                continue
            base = pr.get("base")
            base_repo = base.get("repo") if isinstance(base, dict) else None
            base_name = base_repo.get("full_name") if isinstance(base_repo, dict) else None
            if not isinstance(base_name, str) or base_name.casefold() != repository.casefold():
                continue
            if (
                not isinstance(pr.get("number"), int)
                or isinstance(pr["number"], bool)
                or pr["number"] < 1
                or not isinstance(pr.get("title"), str)
                or not pr["title"].strip()
            ):
                raise NotesError("GitHub returned a merged pull request without a number or title")
            matched.append(pr)
    return sorted(matched, key=lambda pr: pr["number"])


def build_draft(
    repo: Path, repository: str, version: str, release_id: str,
    baseline_tag: str, source_ref: str,
) -> str:
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", baseline_tag):
        raise NotesError("--from-tag must name an explicit release tag such as v0.28.0")
    baseline = commit(repo, f"refs/tags/{baseline_tag}")
    source = commit(repo, source_ref)
    ancestor = command(repo, "git", "merge-base", baseline, source).strip()
    if ancestor != baseline:
        raise NotesError(f"baseline {baseline_tag} is not an ancestor of the selected source")
    revision_range = f"{baseline}..{source}"
    selected = set(command(repo, "git", "rev-list", revision_range, "--").splitlines())
    history = command(
        repo, "git", "log", "--first-parent", "--reverse", "--format=%H%x00%s",
        revision_range, "--",
    )
    pull_requests: dict[int, dict] = {}
    direct_commits = []
    for line in history.splitlines():
        sha, title = line.split("\0", 1)
        associated = merged_prs(repo, repository, sha, selected)
        if associated:
            for pr in associated:
                pull_requests.setdefault(pr["number"], pr)
        else:
            direct_commits.append((sha, title))
    paths = command(repo, "git", "diff", "--no-renames", "--name-only", "-z", baseline, source, "--").split("\0")
    components: dict[str, int] = {}
    for path in filter(None, paths):
        parts = path.split("/")
        component = "/".join(parts[:2]) if parts[0] in {"crates", "products"} else parts[0]
        components[component] = components.get(component, 0) + 1
    breaking_entries, changelog_errors = collect_breaking_changelog_lines(repo, version, source)
    if changelog_errors:
        rel_path, reason = changelog_errors[0]
        if rel_path is None:
            raise NotesError(reason)
        raise NotesError(f"cannot read {rel_path} at {source}: {reason}")
    url = f"https://github.com/{repository}"
    lines = [
        f"# Registry Stack v{version}", "",
        f"Registry Stack v{version} is the {release_id} release.", "",
        "DRAFT: mechanically collected source material. Review and replace the guidance",
        "below before publishing. PR titles and changed paths do not establish behavior,",
        "compatibility, release readiness, or migration requirements.", "",
        "## Compatibility and migration", "",
        "TODO (release author): describe compatibility changes and required upgrade steps",
        "after reviewing the linked changes, or explicitly state that none are required.", "",
    ]
    if breaking_entries:
        lines.append(f"Recorded `- BREAKING:` changelog lines for v{version}:")
        lines.append("")
        for product, changelog_rel, line_number, line_text, from_unreleased in breaking_entries:
            detail = line_text.removeprefix("- ")
            locator = f"{markdown(changelog_rel)}:{line_number}"
            if from_unreleased:
                locator = f"{locator}, from Unreleased"
            lines.append(f"- {markdown(product)} ({locator}): {markdown(detail)}")
        lines.append("")
    lines.extend([
        f"[Release documentation](https://docs.registrystack.org/v/{version}/)", "",
        "## Change sources", "",
        f"Baseline: [{baseline_tag}]({url}/commit/{baseline}).",
        f"Source: [{source}]({url}/commit/{source}).",
        f"[Compare exact commits]({url}/compare/{baseline}...{source}).", "",
        "## Merged pull requests", "",
    ])
    for number, pr in pull_requests.items():
        lines.append(f"- {markdown(pr['title'])} ([#{number}]({url}/pull/{number})).")
    if not pull_requests:
        lines.append("No associated merged pull requests were found in this range.")
    lines.extend(["", "## Commits without an associated merged pull request", ""])
    for sha, title in direct_commits:
        lines.append(f"- {markdown(title)} ([{sha[:12]}]({url}/commit/{sha})).")
    if not direct_commits:
        lines.append("None.")
    lines.extend(["", "## Components with net file changes", ""])
    for component, count in sorted(components.items()):
        lines.append(f"- {markdown(component)}: {count} changed file{'s' if count != 1 else ''}.")
    if not components:
        lines.append("No net file changes.")
    lines.append("")
    return "\n".join(lines)


def write_draft(body: str, output: Path | None) -> None:
    if output is None:
        print(body, end="")
        return
    try:
        # Exclusive creation also refuses dangling symlinks and closes the check/write race.
        with output.open("x", encoding="utf-8") as stream:
            stream.write(body)
    except FileExistsError as exc:
        raise NotesError(f"draft output already exists; choose a new path: {output}") from exc

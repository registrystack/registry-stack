# SPDX-License-Identifier: Apache-2.0
"""Assemble the local benchmark's native projects under one service.yaml."""

from pathlib import Path

import yaml

from casework_fixture import PROJECT
from messaging_fixture import STARTER
from services import PERMIT

_PRODUCTS = {"breg", "coordinator", "evidence", "casework", "messaging"}


def _relative(root, path):
    # Neither a project path nor a staging destination may follow a symlink.
    if path.resolve() != path:
        raise ValueError("Expected an unaliased service path")
    return path.relative_to(root)


def _write(root, path, contents):
    _relative(root, path)
    if path.is_file() and path.read_bytes() == contents:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(contents)


def _stage(root, source, destination, patterns):
    for pattern in patterns:
        sources = sorted(source.glob(pattern))
        if not sources:
            raise FileNotFoundError(f"Missing service source for {pattern}")
        for path in sources:
            relative = _relative(source, path)
            _write(root, destination / relative, path.read_bytes())


def _named(root, filename, projects):
    entries = {}
    for directory in projects:
        native = directory / filename
        relative = _relative(root, native).parent
        name = yaml.safe_load(native.read_bytes())["project"]["id"]
        if name in entries:
            raise ValueError("Expected distinct project IDs")
        entries[name] = {"path": relative.as_posix()}
    return {"projects": entries}


def prepare_service(root: Path, fixtures, *, peer=False, function=False) -> Path:
    """Reference the prepared projects without copying runtime configuration."""
    root = root.resolve(strict=True)
    selected = set(fixtures)
    if not selected or not selected <= _PRODUCTS:
        raise ValueError("Expected a nonempty selection of supported products")
    if peer and not {"breg", "coordinator"} <= selected:
        raise ValueError("The contact read needs BReg and Coordinator")
    if function and "coordinator" not in selected:
        raise ValueError("The permit digest needs Coordinator")

    products = {}
    service = {
        "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
        "kind": "RStackService",
        "products": products,
    }
    if "breg" in selected:
        products["breg"] = _named(root, "registry.yaml", [root / "breg/directory"])
    if "coordinator" in selected:
        base = root / "coordinator"
        projects = [base / "workflow"]
        if peer:
            projects.append(base / "read-contact")
        if function:
            projects.append(base / "digest-application")
        products["coordinator"] = _named(root, "workflow.yaml", projects)
    if "evidence" in selected:
        project = fixtures["evidence"].config.parent.parent / "project"
        products["evidence"] = _named(root, "evidence.yaml", [project])
    if "casework" in selected:
        project = root / "casework/project"
        _stage(root, PROJECT, project, ("casework.yaml", "fixtures/*.yaml"))
        products["casework"] = {"path": project.relative_to(root).as_posix()}
    if "messaging" in selected:
        project = root / "messaging/project"
        _stage(
            root,
            STARTER,
            project,
            (
                "messaging.yaml",
                "providers/*/provider.yaml",
                "providers/*/scripts/*.rhai",
                "templates/*/*/template.yaml",
                "templates/*/*/schema.json",
                "templates/*/*/sample.json",
                "templates/*/*/*/*.j2",
            ),
        )
        products["messaging"] = {"path": project.relative_to(root).as_posix()}
    if function:
        preview = yaml.safe_load((PERMIT.parent / "service.yaml").read_bytes())
        service["service"] = preview["service"]
        service["functions"] = {
            "digest-application": preview["functions"]["digest-application"]
        }
        _stage(
            root,
            PERMIT.parent,
            root,
            (
                "manifest.yaml",
                "functions/digest-application/index.ts",
                "functions/digest-application/digest.ts",
            ),
        )

    path = root / "service.yaml"
    _write(root, path, yaml.safe_dump(service, sort_keys=False).encode())
    return path

#!/usr/bin/env python3
"""Resolve the features Cargo enables on workspace crates, from the manifests alone.

`cargo test -p a -p b --features x` builds each selected crate with more than the
features the command names: its defaults, the features the other crates in the
build request of it, and everything those imply. A gate that reads only the
command would report a test as never built when Cargo does build it.

Limits:

- Build dependencies are left out, because resolver 2 does not unify them.
- The dependencies of every target platform are read as if they applied, so a
  feature that only another platform requests counts as enabled.
"""

from __future__ import annotations

import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Dependency:
    """One dependency of a workspace crate on another."""

    # The key in the manifest, which `name/feature` and `dep:name` refer to.
    key: str
    package: str
    optional: bool
    default_features: bool
    features: tuple[str, ...]


@dataclass(frozen=True)
class Crate:
    features: Mapping[str, tuple[str, ...]]
    dependencies: tuple[Dependency, ...]
    dev_dependencies: tuple[Dependency, ...]


def _dependencies(manifest: Mapping, kind: str, shared: Mapping, members: Iterable[str]) -> tuple[Dependency, ...]:
    tables = [manifest.get(kind, {})]
    tables += [target.get(kind, {}) for target in manifest.get("target", {}).values()]
    found = []
    for table in tables:
        for key, value in table.items():
            value = {} if isinstance(value, str) else value
            base = shared.get(key, {}) if value.get("workspace") else {}
            base = {} if isinstance(base, str) else base
            package = value.get("package", base.get("package", key))
            if package in members:
                found.append(
                    Dependency(
                        key,
                        package,
                        value.get("optional", False),
                        value.get("default-features", base.get("default-features", True)),
                        (*base.get("features", ()), *value.get("features", ())),
                    )
                )
    return tuple(found)


def read_workspace(root: Path) -> dict[str, Crate]:
    """Read every crate under `crates/`."""
    shared = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"].get("dependencies", {})
    manifests = [
        tomllib.loads(path.read_text(encoding="utf-8")) for path in sorted((root / "crates").glob("*/Cargo.toml"))
    ]
    members = {manifest["package"]["name"] for manifest in manifests}
    return {
        manifest["package"]["name"]: Crate(
            {name: tuple(implied) for name, implied in manifest.get("features", {}).items()},
            _dependencies(manifest, "dependencies", shared, members),
            _dependencies(manifest, "dev-dependencies", shared, members),
        )
        for manifest in manifests
    }


def enabled_features(
    workspace: Mapping[str, Crate],
    packages: Iterable[str],
    requested: Iterable[str] = (),
    *,
    default_features: bool = True,
    all_features: bool = False,
) -> dict[str, frozenset[str]]:
    """Return the features of each workspace crate in one `cargo test` build."""
    roots = [package for package in packages if package in workspace]
    enabled: dict[str, set[str]] = {}
    # Optional dependencies some feature has switched on, by crate and key.
    active: set[tuple[str, str]] = set()

    def request(package: str, features: Iterable[str], defaults: bool) -> None:
        own = enabled.setdefault(package, set())
        own.update(features)
        if defaults and "default" in workspace[package].features:
            own.add("default")

    for package in roots:
        table = workspace[package].features
        request(package, table if all_features else (), default_features)
        for feature in requested:
            owner, _, name = feature.rpartition("/")
            if owner == package or (not owner and name in table):
                request(package, (name,), False)

    # Each pass only adds, so repeating until nothing changes ends.
    while True:
        before = (sum(map(len, enabled.values())), len(enabled), len(active))
        for package in list(enabled):
            crate = workspace[package]
            dependencies = crate.dependencies + (crate.dev_dependencies if package in roots else ())
            for feature in list(enabled[package]):
                if any(d.key == feature and d.optional for d in dependencies):
                    active.add((package, feature))
                for implied in crate.features.get(feature, ()):
                    if implied.startswith("dep:"):
                        active.add((package, implied[4:]))
                        continue
                    key, _, name = implied.rpartition("/")
                    if not key:
                        enabled[package].add(implied)
                        continue
                    weak = key.endswith("?")
                    key = key.removesuffix("?")
                    if not weak:
                        active.add((package, key))
                    for dependency in dependencies:
                        if dependency.key == key and (not dependency.optional or (package, key) in active):
                            request(dependency.package, (name,), False)
            for dependency in dependencies:
                if not dependency.optional or (package, dependency.key) in active:
                    request(dependency.package, dependency.features, dependency.default_features)
        if before == (sum(map(len, enabled.values())), len(enabled), len(active)):
            return {package: frozenset(features) for package, features in enabled.items()}

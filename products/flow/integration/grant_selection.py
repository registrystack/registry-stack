# SPDX-License-Identifier: Apache-2.0
"""Prepare disposable Flow plans without applying a package or starting a worker."""

from contextlib import contextmanager, ExitStack
from copy import deepcopy
import os
from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace

import delivery_runs as delivery
import hosted
import licensing
import projects
from services import database, launch


@contextmanager
def installation(fixture, binaries, postgres):
    """Use a fresh TLS cluster per case. Dev products own separate databases."""
    with tempfile.TemporaryDirectory(prefix="flow-selection-") as work, ExitStack() as stack:
        root = Path(work)
        env = {key: os.environ[key] for key in ("HOME", "PATH", "LD_LIBRARY_PATH", "TMPDIR")
               if key in os.environ}
        flow = binaries / "flow"
        # Only plan. Nothing listens on the Flow or notification addresses.
        address = "127.0.0.1:8103"
        origin = "http://" + address
        if fixture == "combined":
            service = stack.enter_context(delivery.owners(binaries, postgres))
            db = service.env
            project = root / "flow"
            journey = delivery.build_project(project, fixture)
            config, roles = delivery.configuration(service, project, env, journey, None)
        elif fixture == "renewal-findings":
            service = stack.enter_context(launch(fixture, binaries, postgres, hook_origin=origin))
            db = service.env
            source = projects.PRODUCTS / "flow/examples" / fixture
            project = licensing.authored(root, source, service, flow)
            config, roles, _ = hosted.installation(fixture, service, project, env, None)
        elif fixture == "notify-pair":
            db = stack.enter_context(database(root, postgres))
            project = projects.PRODUCTS / "flow/examples/notify-pair"
            source = projects.project(root, "move", origin, binaries)
            service = SimpleNamespace(run="selection", source=source)
            env.update(LIBRARY_ORIGIN="http://127.0.0.1:8101", TRANSIT_ORIGIN="http://127.0.0.1:8102")
            config, roles, _ = hosted.installation("move-pair", service, project, env, None)
        else:
            raise ValueError("Unknown selection fixture")

        package = root / "package"
        digest = licensing.report(flow, "build", project, "--output", package)["digest"]
        licensing.report(flow, "verify", package, "--digest", digest)
        # Keep the digest on a separate line in the combined unittest log.
        print("\nVerified package", digest, flush=True)
        env.update(hosted.operator(), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        settings = hosted.runtime(root, digest, address)
        if fixture == "combined":
            settings["clients"][delivery.CLIENT] = dict(
                role=delivery.CLIENT,
                scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
        projects.write(root / "runtime.yaml", settings)
        projects.write(root / "service.yaml", dict(
            apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
            kind="RStackService", roles=roles))
        projects.write(root / "installation.yaml", config)
        command = [binaries / "flow-host", "--posture", "development", "--runtime",
                   root / "runtime.yaml", "--installation", root / "installation.yaml"]
        yield hosted.Host(origin, command, env, None), config, digest


def catalogue(host, installation):
    """Read approved choices without selecting any package."""
    return hosted.run([host.command[0], "--posture", "development", "--installation", installation,
                       "catalogue", "--service", installation.with_name("service.yaml")], host.env)


def omit(host, config, operation, variant=None):
    """Keep package, service roles and all other installation grants unchanged."""
    candidate = deepcopy(config)
    alias, name = operation.split(".")
    provider = candidate["providers"][alias]
    grants = provider["operations"]
    if variant is None:
        del grants[name]
        # An explicit empty map is a syntax error. Omitting the optional
        # operations field leaves a valid provider with no operation grants.
        if not grants:
            del provider["operations"]
    else:
        choices = grants[name]["variants"]
        if len(choices) < 2:
            raise ValueError("A variant control needs a remaining choice")
        del choices[variant]
    path = host.command[-1].with_name("omitted.yaml")
    projects.write(path, candidate)
    return [*host.command[:-1], path]

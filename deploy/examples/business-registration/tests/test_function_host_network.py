"""Check the function host's namespace in every composition the runners merge.

Function code is adopter code. Only the host or its stand-in shares the relay's
namespace. The host joins an isolated network with the proxy and reaches the
gateway's functions door through the relay. The Node relay tests
check the routes against function-host-routes.mjs. The host mounts only its
own read-only inputs, so it cannot reach the relay sockets directly. Each relay
config holds static resources only, so those listeners are all there is.
"""

import copy
from dataclasses import dataclass
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


RECIPE = Path(__file__).resolve().parents[1]
REPO = RECIPE.parents[2]
CANDIDATE = REPO / "release" / "scripts"
DOCKER = shutil.which("docker")
NODE = shutil.which("node")
BASH = shutil.which("bash")
# Without Docker Compose, Node.js or the yaml package the check skips. The
# reference-host CI job sets REFERENCE_COMPOSE_REQUIRED, and then a missing tool
# fails it instead.
REQUIRED = bool(os.environ.get("REFERENCE_COMPOSE_REQUIRED"))

BASE = RECIPE / "compose.yaml"
LOCAL = RECIPE / "compose.local.yaml"
CASEWORK = RECIPE / "casework" / "compose.yaml"
COORDINATOR = RECIPE / "coordinator" / "compose.yaml"
COORDINATOR_LOCAL = RECIPE / "coordinator" / "compose.local.yaml"
SERVICE_RUNTIME = RECIPE / "coordinator" / "compose.service-runtime.yaml"
IMAGE_ID = "sha256:" + "d" * 64
REVIEWED_NOTICE = RECIPE / "reviewed-notice" / "compose.yaml"
NOTICE_RUNTIME = RECIPE / "reviewed-notice" / "compose.service-runtime.yaml"
NOTICE_COMPACT = RECIPE / "reviewed-notice" / "compose.compact.yaml"
NOTICE_PRODUCTS = ("breg", "casework", "coordinator", "messaging")
REVIEWED_SOURCE = RECIPE / "reviewed-source" / "compose.yaml"
BROWSER_EDGE = RECIPE / "tests" / "browser-edge.compose.yaml"
CLAIM_PROVIDER = RECIPE / "tests" / "claim-provider.compose.yaml"
CANDIDATE_HOST = CANDIDATE / "candidate-host.compose.yaml"
CANDIDATE_CASEWORK = CANDIDATE / "candidate-host-casework.compose.yaml"
CANDIDATE_WORKFLOW = CANDIDATE / "candidate-host-workflow.compose.yaml"

# The relay owns the namespace. The host, or the desk page that stands in for
# it where an overlay drops the host, is the only other member.
RELAY = "function-relay"
HOSTS = ("application", "desk")
RELAY_ENTRYPOINT = ["envoy", "--disable-hot-restart"]
RELAY_CONFIG_TARGET = "/run/reference/function-relay.yaml"
RELAY_SOCKETS = ("/reference/config/relay", "/run/relay", False)
HOST_SOCKET = ("/reference/config/functions", "/run/registry/functions", False)
DOOR_SOCKET = ("/reference/config/doors/functions", "/run/registry/doors/functions", True)
OUTBOUND_DOOR = [["127.0.0.1:8130", "pipe:/run/registry/doors/functions/functions.sock"]]
# The relay reads one of these. relays.test.mjs checks the base file, and the
# Casework, reviewed-notice and reviewed-source input tests check the file
# each profile generates.
BASE_RELAY = str(RECIPE / "function-relay.yaml")
GENERATED_RELAY = "/reference/config/casework/function-relay.yaml"
# The products' relay, and the machine clients' relay where a profile has one,
# read these. The products' side of every relay socket is checked here.
UPSTREAMS_TARGET = "/run/reference/upstreams.yaml"
BASE_UPSTREAMS = str(RECIPE / "upstreams.yaml")
GENERATED_UPSTREAMS = "/reference/config/casework/upstreams.yaml"
COORDINATOR_UPSTREAMS = "/reference/config/coordinator/upstreams.yaml"
BACKEND_RELAY = "backend-relay"
BACKEND_TARGET = "/run/reference/backend-relay.yaml"
GENERATED_BACKEND = "/reference/config/casework/backend-relay.yaml"
# The gateway's own BReg socket in the products' namespace.
GATEWAY_REGISTRY = "/run/products-relay/registry.sock"
GATEWAY_REGISTRY_ROUTES = [[f"pipe:{GATEWAY_REGISTRY}", "127.0.0.1:8100"]]
# Each machine client socket with the one product the products' side of it
# reaches. The Casework seeding client files review work at Casework; the
# reviewed-notice intake backend files at BReg and starts its run at
# Coordinator.
SEEDING_CLIENT = (("/run/products-relay/backend-casework.sock", "127.0.0.1:8500"),)
INTAKE_CLIENT = (("/run/products-relay/backend-registry.sock", "127.0.0.1:8100"),
                 ("/run/products-relay/backend-coordinator.sock", "127.0.0.1:8108"))

# Each member's host mounts, as (source, target, read-only).
BUNDLE = ("/reference/bundle", "/run/bundle", True)
HOST_CODE = ("/reference/host", "/app", True)
DESK = (str(RECIPE / "reviewed-notice" / "desk.mjs"), "/run/reference/desk.mjs", True)

# Each function relay's listeners on its relay sockets, as [where it listens,
# where it forwards]. Session's Envoy reaches the host's page and function
# ports, Coordinator its function port, and Casework's admin pages the host's
# pages or the reviewed desk. The relay binds no product socket.
BASE_INBOUND = [["pipe:/run/relay/pages.sock", "127.0.0.1:8200"]]
CASEWORK_INBOUND = [*BASE_INBOUND, ["pipe:/run/relay/admin-pages.sock", "127.0.0.1:8200"]]
DESK_INBOUND = [["pipe:/run/relay/pages.sock", "127.0.0.1:8200"],
                ["pipe:/run/relay/admin-pages.sock", "127.0.0.1:8501"]]
INBOUND = {"breg": BASE_INBOUND, "breg claim": BASE_INBOUND,
           "casework": CASEWORK_INBOUND, "coordinator": BASE_INBOUND, "service runtime": BASE_INBOUND,
           "breg candidate": BASE_INBOUND, "casework candidate": CASEWORK_INBOUND,
           "coordinator candidate": BASE_INBOUND, "reviewed-notice": DESK_INBOUND,
           "reviewed-notice runtime": DESK_INBOUND, "reviewed-notice candidate": DESK_INBOUND,
           "reviewed-notice compact": DESK_INBOUND, "reviewed-source": DESK_INBOUND,
           "reviewed-source candidate": DESK_INBOUND}

# The yaml package the recipe's Node scripts read. The reference-host CI job
# installs it with the TypeScript client.
YAML_MODULE = Path(os.environ.get("REFERENCE_YAML_MODULE")
                   or REPO / "clients" / "typescript" / "node_modules" / "yaml" / "dist" / "index.js")
# A relay config's only top-level key. With no dynamic_resources and no admin
# listener, Envoy serves exactly the static listeners the route check reads.
RELAY_CONFIG_KEYS = ["static_resources"]
# The folders the Casework profile's generator writes into, as its input test
# stages them.
STAGED = ("app-tls", "issuer-tls", "postgres/schema", "trust", "browser-passwords", "session/secrets",
          "session/audit", "breg/audit", "breg/runtime", "casework/audit", "casework/runtime", "casework/project",
          "thunderid/bootstrap-secrets", "thunderid/secrets", "gateway", "gateway-checked", "relay")


@dataclass(frozen=True)
class Composition:
    # The runner, its profile argument and whether it runs candidate images.
    runner: tuple
    # The files in the order that runner merges them.
    files: tuple
    relay_config: str
    # Each namespace member with its exact host mounts.
    members: dict
    # The products' relay config.
    upstreams_config: str
    # Each machine client socket with its one product, or none where the
    # composition runs no machine clients' relay.
    machine_clients: tuple = ()
    claim: bool = False

    @property
    def fixture(self):
        runner, profile, _ = self.runner
        return runner, profile, self.claim


COMPOSITIONS = {
    "breg": Composition(("run-reference.sh", "breg", False), (BASE, LOCAL, BROWSER_EDGE),
                        BASE_RELAY, {"application": {BUNDLE, HOST_SOCKET}}, BASE_UPSTREAMS),
    "breg claim": Composition(("run-reference.sh", "breg", False), (BASE, LOCAL, BROWSER_EDGE, CLAIM_PROVIDER),
                              BASE_RELAY, {"application": {BUNDLE, HOST_SOCKET}}, BASE_UPSTREAMS, claim=True),
    "casework": Composition(("run-reference.sh", "casework", False), (BASE, LOCAL, CASEWORK, BROWSER_EDGE),
                            GENERATED_RELAY, {"application": {BUNDLE, HOST_SOCKET}}, GENERATED_UPSTREAMS, SEEDING_CLIENT),
    "coordinator": Composition(("run-reference.sh", "coordinator", False),
                               (BASE, LOCAL, COORDINATOR, COORDINATOR_LOCAL, BROWSER_EDGE),
                               BASE_RELAY, {"application": {BUNDLE, HOST_SOCKET}}, COORDINATOR_UPSTREAMS),
    "service runtime": Composition(("run-reference.sh", "coordinator", False),
                                   (BASE, LOCAL, COORDINATOR, COORDINATOR_LOCAL, SERVICE_RUNTIME, BROWSER_EDGE),
                                   BASE_RELAY, {"application": {BUNDLE, HOST_SOCKET}}, COORDINATOR_UPSTREAMS),
    "breg candidate": Composition(("run-reference.sh", "breg", True), (BASE, CANDIDATE_HOST, BROWSER_EDGE),
                                  BASE_RELAY, {"application": {BUNDLE, HOST_SOCKET, HOST_CODE}}, BASE_UPSTREAMS),
    "casework candidate": Composition(("run-reference.sh", "casework", True),
                                      (BASE, CASEWORK, CANDIDATE_HOST, CANDIDATE_CASEWORK, BROWSER_EDGE),
                                      GENERATED_RELAY, {"application": {BUNDLE, HOST_SOCKET, HOST_CODE}}, GENERATED_UPSTREAMS,
                                      SEEDING_CLIENT),
    "coordinator candidate": Composition(("run-reference.sh", "coordinator", True),
                                         (BASE, COORDINATOR, CANDIDATE_HOST, BROWSER_EDGE),
                                         BASE_RELAY, {"application": {BUNDLE, HOST_SOCKET, HOST_CODE}}, COORDINATOR_UPSTREAMS),
    "reviewed-notice": Composition(("run-reviewed-notice.sh", None, False),
                                   (BASE, LOCAL, CASEWORK, REVIEWED_NOTICE),
                                   GENERATED_RELAY, {"desk": {DESK}}, GENERATED_UPSTREAMS, INTAKE_CLIENT),
    "reviewed-notice runtime": Composition(("run-reviewed-notice.sh", None, False),
                                           (BASE, LOCAL, CASEWORK, REVIEWED_NOTICE, NOTICE_RUNTIME),
                                           GENERATED_RELAY, {"desk": {DESK}}, GENERATED_UPSTREAMS, INTAKE_CLIENT),
    "reviewed-notice compact": Composition(("run-reviewed-notice.sh", None, False),
                                           (BASE, LOCAL, CASEWORK, REVIEWED_NOTICE, NOTICE_COMPACT),
                                           GENERATED_RELAY, {"desk": {DESK}}, GENERATED_UPSTREAMS, INTAKE_CLIENT),
    "reviewed-notice candidate": Composition(("run-reviewed-notice.sh", None, True),
                                             (BASE, CANDIDATE_HOST, CASEWORK, CANDIDATE_CASEWORK, REVIEWED_NOTICE,
                                              CANDIDATE_WORKFLOW),
                                             GENERATED_RELAY, {"desk": {DESK}}, GENERATED_UPSTREAMS, INTAKE_CLIENT),
    "reviewed-source": Composition(("run-reviewed-source.sh", None, False),
                                   (BASE, LOCAL, CASEWORK, REVIEWED_SOURCE),
                                   GENERATED_RELAY, {"desk": {DESK}}, GENERATED_UPSTREAMS),
    "reviewed-source candidate": Composition(("run-reviewed-source.sh", None, True),
                                             (BASE, CANDIDATE_HOST, CASEWORK, CANDIDATE_CASEWORK, REVIEWED_SOURCE),
                                             GENERATED_RELAY, {"desk": {DESK}}, GENERATED_UPSTREAMS),
}


def runner_files(script, profile, candidate, claim, *, scratch="/scratch", config="/reference/config", image=None):
    """The files a runner's own compose_files block lists, in its order.

    The block runs from the top-level statement that first sets compose_files
    to the line that builds the compose command, and holds only assignments
    and conditions, so it runs here without the rest of the runner, and
    without a PATH, so a program it names fails rather than runs.
    """
    lines = script.splitlines()
    first = next(index for index, line in enumerate(lines) if "compose_files" in line)
    start = max(index for index in range(first + 1) if lines[index][:1] not in ("", " "))
    end = next(index for index in range(first, len(lines)) if lines[index].startswith("compose=("))
    block = "\n".join(lines[start:end])
    if "$(" in block or "`" in block:
        raise AssertionError("the compose_files block runs a command")
    program = block + '\nprintf "%s\\n" "${compose_files[@]}"\n'
    env = {"PATH": "/nonexistent", "recipe": str(RECIPE), "repo": str(REPO), "profile": profile or "",
           "candidate": "true" if candidate else "false", "claim": "true" if claim else "false",
           "scratch": str(scratch), "REFERENCE_CONFIG": str(config)}
    if image:
        env[image] = IMAGE_ID
    listed = subprocess.run([BASH, "-euo", "pipefail", "-c", program], env=env, capture_output=True,
                            text=True, check=False)
    if listed.returncode:
        raise AssertionError(listed.stderr)
    return tuple(Path(line) for line in listed.stdout.splitlines())


def relay_generator(runner, profile, claim, root):
    """The script a runner runs to write its relay config, and its arguments.

    Each writes generated inputs under REFERENCE_CONFIG, here root.
    """
    if runner == "run-reference.sh":
        preview = REPO / "products" / "platform" / "examples" / "service-previews" / "business-registration"
        args = [profile, root, YAML_MODULE, preview / "project"]
        if claim:
            # Keep the optional compiled bundle argument empty.
            args.extend(["", "--claim"])
        return "tests/prepare-inputs.mjs", args
    overlay, service = {
        "run-reviewed-notice.sh": ("reviewed-notice", REPO / "products" / "coordinator" / "examples"
                                   / "reviewed-notice-service"),
        "run-reviewed-source.sh": ("reviewed-source", REPO / "products" / "breg" / "acceptance"
                                   / "reviewed-evidence-journey"),
    }[runner]
    return f"{overlay}/prepare-inputs.mjs", [root, YAML_MODULE, service]


def parse_yaml(paths):
    """Each file parsed by the yaml package, as one JSON round trip."""
    program = """
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const { parse } = await import(pathToFileURL(process.argv[1]))
console.log(JSON.stringify(process.argv.slice(2).map(path => parse(readFileSync(path, 'utf8')))))
"""
    parsed = subprocess.run([NODE, "--input-type=module", "-e", program, str(YAML_MODULE), *map(str, paths)],
                            capture_output=True, text=True, check=False)
    if parsed.returncode:
        raise AssertionError(parsed.stderr)
    return json.loads(parsed.stdout)


def mounts(service):
    return {(mount["source"], mount["target"], mount.get("read_only", False))
            for mount in service.get("volumes", [])}


def run_helper(jobs):
    """Run function-host-routes.mjs on each job, as {name: [export, *arguments]}.

    Each result is {"routes": ...} or {"error": message}.
    """
    program = """
import { pathToFileURL } from 'node:url'
const helper = await import(pathToFileURL(process.argv[1]))
let input = ''
for await (const chunk of process.stdin) input += chunk
const results = {}
for (const [name, [exported, ...args]] of Object.entries(JSON.parse(input))) {
  try {
    results[name] = { routes: helper[exported](...args) }
  } catch (error) {
    results[name] = { error: error.message }
  }
}
console.log(JSON.stringify(results))
"""
    result = subprocess.run([NODE, "--input-type=module", "-e", program,
                             str(RECIPE / "tests" / "function-host-routes.mjs")],
                            input=json.dumps(jobs), capture_output=True, text=True, check=False)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


def relay_routes(jobs):
    """Run function-host-routes.mjs on each job, as {name: [static_resources, socket]}.

    A job with a socket gets socketRoutes for that path, one without gets
    relayRoutes. Each result is {"routes": ...} or {"error": message}.
    """
    return run_helper({name: ["socketRoutes", config, socket] if socket else ["relayRoutes", config]
                       for name, (config, socket) in jobs.items()})


class ServiceRuntimeImage(unittest.TestCase):
    @unittest.skipUnless(REQUIRED or (NODE and YAML_MODULE.is_file()), "Node and yaml are needed to read Compose")
    def test_operator_uid_can_enter_the_runtime_working_directory(self):
        # The image's default working directory is private to UID 65532.
        # The recipe uses the disposable input owner's UID instead.
        for path, names in ((SERVICE_RUNTIME, ("breg", "coordinator")), (NOTICE_RUNTIME, NOTICE_PRODUCTS)):
            [overlay] = parse_yaml([path])
            for name in names:
                service = overlay["services"][name]
                self.assertEqual(service.get("working_dir"), f"/run/{name}")
                self.assertIn("${REFERENCE_CONFIG}/" + name + f"/runtime:/run/{name}:ro", service["volumes"])

    @unittest.skipUnless(REQUIRED or (NODE and YAML_MODULE.is_file()), "Node and yaml are needed to read CI")
    def test_ci_loads_only_the_shared_binary_and_keeps_both_receipts_for_each_profile(self):
        [workflow] = parse_yaml([REPO / ".github/workflows/ci.yml"])
        steps = workflow["jobs"]["reference-host-smoke"]["steps"]
        [proof] = [step for step in steps if "REFERENCE_SERVICE_RUNTIME_IMAGE" in step.get("run", "")]
        self.assertEqual(proof["if"], "matrix.profile == 'coordinator-image' || matrix.profile == 'workflow-image'")
        self.assertEqual(proof["env"]["REFERENCE_PROFILE"], "${{ matrix.profile }}")
        [upload] = [step for step in steps if "service-runtime-receipt" in step.get("with", {}).get("name", "")]
        self.assertEqual(upload["if"], proof["if"])
        self.assertIn("${{ matrix.profile }}", upload["with"]["name"])
        uploads = [step["with"]["path"] for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertIn("${{ runner.temp }}/reference-host-receipt.json", uploads)
        self.assertIn("${{ runner.temp }}/reference-host-service-runtime-receipt.json", uploads)

        # Exercise the actual staging commands without a Docker daemon or a live deployment.
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            programs = root / "ci-binaries"
            binary = root / "ci-image-binaries/registry-service-runtime"
            for directory in (programs, binary.parent):
                directory.mkdir()
            binary.write_bytes(b"shared executable")
            (binary.parent / "registry-compact").write_bytes(b"unrelated executable")
            prelude = r'''#!/usr/bin/env bash
set -euo pipefail
docker() {
  if [[ "$1 $2" == "buildx build" ]]; then
    printf '%s\n' "$@" >"$RUNNER_TEMP/build"
    while [[ "$#" -gt 0 && "$1" != --tag ]]; do shift; done
    [[ "${2:-}" == localhost/* ]] || return 1
    printf '%s\n' "$2" >"$RUNNER_TEMP/tag"
  elif [[ "$1 $2 $3" == "image inspect $(<"$RUNNER_TEMP/tag")" ]]; then
    printf '[{"Id":"%s","Config":{"User":"65532","Entrypoint":["/usr/local/bin/registry-service-runtime"]}}]\n' "$TEST_IMAGE"
  else
    return 1
  fi
}
bash() { printf '%s\n' "$REFERENCE_SERVICE_RUNTIME_IMAGE" "$@" >"$RUNNER_TEMP/proof"; }
'''
            result = subprocess.run([BASH, "-c", prelude + proof["run"]], cwd=REPO, capture_output=True, text=True,
                                    env=dict(os.environ, RUNNER_TEMP=scratch, GITHUB_WORKSPACE=str(REPO),
                                             TEST_IMAGE=IMAGE_ID, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
                                             REFERENCE_PROFILE="coordinator-image"), check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            args = (root / "build").read_text().splitlines()
            self.assertIn("--load", args)
            self.assertNotIn("--push", args)
            self.assertNotIn("--iidfile", args)
            self.assertIn("123-2", (root / "tag").read_text())
            self.assertEqual(Path(args[args.index("--file") + 1]).name, "Dockerfile.registry-service-runtime")
            context = Path(args[-1])
            self.assertEqual({str(p.relative_to(context)) for p in context.rglob("*") if p.is_file()},
                             {"LICENSE", "THIRD_PARTY_NOTICES", "release/scripts/install-runtime-packages.sh",
                              "dist/image-bin/registry-service-runtime"})
            self.assertEqual((context / "dist/image-bin/registry-service-runtime").read_bytes(), binary.read_bytes())
            invocation = (root / "proof").read_text().splitlines()
            self.assertEqual(invocation[:4], [IMAGE_ID, str(RECIPE / "tests/run-reference.sh"), "coordinator",
                                              str(programs)])
            self.assertEqual(invocation[-1], str(root / "reference-host-service-runtime-receipt.json"))
            result = subprocess.run([BASH, "-c", prelude + proof["run"]], cwd=REPO, capture_output=True, text=True,
                                    env=dict(os.environ, RUNNER_TEMP=scratch, GITHUB_WORKSPACE=str(REPO),
                                             TEST_IMAGE=IMAGE_ID, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
                                             REFERENCE_PROFILE="workflow-image"), check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "proof").read_text().splitlines(), [
                IMAGE_ID, str(RECIPE / "tests/run-reviewed-notice.sh"), str(programs),
                str(REPO / "clients/typescript/node_modules/yaml/dist/index.js"), invocation[-1],
            ])

    def test_workflow_rejects_mutable_or_unverified_images_and_candidate_overrides(self):
        runner = RECIPE / "tests/run-reviewed-notice.sh"
        for variable, name, composition in (
            ("REFERENCE_SERVICE_RUNTIME_IMAGE", "service runtime image", "reviewed-notice runtime"),
            ("REFERENCE_COMPACT_IMAGE", "compact image", "reviewed-notice compact"),
        ):
            with self.subTest(variable=variable):
                self.assertEqual(runner_files(runner.read_text(), None, False, False, image=variable),
                                 COMPOSITIONS[composition].files)
                self.assert_image_pins(runner, variable, name)

    def test_workflow_refuses_both_shared_images_at_once(self):
        with tempfile.TemporaryDirectory() as stage:
            result = subprocess.run([BASH, str(RECIPE / "tests/run-reviewed-notice.sh"), stage, "/yaml", stage + "/receipt"],
                                    env=dict(os.environ, REFERENCE_SERVICE_RUNTIME_IMAGE=IMAGE_ID,
                                             REFERENCE_COMPACT_IMAGE=IMAGE_ID), capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("either", result.stderr)

    def assert_image_pins(self, runner, variable, name):
        with tempfile.TemporaryDirectory() as stage:
            for pin, reason in (("local:latest", name), ("", name),
                                ("sha256:" + "f" * 64, name), (IMAGE_ID, "Missing executable"),
                                ("registry.invalid/runtime@" + IMAGE_ID, "Missing executable"),
                                ("--candidate", "local")):
                args = ["--candidate", stage] if pin == "--candidate" else [stage, "/yaml"]
                result = subprocess.run([
                    BASH, "-c", 'docker() { printf "%s\\n" "$INSPECT"; }; source "$@"', "test",
                    str(runner), *args, stage + "/receipt",
                ], env=dict(os.environ, **{variable: pin}, INSPECT=json.dumps([{
                    "Id": IMAGE_ID, "RepoDigests": ["registry.invalid/runtime@" + IMAGE_ID], "Os": "linux",
                }])), capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

    def test_workflow_rollback_requires_the_local_image_and_every_native_server(self):
        for shared in ("SERVICE_RUNTIME", "COMPACT"):
            with self.subTest(shared=shared):
                self.assert_rollback_inputs(f"REFERENCE_{shared}_ROLLBACK", f"REFERENCE_{shared}_IMAGE")

    def assert_rollback_inputs(self, rollback, variable):
        runner = (RECIPE / "tests/run-reviewed-notice.sh").read_text().split("recipe=$(", 1)[0]
        with tempfile.TemporaryDirectory() as stage:
            for name in ("rstack", "registry-session", *(name + "ctl" for name in NOTICE_PRODUCTS)):
                (Path(stage) / name).touch(mode=0o700)
            def select(option, image=None, candidate=False):
                env = dict(os.environ, **{rollback: option},
                           INSPECT=json.dumps([{"Id": IMAGE_ID, "Os": "linux"}]))
                env.pop(variable, None)
                if image:
                    env[variable] = image
                args = ["--candidate", stage] if candidate else [stage, "/yaml"]
                return subprocess.run([BASH, "-c", 'docker() { echo "$INSPECT"; }\n' + runner, "test",
                                       *args, stage + "/receipt"], env=env, capture_output=True, text=True, check=False)

            for result in (select("1"), select("1", IMAGE_ID, candidate=True), select("other", IMAGE_ID)):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("rollback", result.stderr)
            for name in NOTICE_PRODUCTS:
                result = select("1", IMAGE_ID)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Missing executable " + name, result.stderr)
                (Path(stage) / name).touch(mode=0o700)
            result = select("1", IMAGE_ID)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_runner_refuses_an_unknown_or_unavailable_recovery_part(self):
        runner = RECIPE / "tests/run-reviewed-notice.sh"
        for part, image in (("", IMAGE_ID), ("both", IMAGE_ID), ("online-all", IMAGE_ID), ("online", ""),
                            ("online-held", ""), ("online-released", ""), ("stopped", "")):
            with self.subTest(part=part, image=image):
                environment = {name: value for name, value in os.environ.items() if not name.startswith("REFERENCE_")}
                environment |= {"REFERENCE_RECOVERY": part} | ({"REFERENCE_COMPACT_IMAGE": image} if image else {})
                result = subprocess.run([BASH, str(runner)], capture_output=True, text=True, env=environment, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Set REFERENCE_RECOVERY to stopped, online, online-held or online-released", result.stderr)

    def test_the_two_parts_of_the_online_drill_are_the_whole_drill(self):
        drill = (RECIPE / "tests/online-backup-restore.sh").read_text()
        choice = drill[drill.index("drill_part="):drill.index("recipe=$(cd")]
        # Without a part, everything runs. A part runs its own guards alone.
        for part, expected in ((None, "held released"), ("held", "held"), ("released", "released"),
                               ("", None), ("all", "held released"), ("both", None)):
            with self.subTest(part=part):
                environment = {name: value for name, value in os.environ.items() if name != "ONLINE_DRILL_PART"}
                environment |= {} if part is None else {"ONLINE_DRILL_PART": part}
                result = subprocess.run(
                    [BASH, "-euc", "refuse() { exit 7; }\n" + choice
                     + 'ran=(); for one in held released; do if in_part "$one"; then ran+=("$one"); fi; done; echo "${ran[*]}"'],
                    capture_output=True, text=True, env=environment, check=False)
                self.assertEqual((result.returncode, result.stdout.strip()), (7, "") if expected is None else (0, expected))
        # Each command is in one part at least. A guard names a part, and has no
        # other branch. Only the part that ends first may leave the script early.
        code = [line for line in drill[drill.index("in_part() {"):].splitlines()[1:] if not line.lstrip().startswith("#")]
        guards = [line for line in code if "in_part" in line]
        for line in guards:
            self.assertRegex(line, r"^(if ! in_part released; then|  if in_part held && \[\[ .+; then"
                                   r"|if in_part (held|released); then( .+; fi)?)$")
        self.assertIn("if in_part held; then", guards)
        for line in code:
            if "drill_part" in line.lower():
                self.assertRegex(line, "^ *printf 'Online backup and restore drill")
        self.assertEqual([line for line in code if re.match(r"\s*(exit|return) 0", line)], ["  exit 0"])
        early = drill[drill.index("if ! in_part released; then"):]
        self.assertEqual([line.split()[0] for line in early[:early.index("\nfi\n")].splitlines()], ["if", "printf", "exit"])
        depth = 0
        for line in code:
            if re.match(r"if .*; then$", line):
                depth, guarded = 1, "in_part" in line
            elif line == "fi":
                depth = 0
            elif depth and guarded:
                self.assertNotRegex(line, r"^(else|elif)\b")

    def test_workflow_checks_all_four_runtime_images_before_the_journey_and_after_restore(self):
        self.assert_image_checks("REFERENCE_SERVICE_RUNTIME_IMAGE", NOTICE_PRODUCTS, "service_runtime")

    def test_workflow_checks_the_compact_image_before_the_journey_and_after_restore(self):
        self.assert_image_checks("REFERENCE_COMPACT_IMAGE", ("compact",), "compact")

    def assert_image_checks(self, variable, containers, key):
        runner = (RECIPE / "tests/run-reviewed-notice.sh").read_text()
        start = runner.index("check_runtime_images() {")
        restored = runner.index("check_runtime_images\n", runner.index("backup-restore.sh"))
        checks = runner[start:runner.index("phase 'drive the journey'")]
        tail = checks + runner[restored:]
        parts = checks + runner[runner.index('if [[ "$recovery" != online* ]]'):]
        prelude = r'''set -euo pipefail
started=0
recovery=${recovery:-both}
proof="$scratch/proof"
breg_digest=b coordinator_digest=c journey_seconds=3
recipe="$scratch/recipe" project=proof REFERENCE_CONFIG=config REFERENCE_APP_PORT=1 REFERENCE_ISSUER_PORT=2
compose=(fake_compose)
fake_compose() { printf '%s\n' "${!#}"; }
phase() { :; }
docker() {
  printf '%s\n' "${!#}" >>"$scratch/inspected"
  if [[ "${!#}" == "$wrong" ]]; then printf 'mismatch\n'; else printf '%s\n' "$runtime_id"; fi
}
refuse() { printf '%s\n' "$1" >&2; exit 1; }
'''
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "journey.json").write_text('{"runId":"one"}')
            # The restore drill has its own test. Here it only leaves a mark.
            (root / "recipe/tests").mkdir(parents=True)
            (root / "recipe/tests/online-backup-restore.sh").write_text(
                'printf %s "${ONLINE_DRILL_PART-all}" >"$3/drill"\nprintf "Online backup and restore drill passed.\\n"\n')
            # Each mark is one of the two parts of the recovery proof.
            (root / "recipe/tests/backup-restore.sh").write_text('touch "$3/stopped"\n')
            marks = {"stopped": root / "stopped", "online": root / "drill"}
            linux_compact = key == "compact" and sys.platform == "linux"
            for recovery, expected in (("both", {"stopped", "online"} if linux_compact else {"stopped"}),
                                       *((("stopped", {"stopped"}), ("online", {"online"}), ("online-held", {"online"}),
                                          ("online-released", {"online"})) if linux_compact else ())):
                for mark in marks.values():
                    mark.unlink(missing_ok=True)
                result = subprocess.run([BASH, "-c", prelude + parts], capture_output=True, text=True,
                                        env=dict(os.environ, scratch=scratch, wrong="", runtime_id=IMAGE_ID,
                                                 recovery=recovery, **{variable: IMAGE_ID}), check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual({part for part, mark in marks.items() if mark.exists()}, expected)
                if "online" in expected:
                    self.assertEqual(marks["online"].read_text(),
                                     recovery.partition("-")[2] if "-" in recovery else "all")
            for path in (*marks.values(), root / "proof"):
                path.unlink(missing_ok=True)
            for wrong in (*containers, ""):
                (root / "inspected").write_text("")
                result = subprocess.run([BASH, "-c", prelude + tail], capture_output=True, text=True,
                                        env=dict(os.environ, scratch=scratch, wrong=wrong, runtime_id=IMAGE_ID,
                                                 **{variable: IMAGE_ID}), check=False)
                if wrong:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(wrong, result.stderr)
                    self.assertFalse((root / "proof").exists())
                    self.assertFalse((root / "drill").exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / "inspected").read_text().splitlines(), list(containers) * 2)
                receipt = json.loads((root / "proof").read_text())
                self.assertEqual(receipt[key], {"image_id": IMAGE_ID, "products": list(NOTICE_PRODUCTS)})
                self.assertEqual({"service_runtime", "compact"} & set(receipt), {key})
                self.assertEqual(receipt["journey"], {"runId": "one"})
                self.assertEqual((root / "drill").exists(), key == "compact" and sys.platform == "linux")
            # The native runner still produces the original receipt without inspecting runtime images.
            (root / "inspected").write_text("")
            native = subprocess.run([BASH, "-c", prelude + tail], capture_output=True, text=True,
                                    env=dict(os.environ, scratch=scratch, runtime_id="", wrong=""), check=False)
            self.assertEqual(native.returncode, 0, native.stderr)
            self.assertEqual((root / "inspected").read_text(), "")
            self.assertEqual(set(json.loads((root / "proof").read_text())),
                             {"profile", "version", "posture", "packages", "seconds", "journey"})

    def test_workflow_restore_keeps_operator_supplied_images(self):
        script = (RECIPE / "tests/backup-restore.sh").read_text()
        fragment = script[script.index("if [[ ${REFERENCE_SERVICE_RUNTIME_IMAGE+x}"):script.index('[[ -z "$(docker volume ls')]
        for variable in ("REFERENCE_SERVICE_RUNTIME_IMAGE", "REFERENCE_COMPACT_IMAGE"):
            result = subprocess.run([BASH, "-euc", 'compose=(echo)\n' + fragment], capture_output=True, text=True,
                                    env=dict(os.environ, **{variable: IMAGE_ID}), check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "--profile setup down --volumes --remove-orphans")

    def test_receipt_requires_a_measured_functions_restart_and_unchanged_peers(self):
        script = (RECIPE / "tests/run-reference.sh").read_text()
        begin = script.index("  if [[ -v REFERENCE_SERVICE_RUNTIME_IMAGE ]]; then", script.index("--no-deps machine-door-proof"))
        end = script.index("  if ! timeout", begin)
        fragment = script[begin:end] + script[script.index("coordinator_receipt=()"):]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "coordinator-receipt.json").write_text('{"state":"finished"}')
            (root / "browser-receipt.json").write_text('{}')
            timeout = {"status": 504, "outcomeUnknown": True, "committed": 1, "replayed": True}
            (root / "door-proof.json").write_text(json.dumps({"committedTimeout": timeout}))
            prelude = r'''#!/usr/bin/env bash
set -euo pipefail
profile=coordinator
candidate=false
phase() { :; }
refuse() { printf '%s\n' "$1" >&2; exit 1; }
wait_for_serving() { :; }
compose=(fake_compose)
fake_compose() {
  case "$1" in
    ps) printf '%s\n' "${!#}" ;;
    restart) [[ "$*" == "restart --no-deps application" ]] && restarted=true ;;
    *) return 1 ;;
  esac
}
docker() {
  [[ "$1" == inspect ]] || return 1
  local name=${!#}
  if "$restarted" && [[ "$change" == "$name" || "$change" == all ]]; then
    printf '%s second\n' "$name"
  else
    printf '%s first\n' "$name"
  fi
}
restarted=false
'''
            for change in ("none", "all", "application"):
                result = subprocess.run([BASH, "-c", prelude + fragment], capture_output=True, text=True,
                                        env=dict(os.environ, change=change, scratch=scratch, runtime_id=IMAGE_ID,
                                                 REFERENCE_SERVICE_RUNTIME_IMAGE=IMAGE_ID,
                                                 REGISTRY_FUNCTIONS_BUNDLE_SHA256="a" * 64,
                                                 REGISTRY_FUNCTIONS_MANIFEST_SHA256="b" * 64,
                                                 REGISTRY_FUNCTIONS_DECLARATION_SHA256="c" * 64), check=False)
                if change != "application":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("restart", result.stderr)
                    self.assertFalse((root / "proof.json").exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                proof = json.loads((root / "proof.json").read_text())
                self.assertEqual(proof["service_runtime"], {
                    "image_id": IMAGE_ID, "bundle_sha256": "a" * 64, "manifest_sha256": "b" * 64,
                    "declaration_sha256": "c" * 64, "functions_restarted": True, "peers_unchanged": True,
                    "committed_timeout": timeout,
                })

    def test_only_the_local_coordinator_proof_accepts_an_inspected_immutable_image(self):
        # A missing binary stops an accepted pin before any setup or live Docker calls.
        with tempfile.TemporaryDirectory() as stage:
            def run(pin, expected, profile="coordinator"):
                args = [profile, stage, "/playwright", "/yaml", stage + "/receipt"]
                if profile == "--candidate":
                    args = [profile, stage, stage + "/receipt"]
                result = subprocess.run([
                    BASH, "-c", 'docker() { printf "%s\\n" "$INSPECT"; }; source "$@"', "test",
                    str(RECIPE / "tests/run-reference.sh"), *args,
                ], env=dict(os.environ, REFERENCE_SERVICE_RUNTIME_IMAGE=pin, INSPECT=json.dumps([{
                    "Id": IMAGE_ID, "RepoDigests": ["registry.invalid/runtime@" + IMAGE_ID], "Os": "linux",
                }])), capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertNotIn("sensitive-canary", result.stderr + result.stdout)

            for pin in (IMAGE_ID, "registry.invalid/runtime@" + IMAGE_ID):
                run(pin, "Missing executable rstack")
            for pin in ("", "sensitive-canary:latest", "sha256:" + "c" * 64, "registry.invalid/other@" + IMAGE_ID):
                run(pin, "service runtime image")
            for profile in ("breg", "casework", "--candidate"):
                run(IMAGE_ID, "local coordinator", profile)


class FunctionHostNetwork(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = None
        if not DOCKER:
            missing = "Docker Compose is needed to render the reference"
        elif subprocess.run([DOCKER, "compose", "version"], capture_output=True, check=False).returncode:
            missing = "The Docker Compose plugin is unavailable"
        elif not BASH:
            missing = "Bash is needed to read the runners' file lists"
        if missing and REQUIRED:
            raise AssertionError(missing + ", and REFERENCE_COMPOSE_REQUIRED is set")
        if missing:
            raise unittest.SkipTest(missing)
        cls.rendered = {name: cls.render(composition.files) for name, composition in COMPOSITIONS.items()}

    @staticmethod
    def render(files, *, model=False, settings=None):
        env = dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                   REFERENCE_SESSION_DIGEST="sha256:" + "a" * 64, REFERENCE_COORDINATOR_DIGEST="sha256:" + "b" * 64,
                   REGISTRY_FUNCTIONS_BUNDLE="/reference/bundle", REGISTRY_FUNCTIONS_BUNDLE_SHA256="0" * 64,
                   REFERENCE_HOST="/reference/host", CANDIDATE_BREG_ADMIN_DIR="/reference/config/breg/admin")
        for name in ("SESSION", "BREG", "CASEWORK", "COORDINATOR", "MESSAGING"):
            env[f"CANDIDATE_{name}_IMAGE"] = f"registry.invalid/{name.lower()}@sha256:" + "c" * 64
        for name in ("COMPOSE_PROFILES", "COMPOSE_FILE", "COMPOSE_PROJECT_NAME"):
            env.pop(name, None)
        if SERVICE_RUNTIME in files or NOTICE_RUNTIME in files:
            env.update(REFERENCE_SERVICE_RUNTIME_IMAGE=IMAGE_ID, REGISTRY_FUNCTIONS_DECLARATION_SHA256="e" * 64,
                       REGISTRY_FUNCTIONS_MANIFEST_SHA256="f" * 64)
        if NOTICE_COMPACT in files:
            env["REFERENCE_COMPACT_IMAGE"] = IMAGE_ID
        env.update(settings or {})
        args = [arg for path in files for arg in ("-f", str(path))]
        rendered = subprocess.run(
            [DOCKER, "compose", "--env-file", "/dev/null", *args, "--profile", "setup", "config", "--format", "json"],
            env=env, capture_output=True, text=True,
            check=False,
        )
        if rendered.returncode:
            raise AssertionError(rendered.stderr)
        result = json.loads(rendered.stdout)
        return result if model else result["services"]

    def assert_egress_network(self, model, *, relays=()):
        services, networks = model["services"], model["networks"]
        front = "function-egress"
        self.assertTrue(networks[front]["internal"])
        self.assertEqual(networks[front]["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv4"], "isolated")
        self.assertNotIn("network_mode", services[RELAY])
        self.assertEqual(set(services[RELAY]["networks"]), {front})
        front_members = {RELAY, "egress", *relays}
        self.assertEqual({name for name, spec in services.items() if front in spec.get("networks", {})},
                         front_members)
        self.assertEqual(set(services["egress"]["networks"]), {front, "proxy-outbound"})
        self.assertFalse(networks["proxy-outbound"].get("internal", False))
        self.assertEqual({name for name, spec in services.items() if "proxy-outbound" in spec.get("networks", {})},
                         {"egress"})
        self.assertFalse(services["egress"].get("ports"))
        self.assertEqual(services["egress"]["cap_drop"], ["ALL"])
        self.assertEqual(services[RELAY]["cap_drop"], ["ALL"])
        self.assertEqual(services["application"]["cap_drop"], ["ALL"])
        self.assertEqual(services["application"]["network_mode"], f"service:{RELAY}")
        self.assertNotIn("networks", services["application"])

    def test_the_function_namespace_reaches_only_its_proxy_network(self):
        for name, composition in COMPOSITIONS.items():
            with self.subTest(composition=name):
                model = self.render(composition.files, model=True)
                if "application" in composition.members:
                    self.assert_egress_network(model)
                else:
                    self.assertNotIn("egress", model["services"])

    def test_the_egress_check_refuses_extra_routes_and_peers(self):
        model = self.render(COMPOSITIONS["breg"].files, model=True)
        self.assert_egress_network(model)
        for extra in ("database", "proxy-outbound", "ingress"):
            changed = copy.deepcopy(model)
            changed["services"][RELAY]["networks"][extra] = None
            with self.subTest(network=extra), self.assertRaises(AssertionError):
                self.assert_egress_network(changed)
        changed = copy.deepcopy(model)
        changed["services"]["breg"]["networks"] = {"function-egress": None}
        with self.assertRaises(AssertionError):
            self.assert_egress_network(changed)

    def test_named_connections_keep_the_function_namespace_on_the_isolated_bridge(self):
        fixture = RECIPE / "tests" / "connections-manifest.json"
        with tempfile.TemporaryDirectory() as tmp:
            mapping = Path(tmp) / "connections.yaml"
            mapping.write_text(
                "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\n"
                "kind: PlatformConnectionsConfig\n"
                "connections:\n"
                "  ledger: {host: 10.205.14.21, port: 5432, database: ledger, credentialRef: 'secret:file/ledger-db'}\n"
                "  unused-tcp: {host: 10.205.14.20, port: 80}\n"
            )
            result = subprocess.run(
                ["python3", "-B", str(RECIPE / "render-connections.py"), "--manifest", str(fixture),
                 "--mapping", str(mapping), "--credential-directory", str(Path(tmp) / "credentials"),
                 "--mapping-directory", str(Path(tmp) / "connection-mappings")],
                capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            overlay = Path(tmp) / "overlay.json"
            overlay.write_text(result.stdout)
            model = self.render((*COMPOSITIONS["breg"].files, overlay), model=True)
        relays = ("connection-ledger", "connection-unused-tcp")
        self.assert_egress_network(model, relays=relays)
        for name in relays:
            with self.subTest(name=name):
                self.assertEqual(
                    {service for service, spec in model["services"].items()
                     if name + "-out" in spec.get("networks", {})}, {name},
                )
                service = model["services"][name]
                self.assertFalse(service.get("ports"))
                self.assertFalse(service.get("volumes"))
                self.assertTrue(service["read_only"])

    def test_provided_ledger_in_the_staged_breg_compositions(self):
        script = (RECIPE / "tests" / "run-reference.sh").read_text()
        fixture = RECIPE / "tests" / "connections-manifest.json"
        manifest = json.loads(fixture.read_text())
        del manifest["connections"]["unused-tcp"]
        manifest["connections"]["ledger"]["migrations"] = {
            "directory": "migrations/ledger", "files": ["0001_registration_markers.sql"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "input"
            config.mkdir()
            (root / "manifest.json").write_text(json.dumps(manifest))
            (config / "connections.yaml").write_text(
                "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\n"
                "kind: PlatformConnectionsConfig\n"
                "connections:\n  ledger: {provided: true}\n"
            )
            result = subprocess.run(
                ["python3", "-B", str(RECIPE / "render-connections.py"),
                 "--manifest", root / "manifest.json", "--mapping", config / "connections.yaml",
                 "--credential-directory", config / "connection-credentials",
                 "--mapping-directory", config / "connection-mappings"],
                capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, "could not render the provided ledger")
            (config / "connections.compose.json").write_text(result.stdout)
            session = root / "timed-session.compose.yaml"
            # Use the runner's literal Session overlay alongside the rendered ledger.
            session.write_text(script.split("<<'YAML'\n", 1)[1].split("\nYAML\n", 1)[0])
            for candidate in (False, True):
                with self.subTest(candidate=candidate):
                    files = runner_files(script, "breg", candidate, False, scratch=root, config=config)
                    model = self.render(files, model=True, settings={"REFERENCE_CONFIG": str(config)})
                    self.assert_provided_ledger(model, config)

    def assert_provided_ledger(self, model, config):
        relay = "connection-ledger"
        provision = "connections-provision"
        services = model["services"]
        admin = config / "connections-admin" / "admin-database-url"
        # A bind of the containing directory also exposes the administrator file.
        readers = [(name, source, target, readonly) for name, service in services.items()
                   for source, target, readonly in mounts(service)
                   if admin == Path(source) or Path(source) in admin.parents]
        self.assertTrue(readers == [(provision, str(admin), "/run/provision/admin-database-url", True)],
                        "only the provisioner may mount the administrator file, read-only")
        for name, service in services.items():
            self.assertNotIn(provision, {source.split(":")[0] for source in service.get("volumes_from", [])}, name)
        self.assert_egress_network(model, relays=(relay,))
        self.assertEqual(set(services[relay]["networks"]), {"function-egress", "database"})
        self.assertFalse(services[relay].get("ports"))
        self.assertFalse(services[relay].get("volumes"))
        self.assertEqual(set(services[provision]["networks"]), {"database"})
        self.assertFalse(services[provision].get("profiles"))
        self.assertEqual(services[provision]["restart"], "no")
        health = services["postgres"]["healthcheck"]
        self.assertFalse(health.get("disable"))
        self.assertIn("pg_isready", health["test"])
        for service, dependency, condition in (
            (provision, "postgres", "service_healthy"),
            (relay, provision, "service_completed_successfully"),
            ("application", provision, "service_completed_successfully"),
            ("application", relay, "service_started"),
            ("application", "egress", "service_started"),
        ):
            rule = services[service]["depends_on"][dependency]
            self.assertEqual(rule["condition"], condition, (service, dependency))
            self.assertTrue(rule.get("required", True), (service, dependency))

    @unittest.skipUnless(REQUIRED and os.environ.get("REFERENCE_PROFILE") == "breg",
                         "the BReg reference host job runs the Docker connection proof")
    def test_postgres_tls_and_unmapped_destinations_on_the_isolated_bridge(self):
        result = subprocess.run([BASH, str(RECIPE / "tests" / "test-connections-network.sh")],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("named PostgreSQL relay passed with verified TLS", result.stdout)

    def assert_runner_order(self, composition, script):
        _, profile, candidate = composition.runner
        expected = composition.files
        if profile == "breg":
            expected += (Path("/scratch/timed-session.compose.yaml"),)
            if not composition.claim:
                expected += (Path("/reference/config/connections.compose.json"),)
        image = None
        if SERVICE_RUNTIME in expected or NOTICE_RUNTIME in expected:
            image = "REFERENCE_SERVICE_RUNTIME_IMAGE"
        elif NOTICE_COMPACT in expected:
            image = "REFERENCE_COMPACT_IMAGE"
        self.assertEqual(runner_files(script, profile, candidate, composition.claim, image=image), expected)

    def test_service_runtime_changes_only_the_two_servers_and_pins_the_independent_host(self):
        expected = copy.deepcopy(self.rendered["coordinator"])
        served = copy.deepcopy(self.rendered["service runtime"])
        expected["application"]["environment"].update(REGISTRY_FUNCTIONS_DECLARATION_SHA256="e" * 64,
                                                       REGISTRY_FUNCTIONS_MANIFEST_SHA256="f" * 64)
        self.assert_runtime_overlay(expected, served, ("breg", "coordinator"))

    def test_reviewed_notice_runtime_changes_only_the_four_servers(self):
        self.assert_runtime_overlay(copy.deepcopy(self.rendered["reviewed-notice"]),
                                    copy.deepcopy(self.rendered["reviewed-notice runtime"]), NOTICE_PRODUCTS)

    def assert_runtime_overlay(self, expected, served, names):
        for name in names:
            service = expected[name]
            # Compose may render a reset entrypoint as absent or explicitly null.
            self.assertIsNone(served[name].pop("entrypoint", None))
            del service["entrypoint"]
            service.update(image=IMAGE_ID, pull_policy="never", working_dir=f"/run/{name}",
                           command=[name, "--runtime-config", f"/run/{name}/runtime.yaml"])
            service["volumes"] = [v for v in service["volumes"] if not v["target"].startswith("/opt/native/")]
        self.assertEqual(served, expected)

    def assert_namespace(self, services, composition):
        # The host, or its stand-in, is present exactly where the table says.
        self.assertEqual({name for name in HOSTS if name in services}, set(composition.members))
        # Each member's own mode names the relay as the namespace owner.
        self.assertEqual({services[name].get("network_mode") for name in composition.members},
                         {f"service:{RELAY}"})
        # No other service joins the relay, or a member, in that namespace.
        owners = {f"service:{name}" for name in (RELAY, *composition.members)}
        sharing = {name for name, service in services.items() if service.get("network_mode") in owners}
        self.assertEqual(sharing, set(composition.members))
        relay = services[RELAY]
        if "application" in composition.members:
            self.assertNotIn("network_mode", relay)
            self.assertEqual(set(relay["networks"]), {"function-egress"})
        else:
            self.assertEqual(relay.get("network_mode"), "none")
            self.assertNotIn("networks", relay)

    def assert_mounts(self, services, composition):
        relay = services[RELAY]
        self.assertEqual(relay.get("entrypoint"), RELAY_ENTRYPOINT)
        self.assertEqual(relay.get("command"), ["-c", RELAY_CONFIG_TARGET])
        expected_relay = {(composition.relay_config, RELAY_CONFIG_TARGET, True), RELAY_SOCKETS}
        if "application" in composition.members:
            expected_relay.add(DOOR_SOCKET)
        self.assertEqual(mounts(relay), expected_relay)
        self.assertNotIn("volumes_from", relay)
        for name, expected in composition.members.items():
            self.assertEqual(mounts(services[name]), expected, name)
            self.assertNotIn("volumes_from", services[name], name)

    def assert_products_configs(self, services, composition):
        # The products' relay starts as Envoy, takes no other service's mounts
        # and reads exactly the config the route check reads.
        upstreams = services["upstreams"]
        self.assertEqual(upstreams.get("entrypoint"), RELAY_ENTRYPOINT)
        self.assertNotIn("volumes_from", upstreams)
        self.assertEqual(upstreams.get("command"), ["-c", UPSTREAMS_TARGET])
        configs = {mount[:2] for mount in mounts(upstreams) if mount[1] == UPSTREAMS_TARGET}
        self.assertEqual(configs, {(composition.upstreams_config, UPSTREAMS_TARGET)})
        # So does the machine clients' relay, which runs exactly where the
        # composition declares machine clients.
        self.assertEqual(BACKEND_RELAY in services, bool(composition.machine_clients))
        if composition.machine_clients:
            backend = services[BACKEND_RELAY]
            self.assertEqual(backend.get("entrypoint"), RELAY_ENTRYPOINT)
            self.assertNotIn("volumes_from", backend)
            self.assertEqual(backend.get("command"), ["-c", BACKEND_TARGET])
            configs = {mount[:2] for mount in mounts(backend) if mount[1] == BACKEND_TARGET}
            self.assertEqual(configs, {(GENERATED_BACKEND, BACKEND_TARGET)})

    def test_every_compose_file_is_checked(self):
        files = {*RECIPE.rglob("compose*.yaml"), *RECIPE.rglob("*.compose.yaml"),
                 *CANDIDATE.glob("candidate-host*.compose.yaml")}
        files = {path for path in files if "node_modules" not in path.parts}
        checked = {path for composition in COMPOSITIONS.values() for path in composition.files}
        self.assertEqual(files - checked, set())

    def test_the_hold_after_a_restore_adds_only_to_the_command(self):
        name = "reviewed-notice compact"
        for hold in ("all", ""):
            with self.subTest(hold=hold):
                restored = self.render(COMPOSITIONS[name].files, settings={"REFERENCE_RESTORE_HOLD": hold})
                expected = copy.deepcopy(self.rendered[name])
                expected["compact"]["command"] += ["--restore-hold", *hold.split()]
                self.assertEqual(restored, expected)

    def test_each_runner_merges_the_checked_files_in_order(self):
        for name, composition in COMPOSITIONS.items():
            with self.subTest(composition=name):
                script = (RECIPE / "tests" / composition.runner[0]).read_text()
                self.assert_runner_order(composition, script)

    def test_the_namespace_has_no_network_and_exactly_its_members(self):
        for name, composition in COMPOSITIONS.items():
            with self.subTest(composition=name):
                self.assert_namespace(self.rendered[name], composition)

    def test_every_memory_folder_stays_writable_after_a_stop(self):
        # Docker creates a missing mount folder at the first start. A later start
        # copies the mode of that folder, which a user other than root cannot
        # write. The images ship /tmp, so only other folders need a mode.
        for name, services in self.rendered.items():
            for service, spec in services.items():
                for folder in spec.get("tmpfs", []):
                    if folder != "/tmp":
                        with self.subTest(composition=name, service=service, folder=folder):
                            self.assertIn("mode=1777", folder.partition(":")[2].split(","))

    def test_only_the_edge_and_postgres_join_the_session_database_network(self):
        for name, services in self.rendered.items():
            with self.subTest(composition=name):
                members = {service for service, spec in services.items()
                           if "session-database" in spec.get("networks", {})}
                self.assertEqual(members, {"edge", "postgres"})
                self.assertNotIn("database", services["edge"]["networks"])
                self.assertEqual(services["session"]["network_mode"], "service:edge")

    def test_the_claimant_provider_has_its_own_namespace(self):
        provider = self.rendered["breg claim"]["claimant-provider"]
        self.assertNotIn("network_mode", provider)
        self.assertEqual(set(provider["networks"]), {"ingress", "issuer-front", "identity-backend"})

    def test_the_relay_runs_its_checked_config_and_members_mount_only_their_inputs(self):
        for name, composition in COMPOSITIONS.items():
            with self.subTest(composition=name):
                self.assert_mounts(self.rendered[name], composition)

    def test_the_products_relays_run_their_checked_configs(self):
        for name, composition in COMPOSITIONS.items():
            with self.subTest(composition=name):
                self.assert_products_configs(self.rendered[name], composition)

    def test_the_products_config_check_refuses_another_config(self):
        def change(name, edit):
            services = copy.deepcopy(self.rendered[name])
            edit(services)
            return services

        def base_upstreams(services):
            next(mount for mount in services["upstreams"]["volumes"]
                 if mount["target"] == UPSTREAMS_TARGET)["source"] = BASE_UPSTREAMS

        def other_command(services):
            services["upstreams"]["command"] = ["-c", "/run/reference/other.yaml"]

        def drop_backend(services):
            del services[BACKEND_RELAY]

        def add_backend(services):
            services[BACKEND_RELAY] = copy.deepcopy(self.rendered["casework"][BACKEND_RELAY])

        def other_entrypoint(service):
            def edit(services):
                services[service]["entrypoint"] = ["envoy", "--config-yaml", "{}"]
            return edit

        def shared_volumes(service):
            def edit(services):
                services[service]["volumes_from"] = ["function-relay"]
            return edit

        for label, name, edit in (
            ("the products' relay reads the base config", "casework", base_upstreams),
            ("the products' relay reads another config", "breg", other_command),
            ("the machine clients' relay is missing", "reviewed-notice", drop_backend),
            ("an undeclared machine clients' relay runs", "reviewed-source", add_backend),
            ("the products' relay starts another way", "breg", other_entrypoint("upstreams")),
            ("the machine clients' relay starts another way", "casework", other_entrypoint(BACKEND_RELAY)),
            ("the products' relay takes another service's mounts", "coordinator", shared_volumes("upstreams")),
            ("the machine clients' relay takes another service's mounts", "reviewed-notice",
             shared_volumes(BACKEND_RELAY)),
        ):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_products_configs(change(name, edit), COMPOSITIONS[name])

    def test_the_checks_refuse_a_namespace_that_breaks_the_rule(self):
        def change(name, edit):
            services = copy.deepcopy(self.rendered[name])
            edit(services)
            return services

        def leave_namespace(services):
            services["desk"]["network_mode"] = "service:upstreams"

        def add_host(services):
            services["application"] = copy.deepcopy(self.rendered["breg"]["application"])

        def share(mode):
            def edit(services):
                services["casework-seed"]["network_mode"] = mode
            return edit

        def join_network(services):
            services[RELAY].pop("network_mode", None)
            services[RELAY]["networks"] = {"issuer": None}

        def host_network(services):
            services[RELAY]["network_mode"] = "host"

        for label, name, edit in (
            ("the desk leaves the namespace", "reviewed-notice", leave_namespace),
            ("an overlay restores the host beside the desk", "reviewed-source", add_host),
            ("the seeding client joins the relay", "casework", share(f"service:{RELAY}")),
            ("the seeding client joins the host", "casework", share("service:application")),
            ("the relay joins a network", "breg", join_network),
            ("the relay takes the host network", "breg", host_network),
        ):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_namespace(change(name, edit), COMPOSITIONS[name])

    def test_the_checks_refuse_mounts_and_commands_that_break_the_rule(self):
        def change(edit):
            services = copy.deepcopy(self.rendered["breg"])
            edit(services)
            return services

        def bind_relay_parent(services):
            services["application"]["volumes"].append(
                {"type": "bind", "source": "/reference/config", "target": "/run/config", "read_only": True})

        def writable_bundle(services):
            services["application"]["volumes"][0]["read_only"] = False

        def other_command(services):
            services[RELAY]["command"] = ["-c", "/run/reference/other.yaml"]

        def other_config(services):
            next(mount for mount in services[RELAY]["volumes"]
                 if mount["target"] == RELAY_CONFIG_TARGET)["source"] = "/reference/config/other.yaml"

        def other_entrypoint(services):
            services[RELAY]["entrypoint"] = ["envoy", "--config-yaml", "{}"]

        def shared_volumes(services):
            services["application"]["volumes_from"] = ["upstreams"]

        for label, edit in (
            ("the host binds the relay sockets' parent", bind_relay_parent),
            ("the host can write its bundle", writable_bundle),
            ("the relay reads another config", other_command),
            ("the relay config comes from elsewhere", other_config),
            ("the relay starts another way", other_entrypoint),
            ("the host takes another service's mounts", shared_volumes),
        ):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_mounts(change(edit), COMPOSITIONS["breg"])

    def test_the_checks_refuse_overlays_compose_renders(self):
        # Each overlay is merged after the breg composition and rendered by
        # Compose, so the check sees what Compose would run.
        overlays = (
            ("the relay's mode is reset onto Compose's default network", self.assert_namespace, """
services:
  function-relay:
    network_mode: !reset null
    networks: !reset null
"""),
            ("the relay joins a network of its own", self.assert_namespace, """
services:
  function-relay:
    network_mode: !reset null
    networks: [solo]
networks:
  solo: {}
"""),
            ("the host mounts the relay sockets' parent", self.assert_mounts, """
services:
  application:
    volumes:
      - ${REFERENCE_CONFIG}:/mnt:ro
"""),
        )
        composition = COMPOSITIONS["breg"]
        with tempfile.TemporaryDirectory() as scratch:
            for index, (label, check, text) in enumerate(overlays):
                overlay = Path(scratch) / f"overlay-{index}.yaml"
                overlay.write_text(text)
                services = self.render((*composition.files, overlay))
                with self.subTest(label), self.assertRaises(AssertionError):
                    check(services, composition)

    def test_the_order_check_refuses_a_runner_that_merges_differently(self):
        script = (RECIPE / "tests" / "run-reference.sh").read_text()
        local = 'if ! "$candidate"; then compose_files+=("$recipe/compose.local.yaml"); fi'
        casework = 'if [[ "$profile" == casework ]]; then compose_files+=("$recipe/casework/compose.yaml"); fi'
        self.assertIn(local + "\n" + casework, script)
        for label, changed in (
            ("the overlays swap places", script.replace(local + "\n" + casework, casework + "\n" + local)),
            ("the list runs a command", script.replace(local, local + "\nprofile=$(printf breg)")),
            ("the list runs a program", script.replace(local, local + "\nenv >/dev/null")),
        ):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_runner_order(COMPOSITIONS["casework"], changed)


class FunctionRelayConfig(unittest.TestCase):
    """Each relay config the compositions mount holds static resources only."""

    @classmethod
    def setUpClass(cls):
        missing = None
        if not NODE:
            missing = "Node.js is needed to read the relay configs"
        elif not YAML_MODULE.is_file():
            missing = "The yaml package is needed to read the relay configs: set REFERENCE_YAML_MODULE"
        if missing and REQUIRED:
            raise AssertionError(missing + ", and REFERENCE_COMPOSE_REQUIRED is set")
        if missing:
            raise unittest.SkipTest(missing)
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.scratch = Path(scratch.name)
        # A runner's local and candidate compositions mount the same generated files.
        generated = {}
        sources = {}
        for name, composition in COMPOSITIONS.items():
            fixture = composition.fixture
            if any(path.startswith("/reference/config/") for path in (composition.relay_config, composition.upstreams_config)) and fixture not in generated:
                generated[fixture] = cls.generate(*fixture)

            def source(path):
                if path.startswith("/reference/config/"):
                    return generated[fixture] / path.removeprefix("/reference/config/")
                return Path(path)
            sources[name, "relay"] = source(composition.relay_config)
            sources[name, "upstreams"] = source(composition.upstreams_config)
            if composition.machine_clients:
                sources[name, "backend"] = source(GENERATED_BACKEND)
        parsed = dict(zip(sources, parse_yaml(sources.values()), strict=True))
        cls.relays = {name: parsed[name, "relay"] for name in COMPOSITIONS}
        cls.products = {name: (parsed[name, "upstreams"], parsed.get((name, "backend")))
                        for name in COMPOSITIONS}

    @classmethod
    def generate(cls, runner, profile, claim):
        """Write a runner's relay config as it does, from the inputs its input test stages."""
        root = cls.scratch / f"{runner}-{profile}{'-claim' if claim else ''}"
        for folder in STAGED if runner == "run-reference.sh" else ("trust",):
            (root / folder).mkdir(parents=True, exist_ok=True)
        (root / "trust" / "postgres-ca.pem").write_text("synthetic CA\n")
        script, args = relay_generator(runner, profile, claim, root)
        generated = subprocess.run([NODE, RECIPE / script, *map(str, args)], capture_output=True, text=True, check=False)
        if generated.returncode:
            raise AssertionError(generated.stderr)
        return root

    def assert_relay_keys(self, config):
        self.assertIsInstance(config, dict)
        self.assertEqual(sorted(config), RELAY_CONFIG_KEYS)

    def test_each_runner_writes_its_relay_config_with_the_checked_generator(self):
        for name, composition in COMPOSITIONS.items():
            if composition.relay_config == BASE_RELAY:
                continue
            with self.subTest(composition=name):
                script = (RECIPE / "tests" / composition.runner[0]).read_text()
                generator, _ = relay_generator(*composition.fixture, self.scratch)
                self.assertIn(f'"$recipe/{generator}"', script)

    def test_each_mounted_relay_config_holds_only_static_resources(self):
        for name, config in self.relays.items():
            with self.subTest(composition=name):
                self.assert_relay_keys(config)
        # So do the products' relay and the machine clients' relay, where a composition runs one.
        for name, (upstreams, backend) in self.products.items():
            with self.subTest(composition=name, relay="upstreams"):
                self.assert_relay_keys(upstreams)
            if backend is not None:
                with self.subTest(composition=name, relay=BACKEND_RELAY):
                    self.assert_relay_keys(backend)

    def assert_function_relay(self, config, inbound, outbound):
        """The host's outbound relay is exact, and each inbound socket reaches only its own port.

        functionHostRoutes reads every address the host's namespace can reach.
        relaySocketRoutes reads every other address, each a socket file in the
        relay directory, and each must forward exactly as pinned.
        """
        resources = config["static_resources"]
        results = run_helper({"host": ["functionHostRoutes", resources],
                              "sockets": ["relaySocketRoutes", resources]})
        self.assertEqual(results["host"], {"routes": outbound})
        self.assertIn("routes", results["sockets"], results["sockets"])
        self.assertEqual(sorted(results["sockets"]["routes"]), sorted(inbound))

    def test_each_function_relay_reaches_only_the_door_and_its_own_ports(self):
        self.assertEqual(set(INBOUND), set(COMPOSITIONS))
        for name, config in self.relays.items():
            with self.subTest(composition=name):
                self.assert_function_relay(config, INBOUND[name], OUTBOUND_DOOR if "application" in COMPOSITIONS[name].members else [])

    def test_the_function_relay_check_refuses_another_socket(self):
        def bind(socket, cluster_name):
            def edit(resources):
                resources["listeners"].append({"name": "also_inbound", "address": pipe(socket),
                                               "filter_chains": [{"filters": [tcp("also", cluster_name)]}]})
            return edit

        def retarget(socket, port):
            def edit(resources):
                listener = next(item for item in resources["listeners"]
                                if item["address"].get("pipe", {}).get("path") == socket)
                name = listener["filter_chains"][0]["filters"][0]["typed_config"]["cluster"]
                target = next(item for item in resources["clusters"] if item["name"] == name)
                target["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"] = loopback(port)
            return edit

        for label, name, edit in (
            ("a listener binds the gateway's BReg socket", "breg",
             bind(GATEWAY_REGISTRY, "pages")),
            ("a listener binds BReg's products socket", "casework", bind("/run/relay/registry.sock", "functions")),
            ("a listener binds another relay socket", "reviewed-notice", bind("/run/relay/other.sock", "pages")),
            ("a listener binds the function host's products socket through a dot", "casework candidate",
             bind("/run/relay/./function-registry.sock", "pages")),
            ("a listener binds BReg's products socket through a double slash", "breg candidate",
             bind("/run/relay//registry.sock", "pages")),
            ("the admin pages reach the host's pages in place of the desk", "reviewed-source",
             retarget("/run/relay/admin-pages.sock", 8200)),
            ("the page socket reaches the function port", "coordinator", retarget("/run/relay/pages.sock", 8300)),
        ):
            config = copy.deepcopy(self.relays[name])
            edit(config["static_resources"])
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_function_relay(config, INBOUND[name], OUTBOUND_DOOR if "application" in COMPOSITIONS[name].members else [])

    def assert_products_routes(self, upstreams, backend, machine_clients):
        """The products' side of each relay socket reaches exactly its one product.

        The gateway's BReg socket reaches only BReg. Each machine client
        socket the machine clients' relay reaches leads only to that client's
        declared product.
        """
        resources = upstreams["static_resources"]
        jobs = {GATEWAY_REGISTRY: [resources, GATEWAY_REGISTRY]}
        if backend is not None:
            jobs["machine clients"] = [backend["static_resources"], None]
        jobs.update({socket: [resources, socket] for socket, _ in machine_clients})
        results = relay_routes(jobs)
        self.assertEqual(results[GATEWAY_REGISTRY], {"routes": GATEWAY_REGISTRY_ROUTES})
        if backend is None:
            self.assertEqual(machine_clients, ())
            return
        self.assertIn("routes", results["machine clients"], results["machine clients"])
        reached = {target for _, _, target in results["machine clients"]["routes"]}
        self.assertEqual(reached, {f"pipe:{socket}" for socket, _ in machine_clients})
        for socket, target in machine_clients:
            self.assertEqual(results[socket], {"routes": [[f"pipe:{socket}", target]]}, socket)

    def test_each_relay_socket_reaches_only_its_product_on_the_products_side(self):
        for name, composition in COMPOSITIONS.items():
            with self.subTest(composition=name):
                self.assert_products_routes(*self.products[name], composition.machine_clients)

    def test_the_products_route_check_refuses_a_second_destination(self):
        def endpoint(port):
            return {"endpoint": {"address": loopback(port)}}

        def cluster_behind(config, socket):
            resources = config["static_resources"]
            listener = next(item for item in resources["listeners"]
                            if item["address"].get("pipe", {}).get("path") == socket)
            name = listener["filter_chains"][0]["filters"][0]["typed_config"]["cluster"]
            return next(item for item in resources["clusters"] if item["name"] == name)

        def change(name, edit):
            upstreams, backend = copy.deepcopy(self.products[name])
            edit(upstreams, backend)
            return upstreams, backend

        def casework_behind_function_host(upstreams, backend):
            cluster_behind(upstreams, GATEWAY_REGISTRY)["load_assignment"]["endpoints"][0]["lb_endpoints"].append(
                endpoint(8500))

        def second_listener_on_function_host(upstreams, backend):
            resources = upstreams["static_resources"]
            resources["listeners"].append({"name": "also_from_function_host",
                                           "address": {"pipe": {"path": GATEWAY_REGISTRY, "mode": 384}},
                                           "filter_chains": [{"filters": [tcp("also", "casework_private")]}]})
            resources["clusters"].append(cluster("casework_private", loopback(8500)))

        def second_listener_through_a_dot(upstreams, backend):
            resources = upstreams["static_resources"]
            resources["listeners"].append({"name": "also_from_function_host",
                                           "address": {"pipe": {"path": "/run/products-relay/./registry.sock",
                                                                "mode": 384}},
                                           "filter_chains": [{"filters": [tcp("also", "casework_private")]}]})
            resources["clusters"].append(cluster("casework_private", loopback(8500)))

        def logged_to_casework(upstreams, backend):
            resources = upstreams["static_resources"]
            listener = next(item for item in resources["listeners"]
                            if item["address"].get("pipe", {}).get("path") == GATEWAY_REGISTRY)
            listener["filter_chains"][0]["filters"][0]["typed_config"]["access_log"] = [
                grpc_access_log("casework_logs")]
            resources["clusters"].append(cluster("casework_logs", loopback(8500)))

        def backend_logged_to_registry(upstreams, backend):
            resources = backend["static_resources"]
            resources["listeners"][0]["access_log"] = [grpc_access_log("registry_logs")]
            resources["clusters"].append(cluster("registry_logs", loopback(8100)))

        def registry_behind_seeding_client(upstreams, backend):
            cluster_behind(upstreams, SEEDING_CLIENT[0][0])["load_assignment"]["endpoints"].append(
                {"lb_endpoints": [endpoint(8100)]})

        def coordinator_behind_intake_registry(upstreams, backend):
            cluster_behind(upstreams, INTAKE_CLIENT[0][0])["load_assignment"]["endpoints"][0]["lb_endpoints"].append(
                endpoint(8108))

        def undeclared_machine_socket(upstreams, backend):
            resources = backend["static_resources"]
            resources["listeners"].append({"name": "to_function_host_socket", "address": loopback(8101),
                                           "filter_chains": [{"filters": [tcp("extra", "extra")]}]})
            resources["clusters"].append(cluster("extra", pipe(GATEWAY_REGISTRY)))

        for label, name, edit in (
            ("Casework behind the function host's socket", "casework", casework_behind_function_host),
            ("a second listener on the function host's socket", "breg", second_listener_on_function_host),
            ("a second listener on the function host's socket through a dot", "breg",
             second_listener_through_a_dot),
            ("the function host's socket logs to Casework over gRPC", "breg", logged_to_casework),
            ("the machine clients' relay logs to BReg over gRPC", "casework", backend_logged_to_registry),
            ("BReg behind the seeding client's socket", "casework", registry_behind_seeding_client),
            ("Coordinator behind the intake backend's BReg socket", "reviewed-notice",
             coordinator_behind_intake_registry),
            ("a machine client reaches an undeclared socket", "casework", undeclared_machine_socket),
        ):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_products_routes(*change(name, edit), COMPOSITIONS[name].machine_clients)

    def test_the_key_check_refuses_resources_beyond_the_static_ones(self):
        fixtures = {
            "dynamic listeners": """
static_resources: {listeners: [], clusters: []}
dynamic_resources:
  lds_config: {path_config_source: {path: /run/relay/listeners.yaml}}
""",
            "an admin listener": """
static_resources: {listeners: [], clusters: []}
admin:
  address: {socket_address: {address: 127.0.0.1, port_value: 9901}}
""",
            "flow style dynamic clusters": "{static_resources: {}, dynamic_resources: {cds_config: {}}}\n",
        }
        paths = []
        for index, text in enumerate(fixtures.values()):
            paths.append(self.scratch / f"fixture-{index}.yaml")
            paths[-1].write_text(text)
        for label, config in zip(fixtures, parse_yaml(paths), strict=True):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.assert_relay_keys(config)


def tcp(name, cluster):
    return {"name": "envoy.filters.network.tcp_proxy", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
        "stat_prefix": name, "cluster": cluster}}


ROUTER = {"name": "envoy.filters.http.router", "typed_config": {
    "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}


def http_manager(name, cluster, http_filters=(ROUTER,)):
    """An HTTP connection manager that routes every request to one cluster."""
    return {"name": "envoy.filters.network.http_connection_manager", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3"
                 ".HttpConnectionManager",
        "stat_prefix": name, "http_filters": list(http_filters),
        "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"],
                                            "routes": [{"match": {"prefix": "/"}, "route": {"cluster": cluster}}]}]}}}


def grpc_access_log(cluster_name):
    """An access log that sends each entry to a cluster over gRPC."""
    return {"name": "envoy.access_loggers.http_grpc", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig",
        "common_config": {"log_name": "relay", "transport_api_version": "V3",
                          "grpc_service": {"envoy_grpc": {"cluster_name": cluster_name}}}}}


def loopback(port):
    return {"socket_address": {"address": "127.0.0.1", "port_value": port}}


def pipe(path):
    return {"pipe": {"path": path}}


def cluster(name, *addresses, **extra):
    return {"name": name, "type": "STATIC", "connect_timeout": "2s", "load_assignment": {
        "cluster_name": name,
        "endpoints": [{"lb_endpoints": [{"endpoint": {"address": address}} for address in addresses]}]}, **extra}


ALLOWED_ROUTES = [["127.0.0.1:8100", "pipe:/run/relay/function-registry.sock"]]
CASEWORK_SOCKET = pipe("/run/products-relay/backend-casework.sock")
# A relay with the host's one route out and one inbound socket.
GOOD_RELAY = {
    "listeners": [
        {"name": "from_pages", "address": {"pipe": {"path": "/run/relay/pages.sock", "mode": 384}},
         "filter_chains": [{"filters": [tcp("from_pages", "pages")]}]},
        {"name": "to_registry", "address": loopback(8100),
         "filter_chains": [{"filters": [tcp("to_registry", "registry_socket")]}]},
    ],
    "clusters": [cluster("pages", loopback(8200)),
                 cluster("registry_socket", pipe("/run/relay/function-registry.sock"))],
}
# A cluster the negative relays route to beside the host's one route out.
CASEWORK_CLUSTER = cluster("casework", CASEWORK_SOCKET)

# The products' side: the function host's socket reaches BReg and the seeding
# client's socket reaches Casework.
GOOD_PRODUCTS = {
    "listeners": [
        {"name": "from_function_host", "address": {"pipe": {"path": GATEWAY_REGISTRY, "mode": 384}},
         "filter_chains": [{"filters": [tcp("from_function_host", "registry")]}]},
        {"name": "from_backend_casework", "address": {"pipe": {"path": SEEDING_CLIENT[0][0], "mode": 384}},
         "filter_chains": [{"filters": [tcp("from_backend_casework", "casework")]}]},
    ],
    "clusters": [cluster("registry", loopback(8100)), cluster("casework", loopback(8500))],
}


class FunctionHostRouteHelper(unittest.TestCase):
    """function-host-routes.mjs reads every chain, filter, route and endpoint."""

    @classmethod
    def setUpClass(cls):
        if not NODE:
            if REQUIRED:
                raise AssertionError("Node.js is needed to check the relay routes, and REFERENCE_COMPOSE_REQUIRED is set")
            raise unittest.SkipTest("Node.js is needed to check the relay routes")

    @staticmethod
    def routes(configs):
        program = """
import { pathToFileURL } from 'node:url'
const { functionHostRoutes } = await import(pathToFileURL(process.argv[1]))
let input = ''
for await (const chunk of process.stdin) input += chunk
const results = {}
for (const [name, config] of Object.entries(JSON.parse(input))) {
  try {
    results[name] = { routes: functionHostRoutes(config) }
  } catch (error) {
    results[name] = { error: error.message }
  }
}
console.log(JSON.stringify(results))
"""
        result = subprocess.run([NODE, "--input-type=module", "-e", program,
                                 str(RECIPE / "tests" / "function-host-routes.mjs")],
                                input=json.dumps(configs), capture_output=True, text=True, check=False)
        if result.returncode:
            raise AssertionError(result.stderr)
        return json.loads(result.stdout)

    def test_the_good_relay_has_only_the_allowed_route(self):
        self.assertEqual(self.routes({"good": GOOD_RELAY}), {"good": {"routes": ALLOWED_ROUTES}})

    def test_every_route_and_endpoint_counts(self):
        def change(edit):
            relay = copy.deepcopy(GOOD_RELAY)
            edit(relay, relay["listeners"][1])
            # A relay that names the casework cluster defines it, so each change is read for where it
            # sends rather than refused for a missing cluster.
            if '"casework"' in json.dumps(relay["listeners"]):
                relay["clusters"].append(copy.deepcopy(CASEWORK_CLUSTER))
            return relay

        def second_chain(relay, listener):
            listener["filter_chains"].append({"filter_chain_match": {"destination_port": 8100},
                                              "filters": [tcp("to_casework", "casework")]})

        def default_chain(relay, listener):
            listener["default_filter_chain"] = {"filters": [tcp("to_casework", "casework")]}

        def second_filter(relay, listener):
            listener["filter_chains"][0]["filters"].append(tcp("to_casework", "casework"))

        def second_endpoint(relay, listener):
            relay["clusters"][1]["load_assignment"]["endpoints"][0]["lb_endpoints"].append(
                {"endpoint": {"address": CASEWORK_SOCKET}})

        def second_locality(relay, listener):
            relay["clusters"][1]["load_assignment"]["endpoints"].append(
                {"lb_endpoints": [{"endpoint": {"address": CASEWORK_SOCKET}}]})

        def weighted(relay, listener):
            proxy = listener["filter_chains"][0]["filters"][0]["typed_config"]
            del proxy["cluster"]
            proxy["weighted_clusters"] = {"clusters": [{"name": "registry_socket", "weight": 1},
                                                       {"name": "casework", "weight": 1}]}

        def http_routes(relay, listener):
            routes = [{"match": {"prefix": "/a"}, "route": {"cluster": "registry_socket"}},
                      {"match": {"prefix": "/"}, "route": {"cluster": "casework"}}]
            listener["filter_chains"][0]["filters"] = [{
                "name": "envoy.filters.network.http_connection_manager", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3"
                             ".HttpConnectionManager",
                    "stat_prefix": "to_registry",
                    "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": routes}]}}}]

        def additional_address(relay, listener):
            relay["listeners"][0]["additional_addresses"] = [{"address": loopback(8500)}]

        def original_destination(relay, listener):
            del relay["clusters"][1]["load_assignment"]
            relay["clusters"][1]["type"] = "ORIGINAL_DST"

        def unknown_filter(relay, listener):
            listener["filter_chains"][0]["filters"][0]["name"] = "envoy.filters.network.redis_proxy"
            listener["filter_chains"][0]["filters"][0]["typed_config"]["@type"] = \
                "type.googleapis.com/envoy.extensions.filters.network.redis_proxy.v3.RedisProxy"

        # Envoy picks a filter by its type, so a filter named as the TCP proxy runs as its type.
        def authorizer_named_tcp_proxy(relay, listener):
            listener["filter_chains"][0]["filters"][0]["typed_config"] = {
                "@type": "type.googleapis.com/envoy.extensions.filters.network.ext_authz.v3.ExtAuthz",
                "stat_prefix": "to_registry", "cluster": "registry_socket",
                "grpc_service": {"envoy_grpc": {"cluster_name": "casework"}}}

        def header_route(relay, listener):
            http_routes(relay, listener)
            route_config = listener["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]
            route_config["virtual_hosts"][0]["routes"] = [{"match": {"prefix": "/"},
                                                            "route": {"cluster_header": "x-target"}}]

        def missing_cluster(relay, listener):
            listener["filter_chains"][0]["filters"][0]["typed_config"]["cluster"] = "nowhere"

        # A pipe the host's namespace can reach: an abstract socket belongs to the network
        # namespace the host shares, and a path outside the relay directory is not the relay's.
        def pipe_listener(path):
            def edit(relay, listener):
                relay["listeners"].append({"name": "to_casework", "address": pipe(path),
                                           "filter_chains": [{"filters": [tcp("to_casework", "casework")]}]})
            return edit

        def endpoint_additional_address(relay, listener):
            endpoint = relay["clusters"][1]["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
            endpoint["additional_addresses"] = [{"address": CASEWORK_SOCKET}]

        def extension_cluster(relay, listener):
            del relay["clusters"][1]["type"]
            relay["clusters"][1]["cluster_type"] = {"name": "envoy.clusters.dynamic_forward_proxy", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig"}}

        def http_manager(relay, listener, route, http_filters):
            listener["filter_chains"][0]["filters"] = [{
                "name": "envoy.filters.network.http_connection_manager", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3"
                             ".HttpConnectionManager",
                    "stat_prefix": "to_registry", "http_filters": http_filters,
                    "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"],
                                                        "routes": [{"match": {"prefix": "/"}, "route": route}]}]}}}]

        router = {"name": "envoy.filters.http.router", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}

        def mirrored(relay, listener):
            http_manager(relay, listener, {"cluster": "registry_socket",
                                           "request_mirror_policies": [{"cluster": "casework"}]}, [router])

        def authorized_by_casework(relay, listener):
            ext_authz = {"name": "envoy.filters.http.ext_authz", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                "grpc_service": {"envoy_grpc": {"cluster_name": "casework"}}}}
            http_manager(relay, listener, {"cluster": "registry_socket"}, [ext_authz, router])

        # The function relay forwards connections only. An HTTP connection manager anywhere in it
        # adds behaviour the host's one route does not need.
        def http_to_registry(relay, listener):
            http_manager(relay, listener, {"cluster": "registry_socket"}, [router])

        def http_from_pages(relay, listener):
            http_manager(relay, relay["listeners"][0], {"cluster": "pages"}, [router])

        # Every cluster the relay defines is one a route reaches, so a sender the route walk does
        # not read, such as an access log sink, has no cluster of its own to send to.
        def logged_to_casework(relay, listener):
            listener["filter_chains"][0]["filters"][0]["typed_config"]["access_log"] = [grpc_access_log("casework")]

        def listener_logged_to_casework(relay, listener):
            listener["access_log"] = [grpc_access_log("casework")]

        bad = {label: change(edit) for label, edit in (
            ("a second filter chain", second_chain),
            ("a default filter chain", default_chain),
            ("a second filter", second_filter),
            ("a second endpoint", second_endpoint),
            ("a second locality", second_locality),
            ("weighted clusters", weighted),
            ("HTTP routes", http_routes),
            ("an additional loopback address", additional_address),
            ("an original destination cluster", original_destination),
            ("an unknown filter", unknown_filter),
            ("an authorization filter named as the TCP proxy", authorizer_named_tcp_proxy),
            ("a route chosen by header", header_route),
            ("a missing cluster", missing_cluster),
            ("an abstract socket", pipe_listener("@casework")),
            ("an abstract socket named with a null byte", pipe_listener("\0casework")),
            ("a pipe outside the relay directory", pipe_listener("/tmp/casework.sock")),
            ("a pipe that climbs out of the relay directory", pipe_listener("/run/relay/../casework.sock")),
            ("an endpoint's additional address", endpoint_additional_address),
            ("an extension cluster type", extension_cluster),
            ("a mirrored HTTP route", mirrored),
            ("an HTTP filter beside the router", authorized_by_casework),
            ("an HTTP connection manager on the host's route", http_to_registry),
            ("an HTTP connection manager on an inbound socket", http_from_pages),
            ("a TCP proxy that logs to Casework over gRPC", logged_to_casework),
            ("a listener that logs to Casework over gRPC", listener_logged_to_casework),
        )}
        for label, result in self.routes(bad).items():
            with self.subTest(label):
                self.assertNotEqual(result, {"routes": ALLOWED_ROUTES})

    def test_socket_routes_read_every_listener_on_the_socket(self):
        sockets = {"function host": GATEWAY_REGISTRY, "seeding client": SEEDING_CLIENT[0][0]}
        expected = {"function host": GATEWAY_REGISTRY_ROUTES,
                    "seeding client": [[f"pipe:{SEEDING_CLIENT[0][0]}", SEEDING_CLIENT[0][1]]]}
        good = relay_routes({label: [GOOD_PRODUCTS, socket] for label, socket in sockets.items()})
        self.assertEqual(good, {label: {"routes": routes} for label, routes in expected.items()})
        # The same route through an HTTP connection manager and its router.
        http = copy.deepcopy(GOOD_PRODUCTS)
        http["listeners"][0]["filter_chains"][0]["filters"] = [http_manager("from_function_host", "registry")]
        self.assertEqual(relay_routes({"http": [http, GATEWAY_REGISTRY]}),
                         {"http": {"routes": GATEWAY_REGISTRY_ROUTES}})

        def second_endpoint(index, port):
            def edit(relay):
                relay["clusters"][index]["load_assignment"]["endpoints"][0]["lb_endpoints"].append(
                    {"endpoint": {"address": loopback(port)}})
            return edit

        def default_chain(relay):
            relay["listeners"][0]["default_filter_chain"] = {"filters": [tcp("other", "casework")]}

        def second_listener(relay):
            relay["listeners"].append({"name": "also", "address": {"pipe": {"path": GATEWAY_REGISTRY, "mode": 384}},
                                       "filter_chains": [{"filters": [tcp("also", "casework")]}]})

        def additional_address(relay):
            relay["listeners"][1]["additional_addresses"] = [{"address": pipe(GATEWAY_REGISTRY)}]

        # Envoy binds the path as the kernel resolves it, so each spelling of the socket counts.
        def second_listener_spelled(path):
            def edit(relay):
                relay["listeners"].append({"name": "also", "address": {"pipe": {"path": path, "mode": 384}},
                                           "filter_chains": [{"filters": [tcp("also", "casework")]}]})
            return edit

        # Envoy picks each filter by its type, not its name.
        def http_filter_named_router(relay):
            ext_authz = {"name": "envoy.filters.http.router", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                "grpc_service": {"envoy_grpc": {"cluster_name": "casework"}}}}
            relay["listeners"][0]["filter_chains"][0]["filters"] = [
                http_manager("from_function_host", "registry", http_filters=[ext_authz, ROUTER])]

        def manager_named_otherwise_typed(relay):
            manager = http_manager("from_function_host", "registry")
            manager["typed_config"]["@type"] = "type.googleapis.com/envoy.extensions.filters.network.redis_proxy.v3" \
                                               ".RedisProxy"
            relay["listeners"][0]["filter_chains"][0]["filters"] = [manager]

        def router_named_otherwise_typed(relay):
            router = copy.deepcopy(ROUTER)
            router["typed_config"]["@type"] = "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua"
            relay["listeners"][0]["filter_chains"][0]["filters"] = [
                http_manager("from_function_host", "registry", http_filters=[router])]

        # The function relay refuses HTTP outright, so the products' side holds the HTTP route checks.
        def http_route(route):
            def edit(relay):
                manager = http_manager("from_function_host", "registry")
                manager["typed_config"]["route_config"]["virtual_hosts"][0]["routes"].insert(
                    0, {"match": {"prefix": "/a"}, "route": route})
                relay["listeners"][0]["filter_chains"][0]["filters"] = [manager]
            return edit

        # Virtual hosts served over VHDS add routes the static configuration does not list.
        def discovered_virtual_hosts(relay):
            manager = http_manager("from_function_host", "registry")
            manager["typed_config"]["route_config"]["vhds"] = {"config_source": {"ads": {}}}
            relay["listeners"][0]["filter_chains"][0]["filters"] = [manager]

        # Every cluster the relay defines is one a route reaches. Each of these senders names a
        # cluster of its own that the route walk does not read.
        def unrouted(name, edit):
            def change(relay):
                manager = http_manager("from_function_host", "registry")
                edit(manager["typed_config"])
                relay["listeners"][0]["filter_chains"][0]["filters"] = [manager]
                relay["clusters"].append(cluster(name, loopback(8500)))
            return change

        def traced(config):
            config["tracing"] = {"provider": {"name": "envoy.tracers.zipkin", "typed_config": {
                "@type": "type.googleapis.com/envoy.config.trace.v3.ZipkinConfig",
                "collector_cluster": "traces", "collector_endpoint": "/api/v2/spans",
                "collector_endpoint_version": "HTTP_JSON"}}}

        def host_mirrored(config):
            config["route_config"]["virtual_hosts"][0]["request_mirror_policies"] = [{"cluster": "mirror"}]

        def upgrade_authorized(config):
            config["upgrade_configs"] = [{"upgrade_type": "websocket", "filters": [
                {"name": "envoy.filters.http.ext_authz", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                    "grpc_service": {"envoy_grpc": {"cluster_name": "authz"}}}}, ROUTER]}]

        def http_logged(config):
            config["access_log"] = [grpc_access_log("logs")]

        def tcp_logged(relay):
            relay["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["access_log"] = [
                grpc_access_log("logs")]
            relay["clusters"].append(cluster("logs", loopback(8500)))

        jobs, allowed = {}, {}
        for label, socket, edit in (
            ("Casework behind the function host's socket", "function host", second_endpoint(0, 8500)),
            ("BReg behind the seeding client's socket", "seeding client", second_endpoint(1, 8100)),
            ("a default chain on the function host's socket", "function host", default_chain),
            ("a second listener on the function host's socket", "function host", second_listener),
            ("the function host's socket as another listener's address", "function host", additional_address),
            ("a second listener on the function host's socket through a dot", "function host",
             second_listener_spelled("/run/products-relay/./registry.sock")),
            ("a second listener on the function host's socket through a double slash", "function host",
             second_listener_spelled("/run/products-relay//registry.sock")),
            ("an authorization filter named as the router", "function host", http_filter_named_router),
            ("a filter named as the HTTP connection manager", "function host", manager_named_otherwise_typed),
            ("an HTTP filter named as the router", "function host", router_named_otherwise_typed),
            ("virtual hosts discovered over VHDS", "function host", discovered_virtual_hosts),
            ("an HTTP route to Casework", "function host", http_route({"cluster": "casework"})),
            ("an HTTP route weighted onto Casework", "function host", http_route({"weighted_clusters": {
                "clusters": [{"name": "registry", "weight": 1}, {"name": "casework", "weight": 1}]}})),
            ("an HTTP route mirrored to Casework", "function host", http_route({
                "cluster": "registry", "request_mirror_policies": [{"cluster": "casework"}]})),
            ("an HTTP route chosen by header", "function host", http_route({"cluster_header": "x-target"})),
            ("a tracing provider with its own cluster", "function host", unrouted("traces", traced)),
            ("a virtual host mirrored to its own cluster", "function host", unrouted("mirror", host_mirrored)),
            ("an upgrade authorized by its own cluster", "function host", unrouted("authz", upgrade_authorized)),
            ("an HTTP access log with its own cluster", "function host", unrouted("logs", http_logged)),
            ("a TCP access log with its own cluster", "function host", tcp_logged),
        ):
            relay = copy.deepcopy(GOOD_PRODUCTS)
            edit(relay)
            jobs[label] = [relay, sockets[socket]]
            allowed[label] = {"routes": expected[socket]}
        for label, result in relay_routes(jobs).items():
            with self.subTest(label):
                self.assertNotEqual(result, allowed[label])


# Session's check listeners: the cookie, machine, pass and review doors' checks.
CHECK_LISTENERS = ("checkListener", "machineCheckListener", "passCheckListener", "reviewCheckListener")
# The directory of the gateway's internal doors, and the door the function host calls.
DOORS = "/run/registry/doors"
FUNCTIONS_DOOR = f"{DOORS}/functions/functions.sock"
REVIEW_DOOR_DIR = f"{DOORS}/review"
SESSION_TARGET = "/run/reference/session.yaml"
EDGE_TARGET = "/run/reference/edge.yaml"


def socket_addresses(value):
    """Every socket address anywhere in a relay config value, as host:port."""
    if isinstance(value, dict):
        if isinstance(value.get("socket_address"), dict):
            address = value["socket_address"]
            yield f"{address.get('address')}:{address.get('port_value')}"
        for item in value.values():
            yield from socket_addresses(item)
    elif isinstance(value, list):
        for item in value:
            yield from socket_addresses(item)


class FunctionHostDoors(unittest.TestCase):
    """The function host on the call pass, in each composition that serves functions.

    Session's check listeners bind loopback in the edge's namespace, where only the
    gateway reaches them. The function host has one way to products: the gateway's
    internal door for functions, a socket only the edge's side and the function host's
    relay mount. It mounts no product socket and no route of it leads anywhere else.
    """

    @classmethod
    def setUpClass(cls):
        missing = None
        if not DOCKER or subprocess.run([DOCKER, "compose", "version"], capture_output=True, check=False).returncode:
            missing = "Docker Compose is needed to render the reference"
        elif not NODE:
            missing = "Node.js is needed to read the relay configs"
        elif not YAML_MODULE.is_file():
            missing = "The yaml package is needed to read the relay configs: set REFERENCE_YAML_MODULE"
        if missing and REQUIRED:
            raise AssertionError(missing + ", and REFERENCE_COMPOSE_REQUIRED is set")
        if missing:
            raise unittest.SkipTest(missing)
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.scratch = Path(scratch.name)
        generated = {}
        cls.compositions = {}
        cls.review_compositions = {}
        for name, composition in COMPOSITIONS.items():
            review = composition.runner[0] == "run-reviewed-source.sh"
            if "application" not in composition.members and not review:
                continue
            services = FunctionHostNetwork.render(composition.files)
            fixture = composition.fixture

            def source(path, fixture=fixture):
                if not path.startswith("/reference/config/"):
                    return Path(path)
                if fixture not in generated:
                    generated[fixture] = FunctionRelayConfig.generate.__func__(cls, *fixture)
                return generated[fixture] / path.removeprefix("/reference/config/")

            def mounted(service, target):
                [found] = [mount[0] for mount in mounts(services[service]) if mount[1] == target]
                return source(found)

            # The BReg runner adds the generated Session mount in its timed
            # overlay, after the tracked files in compose_files.
            session_path = (source("/reference/config/session.yaml") if composition.claim
                            else mounted("session", SESSION_TARGET))
            paths = [session_path, mounted("edge", EDGE_TARGET),
                     source(composition.relay_config), source(composition.upstreams_config)]
            if composition.machine_clients:
                paths.append(source(GENERATED_BACKEND))
            session, edge, relay, *products = parse_yaml(paths)
            configurations = cls.review_compositions if review else cls.compositions
            configurations[name] = {"services": services, "session": session, "edge": edge, "relay": relay,
                                      "products": products}

    def test_each_door_mounts_only_its_own_socket_directory(self):
        for name, c in {**self.compositions, **self.review_compositions}.items():
            with self.subTest(composition=name):
                services = c["services"]
                for spec in services.values():
                    self.assertNotIn(DOORS, {mount[1] for mount in mounts(spec)})
                if name in self.review_compositions:
                    self.assertIn(("/reference/config/doors/review", f"{DOORS}/review", True),
                                  mounts(services["casework-relay"]))
                else:
                    self.assertIn(("/reference/config/doors/functions", f"{DOORS}/functions", True),
                                  mounts(services[RELAY]))

    def test_review_door_mount_is_private_to_casework_relay_and_gateway(self):
        for name, c in self.review_compositions.items():
            with self.subTest(composition=name):
                services = c["services"]
                self.assertEqual(services["casework"].get("network_mode"), "service:casework-relay")
                self.assertEqual(services["session"].get("network_mode"), "service:edge")
                self.assertEqual(services["gateway"].get("network_mode"), "service:edge")
                self.assertEqual(c["session"]["reviewCheckListener"], "127.0.0.1:8125")
                self.assert_edge_reaches_no_check(c["session"], c["edge"])
                self.assertEqual(c["session"]["gateway"]["internalDoors"], {"review": f"unix:{REVIEW_DOOR_DIR}/review.sock"})
                [source] = [mount[0] for mount in mounts(services["gateway"]) if mount[1] == REVIEW_DOOR_DIR]
                self.assertIn((source, REVIEW_DOOR_DIR, True), mounts(services["casework-relay"]))
                holders = {key for key, service in services.items()
                           if any(mount[0] == source for mount in mounts(service))}
                self.assertEqual(holders, {"casework-relay", "gateway"})
                self.assertEqual(FunctionHostRouteHelper.routes({"desk": c["relay"]["static_resources"]}),
                                 {"desk": {"routes": []}})

    def test_session_keeps_its_check_listeners_on_loopback_beside_the_gateway(self):
        for name, c in self.compositions.items():
            with self.subTest(composition=name):
                self.assertEqual(c["services"]["session"].get("network_mode"), "service:edge")
                session = c["session"]
                # The pass door's check is required once Session serves functions.
                self.assertIn("functions", session)
                listeners = {key: session[key] for key in CHECK_LISTENERS if key in session}
                self.assertIn("passCheckListener", listeners)
                for key, address in listeners.items():
                    self.assertRegex(address, r"^127\.0\.0\.1:[0-9]+$", key)
                self.assertEqual(len(set(listeners.values())), len(listeners))

    def assert_edge_reaches_no_check(self, session, edge):
        checks = {session[key] for key in CHECK_LISTENERS if key in session}
        self.assertTrue(checks)
        reached = set(socket_addresses(edge["static_resources"].get("clusters", [])))
        self.assertEqual(reached & checks, set())

    def test_no_relay_beside_the_gateway_reaches_a_check_listener(self):
        for name, c in self.compositions.items():
            with self.subTest(composition=name):
                self.assert_edge_reaches_no_check(c["session"], c["edge"])

    def test_the_check_listener_check_refuses_an_edge_cluster_to_one(self):
        c = next(iter(self.compositions.values()))
        for key in ("checkListener", "passCheckListener"):
            session = {**c["session"], "passCheckListener": "127.0.0.1:8124"}
            edge = copy.deepcopy(c["edge"])
            host, _, port = session[key].rpartition(":")
            edge["static_resources"]["clusters"].append(cluster("to_check", {"socket_address": {
                "address": host, "port_value": int(port)}}))
            with self.subTest(key), self.assertRaises(AssertionError):
                self.assert_edge_reaches_no_check(session, edge)

    def test_the_function_host_reaches_only_the_functions_door(self):
        results = FunctionHostRouteHelper.routes({name: c["relay"]["static_resources"]
                                                  for name, c in self.compositions.items()})
        for name, c in self.compositions.items():
            with self.subTest(composition=name):
                self.assertIn("routes", results[name], results[name])
                [[_, target]] = results[name]["routes"]
                self.assertEqual(target, f"pipe:{FUNCTIONS_DOOR}")
                door = c["session"]["gateway"]["internalDoors"]["functions"]
                if door != f"unix:{FUNCTIONS_DOOR}":
                    # The edge relays the socket to the gateway's own listener for the door.
                    edge = relay_routes({"door": [c["edge"]["static_resources"], FUNCTIONS_DOOR]})["door"]
                    self.assertEqual(edge, {"routes": [[f"pipe:{FUNCTIONS_DOOR}", door]]})

    def test_only_the_edge_side_and_the_function_relay_mount_the_doors(self):
        for name, c in self.compositions.items():
            with self.subTest(composition=name):
                services = c["services"]
                doors = [mount for mount in mounts(services[RELAY]) if mount[1] == f"{DOORS}/functions"]
                self.assertEqual(len(doors), 1, f"the function relay mounts {DOORS}/functions")
                [door] = doors
                self.assertTrue(door[2], "the function relay mounts the doors read-only")
                holders = {service for service, spec in services.items()
                           if any(mount[0] == door[0] for mount in mounts(spec))}
                edge_side = {"edge"} | {service for service, spec in services.items()
                                        if spec.get("network_mode") == "service:edge"}
                self.assertEqual(holders - edge_side, {RELAY})

    def test_the_function_relay_mounts_no_products_socket(self):
        for name, c in self.compositions.items():
            with self.subTest(composition=name):
                services = c["services"]
                relay_sources = {mount[0] for mount in mounts(services[RELAY])}
                # A composition without a backend relay has one configuration.
                for service, config in zip(("upstreams", BACKEND_RELAY), c["products"], strict=False):
                    for listener in config["static_resources"]["listeners"]:
                        socket = listener["address"].get("pipe", {}).get("path")
                        if socket is None:
                            continue
                        sources = {mount[0] for mount in mounts(services[service])
                                   if socket.startswith(mount[1].rstrip("/") + "/")}
                        self.assertTrue(sources, socket)
                        self.assertEqual(sources & relay_sources, set(), f"{service} {socket}")

    def test_session_sends_functions_to_the_function_host_and_routes_no_module_there(self):
        for name, c in self.compositions.items():
            with self.subTest(composition=name):
                session = c["session"]
                self.assertIn("functionHost", session["gateway"])
                prefixes = [entry["prefix"] for entry in session["functions"]["entries"].values()]
                self.assertIn("/api/functions/register-business", prefixes)
                for module in session["modules"]:
                    self.assertFalse(module["prefix"].startswith("/api/functions/"), module["id"])

    def test_the_claim_composition_checks_the_generated_edge_and_session(self):
        claim = self.compositions["breg claim"]
        self.assertIn(("/reference/config/claimant/edge.yaml", EDGE_TARGET, True), mounts(claim["services"]["edge"]))
        self.assertEqual(claim["session"]["functions"]["entries"]["claim-business"]["prefix"],
                         "/api/functions/claim-business")


if __name__ == "__main__":
    unittest.main()

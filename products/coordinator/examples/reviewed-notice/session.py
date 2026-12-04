#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Own the local services used by the reviewed-notice tutorial."""

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import secrets
import re
import shlex
import subprocess
import sys
import time
import uuid


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SCRIPTS = REPO / "products/coordinator/scripts"
STATE = "session.json"
REPORT_FIELDS = (
    "status", "cleanupStatus", "workflow", "runId", "coordinatorRestarts",
    "coordinatorApi", "caseworkApi", "mailpit", "staffHeaderFile", "coordinatorHeaderFile",
)
LOCK_UNAVAILABLE = "the reviewed-notice supervisor lock is unavailable. Supervisor status is unconfirmed."
START_LOCK_UNAVAILABLE = "the reviewed-notice session directory lock is unavailable. Cannot start the session."


def load_fixture():
    sys.path.insert(0, str(SCRIPTS))
    path = SCRIPTS / "test-real-services.py"
    spec = importlib.util.spec_from_file_location("coordinator_real_services", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_private(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600),
                   "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_state(session_dir):
    path = session_dir / STATE
    if not path.is_file():
        raise SystemExit(f"no reviewed-notice session at {session_dir}")
    return json.loads(path.read_text(encoding="utf-8"))


def session_report(state):
    return {field: state[field] for field in REPORT_FIELDS if field in state}


def invocation_id(state):
    value = state.get("invocationId")
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value):
        return value
    return None


def supervisor_lock(session_dir, invocation, *, create=False):
    flags = os.O_RDWR | os.O_NOFOLLOW
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    return os.fdopen(os.open(session_dir / ("supervisor-" + invocation + ".lock"), flags, 0o600), "r+b")


def take_lock(lock, *, unavailable=LOCK_UNAVAILABLE):
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    except OSError:
        raise SystemExit(unavailable) from None


def update_state(state_path, **updates):
    current = {"supervisorPid": os.getpid()}
    if state_path.exists():
        current.update(json.loads(state_path.read_text(encoding="utf-8")))
    current.update(updates)
    write_private(state_path, current)


def finish_cleanup(session_dir, state, failures):
    if failures:
        state.update(cleanupStatus="failed", cleanupError="; ".join(failures))
    else:
        state.update(cleanupStatus="complete")
        state.pop("cleanupError", None)
    write_private(session_dir / STATE, state)
    if not failures:
        done = session_dir / "control/stop.done"
        done.parent.mkdir(mode=0o700, exist_ok=True)
        done.touch(mode=0o600)


def cleanup_failed(session_dir, state, failures):
    finish_cleanup(session_dir, state, failures)
    raise SystemExit("reviewed-notice cleanup is incomplete; inspect its private session state")


def cleanup_outcome(state):
    if state.get("cleanupStatus") == "complete":
        return "Cleanup completed."
    if state.get("cleanupStatus") == "failed":
        return "Cleanup is incomplete."
    return "Cleanup is unconfirmed."


def launch_supervisor(args, session_dir):
    state_path = session_dir / STATE
    if state_path.exists():
        state = read_state(session_dir)
        if supervisor_running(session_dir, state):
            raise SystemExit(f"a reviewed-notice session already runs at {session_dir}")
        if state.get("cleanupStatus") == "complete":
            raise SystemExit(f"reviewed-notice cleanup completed at {session_dir}. Use a fresh --session-dir")
        raise SystemExit(f"{cleanup_outcome(state)} Inspect the private reviewed-notice session state.")
    if any(session_dir.iterdir()):
        raise SystemExit(f"the reviewed-notice session directory is not empty at {session_dir}. Use a fresh --session-dir")
    invocation = uuid.uuid4().hex
    command = [sys.executable, str(Path(__file__).resolve()), "_serve",
               "--session-dir", str(session_dir), "--bin-dir", str(args.bin_dir.resolve()),
               "--invocation", invocation]
    if args.released_clients:
        command.append("--released-clients")
    if args.messaging_image:
        command.extend(("--messaging-image", args.messaging_image))
    log_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with supervisor_lock(session_dir, invocation, create=True) as lock, \
            os.fdopen(os.open(session_dir / "supervisor.log", log_flags, 0o600), "wb") as log:
        if not take_lock(lock):
            raise SystemExit("cannot acquire the new reviewed-notice supervisor lock")
        write_private(state_path, {"status": "starting", "invocationId": invocation, "cleanupStatus": "pending"})
        child = subprocess.Popen([*command, "--lock-fd", str(lock.fileno())],
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True, pass_fds=(lock.fileno(),))
    return invocation, child


def start(args):
    session_dir = args.session_dir.resolve()
    if args.messaging_image and not re.fullmatch(r"ghcr\.io/registrystack/messaging@sha256:[0-9a-f]{64}", args.messaging_image):
        raise SystemExit("Messaging image must use its exact published GHCR digest")
    session_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Lock the directory itself through launch. Only the invocation lock follows the supervisor.
    try:
        start_lock = os.open(session_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise SystemExit(START_LOCK_UNAVAILABLE) from None
    try:
        if not take_lock(start_lock, unavailable=START_LOCK_UNAVAILABLE):
            raise SystemExit(f"a reviewed-notice start is already in progress at {session_dir}")
        invocation, child = launch_supervisor(args, session_dir)
    finally:
        os.close(start_lock)

    deadline = time.monotonic() + args.start_timeout
    while True:
        remaining = deadline - time.monotonic()
        exited = child.poll() is not None
        if remaining <= 0 and not exited:
            raise SystemExit(f"reviewed-notice session did not become ready within {args.start_timeout} seconds. "
                             "Cleanup is unconfirmed. Inspect its private session state.")
        try:
            state = read_state(session_dir)
        except (OSError, ValueError, SystemExit):
            raise SystemExit("reviewed-notice startup state is unavailable. Cleanup is unconfirmed.") from None
        if not isinstance(state, dict) or invocation_id(state) != invocation:
            raise SystemExit("could not confirm the reviewed-notice session invocation. Cleanup is unconfirmed.")
        # A failed startup is published before its supervisor finishes cleanup.
        if exited:
            raise SystemExit(f"reviewed-notice session failed. {cleanup_outcome(state)} Inspect its private session state.")
        if state.get("status") == "ready":
            print(json.dumps(session_report(state), indent=2))
            return
        time.sleep(min(0.2, remaining))


def supervisor_running(session_dir, state):
    invocation = invocation_id(state)
    if not invocation:
        raise SystemExit("the reviewed-notice supervisor identity is unconfirmed")
    try:
        with supervisor_lock(session_dir, invocation) as lock:
            return not take_lock(lock)
    except OSError:
        raise SystemExit(LOCK_UNAVAILABLE) from None


def status(args):
    session_dir = args.session_dir.resolve()
    state = read_state(session_dir)
    report = session_report(state)
    report["supervisorRunning"] = supervisor_running(session_dir, state)
    print(json.dumps(report, indent=2))


def signal_command(args, name):
    session_dir = args.session_dir.resolve()
    state = read_state(session_dir)
    invocation = invocation_id(state)
    if not invocation:
        if name == "stop":
            cleanup_failed(session_dir, state, ["missing or invalid invocation ownership"])
        raise SystemExit("the reviewed-notice supervisor identity is unconfirmed")
    try:
        lock = supervisor_lock(session_dir, invocation)
    except OSError:
        if name == "stop":
            raise SystemExit("reviewed-notice cleanup is incomplete; supervisor lock is unavailable") from None
        raise SystemExit(LOCK_UNAVAILABLE) from None
    with lock:
        signal_supervisor(session_dir, name, args, lock, invocation)


def signal_supervisor(session_dir, name, args, lock, invocation):
    def confirm_cleanup():
        latest = read_state(session_dir)
        if invocation_id(latest) != invocation:
            raise SystemExit("the reviewed-notice session invocation changed")
        if latest.get("cleanupStatus") != "complete":
            if latest.get("cleanupStatus") == "failed":
                raise SystemExit("reviewed-notice cleanup is incomplete; inspect its private session state")
            cleanup_failed(session_dir, latest, ["supervisor exited without confirming cleanup"])

    if take_lock(lock):
        if name == "stop":
            confirm_cleanup()
            return
        raise SystemExit("the reviewed-notice supervisor is not running")
    control = session_dir / "control"
    control.mkdir(mode=0o700, exist_ok=True)
    request = control / f"{name}.request"
    done = control / f"{name}.done"
    done.unlink(missing_ok=True)
    request.touch(mode=0o600)
    deadline = time.monotonic() + args.command_timeout
    while time.monotonic() < deadline:
        if done.exists():
            if name == "restart":
                status(args)
            if name == "stop":
                confirm_cleanup()
            return
        if take_lock(lock):
            if name == "stop":
                confirm_cleanup()
                return
            raise SystemExit("the reviewed-notice supervisor stopped before completing the command")
        time.sleep(0.2)
    if name == "stop":
        raise SystemExit("reviewed-notice cleanup is unconfirmed; inspect its private session state")
    raise SystemExit(f"the reviewed-notice supervisor did not complete {name} in time")


def messaging_image_tools(journey, image):
    """Run the released Linux Messaging pair beside native local products."""
    if not re.fullmatch(r"ghcr\.io/registrystack/messaging@sha256:[0-9a-f]{64}", image):
        raise ValueError("Messaging image must use its exact published GHCR digest")
    # rstack passes temporary package and identity-facts paths to messagingctl.
    scratch = journey.root / "tmp"
    scratch.mkdir(mode=0o700)
    journey.env["TMPDIR"] = str(scratch)
    journey.messaging_image = image
    journey.pin_docker()
    journey.docker("pull", "--platform", "linux/amd64", image)
    receipts = journey.root / ("containers-" + journey.invocation)
    command = [sys.executable, str(SCRIPTS / "test-real-services.py"), "--run-image-tool",
               str(receipts), journey.invocation, *journey.docker_launch_options(),
               *journey.messaging_image_options("messagingctl")]
    path = journey.bin / "messagingctl"
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\nexec " + shlex.join(command) + ' "$@"\n')
    path.chmod(0o700)


def serve(args):
    fixture = load_fixture()
    session_dir = args.session_dir.resolve()
    state_path = session_dir / STATE
    os.umask(0o077)
    current = read_state(session_dir)
    if invocation_id(current) != args.invocation:
        raise SystemExit("the reviewed-notice session invocation changed")
    current["supervisorPid"] = os.getpid()
    write_private(state_path, current)
    journey = None
    owned_created = False
    succeeded = False
    try:
        owned = session_dir / "owned"
        owned.mkdir(mode=0o700)
        owned_created = True
        journey_type = fixture.Journey
        if args.released_clients:
            from released_client import prepare_input, start_run

            class ClientJourney(fixture.Journey):
                def reviewed_notice_input(self, owner, application):
                    report = self.token_file("application-reader")
                    return prepare_input(self.urls["breg"], report["headerFile"], application)

                def start(self, owner, url, label, data, flow="deferred-appointment"):
                    token = self.token("coordinator-producer")
                    return start_run(url, token, flow, label, data)

            journey_type = ClientJourney
        binaries = ["rstack", "breg", "bregctl", "casework", "caseworkctl", "coordinator", "coordinatorctl"]
        if not args.messaging_image:
            binaries.extend(("messaging", "messagingctl"))
        journey = journey_type(owned, args.bin_dir.resolve(), 2,
            require_reviewed_notice_starter=not args.released_clients,
            required_binaries=binaries, use_dev_issuer=True, invocation=args.invocation)
        if args.messaging_image:
            messaging_image_tools(journey, args.messaging_image)
        coordinator_database, _, _ = journey.tls_database("coordinator-database", superuser=True)
        messaging_database, messaging_database_root, _ = journey.tls_database("messaging-database")
        journey.env["COORDINATOR_TEST_DATABASE_URL"] = coordinator_database
        journey.env["COORDINATOR_MESSAGING_TEST_DATABASE_URL"] = messaging_database
        os.environ["COORDINATOR_TEST_DATABASE_URL"] = coordinator_database
        os.environ["COORDINATOR_MESSAGING_TEST_DATABASE_URL"] = messaging_database

        owner = fixture.write_breg(journey.root / "breg", journey.urls)
        journey.ctl("bregctl", "check", owner)
        coordinator_port, casework_port = fixture.free_ports(2)
        receiver = f"http://127.0.0.1:{coordinator_port}/v1/review-completions"
        journey.start_dev_issuer(owner, HERE, receiver)
        breg_report = journey.start_breg(owner)
        resource = breg_report.get("resource", breg_report.get("audience"))
        casework_resource = journey.casework_resource
        messaging_url, messaging_runtime = journey.messaging_service(
            owner, test_only_plaintext=False,
            trusted_root_certificate=messaging_database_root,
        )

        keys = journey.root / "coordinator-review-secrets"
        fixture.private(keys / "reviewed-notice-completion-key", secrets.token_hex(32).encode("ascii"))
        casework_url = journey.review_casework(owner, casework_resource, casework_port, receiver, keys)
        reviewer = journey.export(owner, "review-producer", keys)
        reader = journey.export(owner, "application-reader", keys)
        sender = journey.export(owner, "case-system", keys)
        runtime, coordinator_url, coordinator = journey.coordinator_service(owner, "reviewed-notice", keys, {
            "applications": {"type": "breg", "baseUrl": journey.urls["breg"],
                "profile": "follow-up-reader",
                "authorization": journey.authorization(reader, resource, ["records:get"])},
            "review": {"type": "casework-review-producer", "baseUrl": casework_url,
                "profile": "coordinator-producer", "producer": "coordinator",
                "authorization": journey.authorization(reviewer, casework_resource, ["casework:review"]),
                "completion": {"recipientBinding": "coordinator-v1",
                    "hmacSha256KeyRef": "secret:file/reviewed-notice-completion-key"},
                "resultCheckSeconds": 900},
            "notices": {"type": "messaging", "baseUrl": messaging_url,
                "authorization": journey.authorization(sender, sender["resource"], ["messaging:send"])},
        }, coordinator_port, "coordinator-reviewed-notice-tutorial")

        seed = journey.token("seed-client")
        application = fixture.http("POST", journey.urls["breg"] + "/v1/records/applications?accessProfile=seeder",
            seed, {"data": {"tenant": "tenant-a", "applicantName": "Amina Example",
                "benefitProgram": "housing-support", "requestedAmount": 1200,
                "email": "amina@example.invalid", "noticeAllowed": True,
                "appointmentAllowed": True}}, {"Idempotency-Key": str(uuid.uuid4())}, (201,))
        application_id = application["data"]["recordId"]
        prepared = journey.reviewed_notice_input(owner, application_id)
        run_id = journey.start(owner, coordinator_url, "tutorial-reviewed-notice", prepared, "reviewed-notice")
        deadline = time.monotonic() + 60
        while (run := journey.inspect(owner, coordinator_url, run_id)["run"])["step"] != "await-review":
            if run["state"] != "running":
                raise RuntimeError(f"run stopped at {run['step']}: {run['failureCode']}")
            if time.monotonic() >= deadline:
                raise RuntimeError("run did not reach its review wait")
            time.sleep(0.2)
        staff_header = Path(journey.token_file("staff")["headerFile"])
        producer_header = Path(journey.token_file("coordinator-producer")["headerFile"])
        state = {
            "status": "ready", "supervisorPid": os.getpid(), "coordinatorRestarts": 0,
            "cleanupStatus": "pending",
            "applicationId": application_id, "runId": run_id,
            "workflow": run["workflow"], "workflowRevision": run["workflowRevision"],
            "bregApi": journey.urls["breg"], "caseworkApi": casework_url,
            "coordinatorApi": coordinator_url, "mailpit": journey.mailpit_url,
            "caseworkProfile": "staff", "staffHeaderFile": str(staff_header),
            "coordinatorHeaderFile": str(producer_header), "ownerProject": str(owner),
            "messagingRuntime": str(messaging_runtime),
        }
        update_state(state_path, **state)
        control = session_dir / "control"
        control.mkdir(mode=0o700, exist_ok=True)
        while True:
            if (control / "stop.request").exists():
                break
            if (control / "restart.request").exists():
                journey.stop(coordinator)
                coordinator = journey.spawn("coordinator", runtime, "coordinator-reviewed-notice-tutorial-restarted")
                journey.ready(coordinator, coordinator_url)
                state["coordinatorRestarts"] += 1
                update_state(state_path, coordinatorRestarts=state["coordinatorRestarts"])
                (control / "restart.request").unlink(missing_ok=True)
                (control / "restart.done").touch(mode=0o600)
            if (control / "refresh.request").exists():
                update_state(
                    state_path,
                    staffHeaderFile=journey.token_file("staff")["headerFile"],
                    coordinatorHeaderFile=journey.token_file("coordinator-producer")["headerFile"],
                )
                (control / "refresh.request").unlink()
                (control / "refresh.done").touch(mode=0o600)
            time.sleep(0.2)
        succeeded = True
    except Exception as error:
        current = {"supervisorPid": os.getpid()}
        if state_path.exists():
            current.update(json.loads(state_path.read_text(encoding="utf-8")))
        current.update(status="failed", error=f"{type(error).__name__}: {error}")
        write_private(state_path, current)
    finally:
        if journey is not None:
            try:
                journey.cleanup(True)
            except Exception as error:
                cleanup_failed(session_dir, read_state(session_dir), [f"{type(error).__name__}: {error}"])
            current = read_state(session_dir)
            if succeeded:
                current["status"] = "stopped"
            finish_cleanup(session_dir, current, [])
        elif owned_created:
            # Construction freezes tools and writes journals before the first launch.
            finish_cleanup(session_dir, read_state(session_dir), [])
    if not succeeded:
        raise SystemExit("reviewed-notice session failed; inspect its private session state")


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    sub = result.add_subparsers(dest="command", required=True)
    for name in ("start", "status", "restart-coordinator", "refresh-tokens", "stop", "_serve"):
        command = sub.add_parser(name)
        command.add_argument("--session-dir", type=Path, default=Path("tutorial-work/reviewed-notice"))
        if name in ("start", "_serve"):
            command.add_argument("--bin-dir", type=Path,
                                 default=Path(os.environ.get("COORDINATOR_TUTORIAL_BIN_DIR", REPO / "target/debug")))
            command.add_argument("--messaging-image", help="exact published Messaging image digest; requires Docker host networking")
            command.add_argument("--released-clients", action="store_true",
                                 help="use the installed unified client instead of a Rust input helper")
        if name == "start":
            command.add_argument("--start-timeout", type=int, default=240)
        if name == "_serve":
            command.add_argument("--invocation", required=True, help=argparse.SUPPRESS)
            command.add_argument("--lock-fd", type=int, required=True, help=argparse.SUPPRESS)
        if name in ("restart-coordinator", "refresh-tokens", "stop"):
            command.add_argument("--command-timeout", type=int, default=60)
    return result


def main():
    args = parser().parse_args()
    if args.command == "start":
        start(args)
    elif args.command == "status":
        status(args)
    elif args.command == "restart-coordinator":
        signal_command(args, "restart")
    elif args.command == "refresh-tokens":
        signal_command(args, "refresh")
    elif args.command == "stop":
        signal_command(args, "stop")
    else:
        # The launcher acquires the lock before writing the journal and passes
        # the same open-file description across exec. Workers never inherit it.
        with os.fdopen(args.lock_fd, "r+b") as lock:
            os.set_inheritable(lock.fileno(), False)
            serve(args)


if __name__ == "__main__":
    main()

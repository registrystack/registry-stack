# SPDX-License-Identifier: Apache-2.0
"""Keep a register change with the account that sent it, also when that account is replaced."""

import argparse
from contextlib import contextmanager, ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import uuid

import psycopg

import creation_runs as creation
import hosted
from licensing import report
from projects import read, write
from receiver import wait_for
from services import database, exchange, loopback

PEOPLE = dict(first="write-worker", second="other-worker")
ENDS = ("completed", "blocked", "cancelled")
WAITING = ("waiting", "account-changed", None, 1, ["create"])


def owner_project(root):
    """Two accounts may create a slot. The register itself does not compare two slots."""
    source = creation.owner_project(root)
    model, dev = read(source / "breg/registry.yaml"), read(source / "dev.yaml")
    del model["recordTypes"]["slot"]["constraints"]
    model["accessProfiles"][creation.PROFILE]["requesterClients"].append(PEOPLE["second"])
    dev["people"][PEOPLE["second"]] = dict(dev["people"][PEOPLE["first"]], subject=PEOPLE["second"],
                                           client=PEOPLE["second"])
    write(source / "breg/registry.yaml", model)
    write(source / "dev.yaml", dev)
    return source


class Vault:
    """The one file that holds the credential of Flow at this register."""
    def __init__(self, root, service, authority):
        self.root, self.service, self.path = root, service, root / "create-token"
        self.authority = authority
        root.mkdir(mode=0o700)

    def use(self, account):
        person = PEOPLE[account]
        self.service.roles.pop((person, None), None)
        token = self.service.token(person)["Authorization"].split(" ", 1)[1]
        assert not self.path.exists() or self.path.read_text() != token
        part = self.root / "part"
        part.write_text(token)
        part.chmod(0o600)
        part.replace(self.path)


@contextmanager
def channel(service):
    """Lose the answer to one creation after the register has saved it."""
    owner = loopback(service.origins["breg"])

    class State:
        lost = None
        away = threading.Event()
        calls, failures = [], []

    class Channel(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_request(self):
            try:
                self.forward()
            except Exception as error:
                State.failures.append(repr(error))
                self.close_connection = True

        do_GET = do_POST = handle_request

        def forward(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if State.away.is_set():
                self.close_connection = True
                return
            if self.command == "POST":
                body = json.loads(raw)
                State.calls.append(next((name for name in ("observeReceipt", "settleReceipt") if name in body),
                                        "create"))
            ignore = {"host", "connection", "content-length", "transfer-encoding"}
            peer = HTTPConnection(owner.hostname, owner.port, timeout=30)
            try:
                peer.request(self.command, self.path, raw or None,
                             {k: v for k, v in self.headers.items() if k.lower() not in ignore})
                reply = peer.getresponse()
                data = reply.read(4 * 1024 * 1024)
            finally:
                peer.close()
            if self.command == "POST" and State.lost:
                act, State.lost = State.lost, None
                assert reply.status == 200
                act()
                self.close_connection = True
                return
            self.send_response(reply.status)
            for name, value in reply.getheaders():
                if name.lower() not in ignore:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Channel) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", State
        finally:
            server.shutdown()
            worker.join(timeout=5)


def command(host, admission, action):
    """Give the run a command of the operator and wait until it is taken."""
    token = dict(cancel="CANCELLER", reconcile="RECONCILER")[action]

    def post():
        # The worker may write the next revision between the status and the command.
        body = dict(action=action, commandId=str(uuid.uuid4()), reasonCode="incident",
                    expectedRevision=host.status(admission)["revision"])
        code, answer, _ = exchange(host.origin, admission["statusLink"] + "/commands",
                                   {"Authorization": "Bearer " + host.env[token]}, method="POST",
                                   body=body, expected=(200, 409))
        assert code == 200 or answer["code"] == "flow.request.conflict"
        return code == 200

    wait_for(post, 30)


class Case:
    def __init__(self, host, service, vault, state, name):
        self.host, self.service, self.vault, self.state, self.name = host, service, vault, state, name
        self.admission = None
        state.calls.clear()
        vault.use("first")

    def start(self, lost=None):
        """Submit once. With `lost`, the first answer disappears and `lost` runs before Flow notices."""
        done = threading.Event()

        def act():
            wait_for(lambda: self.admission, 30)
            lost()
            done.set()

        if lost:
            self.state.lost = act
        self.admission = creation.submit(self.host, dict(serial=self.name, label="West"), "case-" + self.name)
        if lost:
            assert done.wait(60), self.state.failures

    def command(self, action):
        command(self.host, self.admission, action)

    def settled(self):
        """The run has ended, or it names the changed account as its reason to wait."""
        def poll():
            status = self.host.status(self.admission)
            return status if status["reason"] == "account-changed" or status["state"] in ENDS else None

        status = wait_for(poll, 90)
        found = status["state"], status["reason"], self.disposition(), self.records(), list(self.state.calls)
        print(self.name, *found, flush=True)
        return found

    def ended(self):
        """No command follows. The run goes on by itself."""
        wait_for(lambda: self.host.status(self.admission)["state"] in ENDS, 90)
        return self.settled()

    def disposition(self):
        """What the ledger of Flow says about the one change."""
        with psycopg.connect(self.host.env["DATABASE"], sslmode="verify-full",
                             sslrootcert=self.vault.authority, options="-c default_transaction_read_only=on") as db:
            row = db.execute("SELECT disposition FROM registry_flow.flow_effects WHERE run_id=%s",
                             (self.admission["run"],)).fetchone()
        return row and row[0]

    def records(self):
        return sum(row["domainData"]["serial"] == self.name for row in creation.inspect(self.service))


def exercise(host, service, vault, state):
    """Every case is played and printed before the first one is judged."""
    seen, expected = {}, {}

    def note(name, found, *wanted):
        seen[name], expected[name] = found, wanted

    # The credential of the same account is renewed: an ordinary lookup.
    case = Case(host, service, vault, state, "renewed")
    case.start(lambda: vault.use("first"))
    note("renewed", case.settled(), "completed", None, "committed", 1, ["create", "observeReceipt"])

    # Another account: nothing is sent and nothing is concluded for it.
    case = Case(host, service, vault, state, "replaced")
    case.start(lambda: vault.use("second"))
    note("replaced", case.settled(), *WAITING)
    vault.use("first")
    note("restored", case.ended(), "completed", None, "committed", 1, ["create", "observeReceipt"])

    # Stopping under another account cannot say that nothing was saved.
    case = Case(host, service, vault, state, "stopped")

    def stop():
        vault.use("second")
        case.command("cancel")

    case.start(stop)
    note("stopped", case.settled(), *WAITING)
    vault.use("first")
    note("stopped and restored", case.ended(), "cancelled", None, "committed", 1, ["create", "settleReceipt"])

    # Replaced before anything was sent: the present account does the work.
    case = Case(host, service, vault, state, "unsent")
    state.away.set()
    case.start()
    time.sleep(3)
    vault.use("second")
    state.away.clear()
    if host.status(case.admission)["state"] == "blocked":
        case.command("reconcile")
    note("unsent", case.ended(), "completed", None, "committed", 1, ["create"])
    assert not state.failures, state.failures
    wrong = {name: (seen[name], expected[name]) for name in seen if seen[name] != expected[name]}
    assert not wrong, wrong


def upgrade(root, binaries, service, draft, host, vault, state):
    """A run carried over to a second installation, whose own file names another account."""
    case = Case(host, service, vault, state, "carried")
    with hosted.serving(host.command, host.env, host.origin):
        case.start(state.away.set)
    second = Vault(root / "second-vault", service, vault.authority)
    second.use("second")
    project, runtime, site = (read(root / name) for name in ("draft/flow.yaml", "runtime.yaml", "installation.yaml"))
    project["project"]["version"] = "2"
    write(draft / "flow.yaml", project)
    digest = report(binaries / "flow", "build", draft, "--output", root / "package-2")["digest"]
    runtime["package"] = dict(root=str(root / "package-2"), expectedDigest=digest)
    site["secretProviders"]["file"]["root"] = str(second.root)
    write(root / "runtime-2.yaml", runtime)
    write(root / "installation-2.yaml", site)
    command = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime-2.yaml",
               "--installation", root / "installation-2.yaml", "--prior-installation", root / "installation.yaml"]
    current = hosted.Host(host.origin, command, host.env, None)
    prior = root / "runtime.yaml"
    plan = current.cli("plan", "--prior", prior)
    assert plan["inventory"]["open"] == [case.admission["run"]] and not plan["inventory"]["incompatible"]
    current.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor", "--prior", prior)
    state.away.clear()
    case.host = current
    with hosted.serving(command, host.env, host.origin, prior=prior):
        found = case.settled()
        second.use("first")
        assert (found, case.ended()) == (WAITING, ("completed", None, "committed", 1, ["create", "observeReceipt"]))


def run(binaries, postgres):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with tempfile.TemporaryDirectory(prefix="account-") as directory, ExitStack() as stack:
        root = Path(directory)
        print("Format v1alpha2. Each line: case, state, reason, disposition, records, requests to the action",
              flush=True)
        source = owner_project(root)
        draft, digest = creation.author(root, source, binaries, current=True)
        service = stack.enter_context(creation.launch(root, source, binaries, postgres))
        place = root / "flow-db"
        place.mkdir(mode=0o700)
        db = stack.enter_context(database(place, postgres))
        vault = Vault(root / "vault", service, db["RSTACK_DEV_DATABASE_CA"])
        vault.use("first")
        endpoint, state = stack.enter_context(channel(service))
        host = creation.install(root, binaries, db, service, draft, digest, endpoint, vault=vault.root,
                                commands=("cancel", "reconcile"))
        with hosted.serving(host.command, host.env, host.origin):
            exercise(host, service, vault, state)
        upgrade(root, binaries, service, draft, host, vault, state)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR"),
                        required="FLOW_BIN_DIR" not in os.environ)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    run(args.bin_dir.resolve(), args.postgres_bin_dir.resolve())

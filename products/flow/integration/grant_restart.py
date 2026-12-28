# SPDX-License-Identifier: Apache-2.0
"""Recover a saved grant after the advertised limit for new grants falls."""

import argparse
import json
import os
import secrets
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import delivery_loss
import delivery_runs as delivery
import hosted
from services import database
from verifier import verified_store


class GrantRestart(delivery_loss.Evidence):
    lowered = False

    def drop_reply(self, tag, status, path, request, reply):
        # Flow has already saved the issuance receipt at this point.
        return tag == "access-read" and status == 200 and not self.lowered

    def policy_reply(self, reply):
        # Simulate a change to the advertised limit only. All document and
        # grant reads and the single issuance use the real owner's replies.
        if not self.lowered:
            return reply
        policies = json.loads(reply)
        [policy] = policies["items"]
        policy.update(grantExpiryHours=6, maximumGrantExpiryHours=6)
        return json.dumps(policies).encode()


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with TemporaryDirectory(prefix="grant-restart-") as private, ExitStack() as stack:
        root = Path(private)
        journey = delivery.build_project(root / "flow", "grant")
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        service = stack.enter_context(
            delivery.owners(args.bin_dir, args.postgres_bin_dir)
        )
        stack.enter_context(verified_store(service, root, expected="Membership"))
        content = delivery.reference_pdf(service, delivery.LETTER)
        existing = delivery.existing_version(service, content)
        env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
            if key in os.environ
        }
        env.update(
            hosted.operator(documents=True),
            DATABASE=db["RSTACK_DEV_DATABASE_URL"],
            CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(),
            AUDIT_KEY=secrets.token_hex(32),
        )
        evidence = GrantRestart()
        origin = service.origins["documents"]
        service.origins["documents"] = stack.enter_context(
            delivery_loss.transport(origin, delivery_loss.DOCUMENTS, evidence)
        )
        host, _ = delivery.hosted_setup(
            args, service, root, env, journey, existing, stack
        )
        service.origins["documents"] = origin
        worker = stack.enter_context(ExitStack())
        worker.enter_context(hosted.serving(host.command, env, host.origin))

        def restart():
            assert evidence.interrupted.wait(60)
            worker.close()
            proposal = host.cli("plan")
            evidence.lowered = True
            start = len(evidence.events)
            host.cli("plan", denied=True)
            host.cli(
                "apply",
                "--approved-plan",
                proposal["planDigest"],
                "--operator",
                "supervisor",
                denied=True,
            )
            assert [tag for tag, *_ in evidence.events[start:]] == [
                "policy-read",
                "policy-read",
            ]
            worker.enter_context(hosted.serving(host.command, env, host.origin))

        output = delivery.submit(
            host, journey.process, delivery.values(journey, existing), restart
        )
        delivery.verify_grant(
            service, *existing, output["grant"], delivery.REPRESENTATIVE, 12, content
        )
        counts = Counter(tag for tag, *_ in evidence.events)
        assert counts["grant"] == 1 and counts["grant-read"] == 0, counts
        assert counts["access-read"] >= 2, counts
        assert evidence.events[-1][0] == "access-read"
        print(
            "Recovered the original 12-hour grant after a six-hour policy limit",
            dict(counts),
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    exercise(parser.parse_args())

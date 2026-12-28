# SPDX-License-Identifier: Apache-2.0
"""Check the worker's private receipts without emitting their contents."""
from datetime import datetime, timedelta, timezone
import re
import time


def check_finding(output, expected):
    if expected is None:
        assert output == {"status": "not-established"}
        return
    assert set(output) == {"status", "answer", "verifiedAt", "usableUntil"}
    assert type(expected) is bool and output["status"] == "verified" and output["answer"] is expected
    start, end = (datetime.fromisoformat(output[k]) for k in ("verifiedAt", "usableUntil"))
    assert start <= datetime.now(timezone.utc) < end <= start + timedelta(seconds=60)


def check_recovery(key, original, observations):
    assert re.fullmatch(r"sha256:[a-f0-9]{64}", key)
    assert observations and original and original["handle"]
    assert original["outcome"] in ("verified-true", "verified-false", "issued")
    assert all(item == (key, original) for item in observations)


def assertions(args, root, stack, register, revision):
    """Exercise four outcomes through a single pinned installation and distinct filed records."""
    import json
    import uuid

    from delivery_loss import Evidence, transport
    from . import owners, project, site

    class Monitor(Evidence):
        def drop_reply(self, tag, status, path, request, reply):
            return False

    port = owners.PLATFORM["port"]()
    issuer = stack.enter_context(owners.issuer(root, args.bin_dir, port))
    monitor = Monitor()
    routes = {("GET", r"/v1/evidence-definitions"): "definitions", ("POST", r"/v1/evidence"): "read"}
    installation = None
    cases = [("adult", True, 200), ("minor", False, 200), ("missing", None, 422), ("adult", "outage", 503)]
    for index, (selector, answer, code) in enumerate(cases):
        if installation:
            # The standalone issuer allows one request per second after the initial
            # burst. Refill between cases for discovery, preflight and the read.
            time.sleep(7)
        with owners.source(port, issuer, unavailable=code == 503):
            directory, context = owners.prepare(root, issuer, "probe-" + str(index), selector)
            policy = context["verificationPolicy"]
            keys = json.dumps(context["trustedJwks"], separators=(",", ":"))
            binding = policy["expectedSubjects"][0]["binding"]
            assert binding and context["subjectExpectation"]["mode"] == "pinned"
            assert policy["purpose"] == owners.PURPOSE and policy["audience"] == owners.AUDIENCE
            assert policy["expectedAssuranceProfile"] == "local" and policy["maximumAssertionLifetimeSeconds"] == 300
            filing = owners.file(register, binding, selector, str(uuid.uuid4()), str(uuid.uuid4()))
            owners.probe(issuer, directory, answer)
            if args.case == "filing":
                project.author(root / "flow", {})
                control = site.install(args, root, stack, register, revision, {})
                with site.serve(control):
                    admission = site.admit(control, "filing", filing)
                    end = site.terminal(control, admission, "done")
                    effects = site.effects(control, admission, filing, end)
                    assert set(effects) == {"load"} and effects["load"].output["binding"] == binding
                print("Filing control passed with 1 hosted BReg read and 1 independent issuer verification. "
                      "No hosted Evidence activity was run.")
                return
            config = project.profile(register, policy, keys)
            if not index:
                profiles = dict(check=config)
                project.author(root / "flow", profiles)
                if not args.owners_only:
                    origin = stack.enter_context(transport(issuer.origins["evidence"], routes, monitor))
                    token = issuer.token("caller", "evidence")["Authorization"].split(" ", 1)[1]
                    installation = site.install(args, root, stack, register, revision, profiles,
                                                origin, owners.RESOURCE, token, keys)
                    stack.enter_context(site.serve(installation))
            assert profiles["check"] == config
            if installation:
                offset = len(monitor.events)
                admission = site.admit(installation, "check_evidence", filing)
                if code == 503:
                    end = site.terminal(installation, admission, None, state="blocked")
                else:
                    end = site.terminal(installation, admission, "check_not_established" if code == 422 else "done")
                effects = site.effects(installation, admission, filing, end)
                assert set(effects) == {"load", "check"}
                effect = effects["check"]
                reads = [s for name, _, _, s in monitor.events[offset:] if name == "read"]
                assert effect.attempts == len(reads) and reads == [code] * (2 if code == 503 else 1)
                if code == 503:
                    assert effect.phase != "confirmed" and effect.output is None and effect.proof is None
                    assert effect.reason == end["reason"] == "attempt-budget"
                    assert effect.next_check is None and effect.leased_until is None
                else:
                    assert effect.phase == "confirmed"
                    check_finding(effect.output, answer)
                    assert ("assertionDigest" in effect.proof) == (code == 200)
    print("Owner controls passed with 4 confirmed filings, 2 signed Boolean verifications, "
          "1 registered absence and 1 source outage.")
    if installation:
        print("Hosted checks passed with 4 runs, 4 register reads, 5 Evidence attempts and 1 blocked outage.")

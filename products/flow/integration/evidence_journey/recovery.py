# SPDX-License-Identifier: Apache-2.0
"""Recover lost owner replies and distinguish explicit status policy from missing evidence."""
from collections import Counter
import json

from delivery import reject_leaks
from delivery_loss import Evidence, transport
from permit_loss import withdraw
from receiver import wait_for

from . import owners, project, site
from .journey import check_finding, check_recovery


ROUTES = {("POST", r"/v1/evidence-operations"): "exchange"}


class Replies(Evidence):
    """Relay only the private owner route. The authenticated participant goes directly to the owner."""

    def __init__(self):
        super().__init__()
        self.seen = []
        self.lookups = Counter()
        self.offered = None
        self.lose = None
        self.lost = []

    def drop_reply(self, tag, status, path, request, reply):
        if status != 200:
            return False
        call, response = json.loads(request), json.loads(reply)
        if response["nonce"] != call["nonce"]:
            return False
        key, mode = call["request"]["key"], call["mode"]
        receipt = response["receipt"]
        assert call["expectedGeneration"] == response["generation"]
        assert receipt is None or receipt["generation"] == response["generation"]
        self.seen.append((key, mode, receipt))
        if mode == "create":
            self.lookups[key] = 0
            if receipt and receipt["outcome"] == "offered" and self.offered is None:
                self.offered = (key, receipt)
                return True
        elif mode == "observe" and key in self.lookups:
            # After acceptance the worker first rechecks access and then performs
            # the lookup. Lose only the committed result, never the access check.
            self.lookups[key] += 1
            if (key == self.lose and self.lookups[key] % 2 == 0
                    and receipt and receipt["outcome"] in ("verified-true", "issued")):
                self.lost.append((key, receipt))
                return True
        return False

    def created(self, key):
        return [receipt for k, mode, receipt in self.seen if k == key and mode == "create"]


def exercise(args, root, stack, register, revision, profiles, wallet, keys, filing):
    relay = Replies()
    origin = stack.enter_context(transport(wallet.origin, ROUTES, relay))
    live = site.install(args, root, stack, register, revision, profiles, origin, wallet.data["resource"],
                        wallet.data["token"], keys)

    def accepted(process, step, kind, expected):
        offset = len(relay.seen)
        admission = site.admit(live, process, filing)

        def pending():
            if any(answer and answer["outcome"] == expected for _, _, answer in relay.seen[offset:]):
                effect = site.effects(live, admission, filing)[step]
                if effect.phase == "accepted":
                    return effect
            return None

        effect = wait_for(pending, 45)
        owner = wallet.request(kind, effect.key)
        receipt = wallet.operation("observe", owner)
        assert effect.attempts == 1 and effect.acceptance["binding"]["handle"] == receipt["handle"]
        assert receipt["outcome"] == expected and relay.created(effect.key) == [receipt]
        # The operator can identify the open operation for a generation change
        # without obtaining the business key or the private wallet handle.
        status = live.host.status(admission)
        assert not status.get("receipt")
        (reference, detail), = [(k, v) for k, v in status["occurrences"]["details"].items()
                                if v.get("step") == step and "disposition" not in v]
        assert reference and detail["state"] == "accepted" and detail["nextAction"] == "await-owner"
        assert detail["cutoff"]
        reject_leaks(status, effect.key, receipt["handle"])
        return admission, owner, receipt

    def confirmed(effect, kind, expected):
        assert effect.phase == "confirmed" and effect.attempts == 1
        assert len(relay.created(effect.key)) == 1
        receipt = wallet.operation("observe", wallet.request(kind, effect.key))
        assert receipt["outcome"] == expected
        assert effect.proof["assertionDigest"] == project.fingerprint(receipt)
        if kind != "status":
            assert effect.acceptance["binding"]["handle"] == receipt["handle"]
        else:
            assert effect.output == dict(status=expected)
            assert receipt["verifiedAt"] < receipt["usableUntil"]
        return receipt

    with site.serve(live):
        # No list is available yet. Both attempts must use the same key and
        # yield one durable, unavailable receipt, never a positive finding.
        unavailable = site.admit(live, "check_credential_status", filing)
        end = site.terminal(live, unavailable, None, state="blocked")
        held = site.effects(live, unavailable, filing, end)["status"]
        assert held.reason == "attempt-budget" and held.attempts == 2
        assert held.output is None and held.proof is None and held.acceptance is None
        assert held.next_check is None and held.leased_until is None
        absent = wallet.operation("observe", wallet.request("status", held.key))
        assert set(absent) == {"handle", "outcome", "generation"} and absent["outcome"] == "unavailable"
        assert relay.created(held.key) == [absent, absent]
        reject_leaks([unavailable, end], absent["handle"])

        offer, request, created = accepted("offer_credential", "offer", "offer", "offered")
        assert relay.interrupted.is_set() and relay.offered == (request["key"], created)
        assert (request["key"], "observe", created) in relay.seen
        relay.interrupted.clear()
        wallet.check_scope(created["handle"])
        assert wallet.action("claim", created["handle"])["issuerCalls"] == 0
        # The bearer exchange alone provides no issuer confirmation.
        assert wallet.operation("observe", request) == created
        assert not live.host.status(offer).get("receipt")
        relay.lose = request["key"]
        assert wallet.action("issue")["issuerCalls"] == 1
        assert relay.interrupted.wait(25) and relay.lost
        relay.lose = None
        offset = len(relay.seen)
        end = site.terminal(live, offer, "done")
        issued = site.effects(live, offer, filing, end)["offer"]
        receipt = confirmed(issued, "offer", "issued")
        check_recovery(issued.key, receipt, relay.lost)
        check_recovery(issued.key, receipt, [(k, answer) for k, mode, answer in relay.seen[offset:]
                                              if k == issued.key and mode == "observe"])
        relay.lost.clear()
        relay.interrupted.clear()
        assert issued.output == {"status": "issued"}

        wallet.action("current")
        change, presentation, pending = accepted("change", "consent", "presentation", "pending")
        before = site.effects(live, change, filing)
        assert set(before) == {"load", "before", "consent"}
        original = confirmed(before["before"], "status", "current")
        wallet.action("suspended")
        assert wallet.operation("observe", presentation) == pending
        relay.lose = presentation["key"]
        wallet.action("present", pending["handle"])
        assert relay.interrupted.wait(25) and relay.lost

    key = presentation["key"]
    consumed = wallet.operation("observe", presentation)
    assert consumed["outcome"] == "verified-true" and consumed["handle"] == pending["handle"]
    check_recovery(key, consumed, relay.lost)
    stored = site.effects(live, change, filing)["consent"]
    assert stored.phase == "accepted" and stored.output is None
    assert stored.acceptance == before["consent"].acceptance
    relay.lose = None
    offset = len(relay.seen)
    with site.serve(live):
        end = site.terminal(live, change, "after_suspended")
        recovered = site.effects(live, change, filing, end)
        assert set(recovered) == {"load", "before", "consent", "after"}
        check_recovery(key, consumed, [(k, answer) for k, mode, answer in relay.seen[offset:]
                                       if k == key and mode == "observe"])
        consent = recovered["consent"]
        assert consent.request == stored.request and consent.acceptance == stored.acceptance
        assert confirmed(consent, "presentation", "verified-true") == consumed
        check_finding(consent.output, True)
        assert confirmed(recovered["before"], "status", "current") == original
        confirmed(recovered["after"], "status", "suspended")

        wallet.action("revoked")
        revoked = site.admit(live, "check_credential_status", filing)
        end = site.terminal(live, revoked, "status_revoked")
        confirmed(site.effects(live, revoked, filing, end)["status"], "status", "revoked")

        # A separately granted reference for this same credential deliberately
        # omits status checking. It cannot report current, even after revocation.
        unchecked = wallet.unchecked_request()
        alternate = owners.file(register, unchecked["subjectRef"], "holder", unchecked["filingRef"],
                                unchecked["credentialRef"])
        admission = site.admit(live, "unchecked_status", alternate)
        end = site.terminal(live, admission, "done")
        skipped = site.effects(live, admission, alternate, end)["unchecked"]
        receipt = wallet.operation("observe", wallet.unchecked_request(skipped.key))
        assert set(receipt) == {"handle", "outcome", "generation"} and receipt["outcome"] == "not-checked"
        assert skipped.attempts == 1 and skipped.phase == "confirmed" and relay.created(skipped.key) == [receipt]
        assert skipped.output == {"status": "not-checked"}
        assert skipped.proof["assertionDigest"] == project.fingerprint(receipt)
        assert not {"verifiedAt", "usableUntil"}.intersection(skipped.proof)
        reject_leaks([admission, end], receipt["handle"])
        assert wallet.operation("observe", wallet.request("status", held.key)) == absent

        withdrawal, request, pending = accepted("request_presentation", "present", "presentation", "pending")
        assert withdraw(live.host, withdrawal)["reason"] == "withdrawal-pending"
        wait_for(lambda: (request["key"], "prevent", pending) in relay.seen, 20)
        assert not live.host.status(withdrawal).get("receipt")
        wallet.action("decline", pending["handle"])
        end = site.terminal(live, withdrawal, "withdrawn", state="cancelled")
        confirmed(site.effects(live, withdrawal, filing, end)["present"], "presentation", "declined")

        late, _, pending = accepted("request_presentation", "present", "presentation", "pending")
        end = site.terminal(live, late, "present_presentation_expired")
        expired = site.effects(live, late, filing, end)["present"]
        confirmed(expired, "presentation", "expired")
        assert expired.output == {"status": "presentation-expired"}
        assert wallet.action("expired", pending["handle"]) == dict(operations=9, issuerCalls=1, offers=1)
        sends = Counter(k for k, mode, _ in relay.seen if mode == "create")
        attempts = sends.pop(held.key)
        assert attempts == 2 and len(sends) == 8 and set(sends.values()) == {1}
    print("Hosted wallet checks passed with 7 runs, 9 operations, 1 recovered offer, 1 recovered issuance receipt, "
          "1 recovered consumption, unavailable/current/suspended/revoked/not-checked status, "
          "1 withdrawal and 1 owner expiry.")

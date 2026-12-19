import assert from "node:assert/strict";
import test from "node:test";
import { checkVerdict } from "./waltid-verifier.mjs";

function session(value) {
  return {
    status: value === 0 ? "SUCCESSFUL" : "FAILED",
    policy_results: {
      vp_policies: { proof: { binding: { success: true } } },
      vc_policies: [
        { policy: { policy: "signature" }, query_id: "proof", success: true },
        {
          policy: { policy: "credential-status" },
          query_id: "proof",
          success: value === 0,
          ...(value === 0
            ? { result: {} }
            : { error: `Status validation failed: expected one of [0], but got ${value}` }),
        },
      ],
    },
  };
}

test("the verifier distinguishes a suspension from a revocation", () => {
  for (const value of [0, 2, 1]) checkVerdict(session(value), value);
  assert.throws(() => checkVerdict(session(2), 1));
});

test("a missing status reference can pass the policy but must fail the journey", () => {
  const valid = session(0);
  valid.policy_results.vc_policies[1].result.policy_available = false;
  assert.throws(() => checkVerdict(valid, 0));
});

test("an unrelated failure cannot prove withdrawal", () => {
  const failed = session(1);
  failed.policy_results.vc_policies[1].error = "Status credential download error";
  assert.throws(() => checkVerdict(failed, 1));
  const signature = session(1);
  signature.policy_results.vc_policies[0].success = false;
  assert.throws(() => checkVerdict(signature, 1));
  const holder = session(2);
  holder.policy_results.vp_policies.proof = {};
  assert.throws(() => checkVerdict(holder, 2));
});

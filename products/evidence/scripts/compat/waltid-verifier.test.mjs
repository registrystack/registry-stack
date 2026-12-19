import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { checkVerdict } from "./waltid-verifier.mjs";

test("request only standalone adult status from the fixture verifier, without redirects", async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "waltid-verifier-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const verifier = "http://127.0.0.1:18491";
  const adultStatus = "urn:example:evidence-type:adult-status:v1";
  const offline = join(cwd, "offline.mjs");
  writeFileSync(offline, `
    globalThis.fetch = async (url, options) => {
      console.log("request");
      const [query] = JSON.parse(options.body).core_flow.dcql_query.credentials;
      if (url !== "http://127.0.0.1:18491/verification-session/create" ||
          options.redirect !== "error" ||
          JSON.stringify(query.meta.vct_values) !== JSON.stringify(["${adultStatus}"])) {
        throw new Error("unexpected request");
      }
      return new Response(null, { status: 403 });
    };`);
  function run(origin, claims = { vct: adultStatus }) {
    const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
    writeFileSync(join(cwd, "credential.txt"), `fixture.${payload}.fixture~`);
    const script = join(import.meta.dirname, "waltid-verifier.mjs");
    const result = spawnSync(process.execPath, ["--import", offline, script, origin, "0"], {
      cwd, encoding: "utf8",
    });
    assert.equal(result.status, 1);
    return result;
  }
  for (const origin of ["https://example.invalid", "http://127.0.0.1:18490"]) {
    assert.match(run(origin).stderr, /use the local walt.id verifier/);
  }
  assert.match(run(verifier).stderr, /session creation returned HTTP 403/);
  for (const [name, claims] of [["missing", {}], ["different", { vct: "other-type" }]]) {
    await t.test(`reject a ${name} credential type before any request`, () => {
      const result = run(verifier, claims);
      assert.equal(result.stdout, "");
      assert.match(result.stderr, /expected the standalone adult status credential type/);
      assert.doesNotMatch(result.stderr, /other-type/);
    });
  }
});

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

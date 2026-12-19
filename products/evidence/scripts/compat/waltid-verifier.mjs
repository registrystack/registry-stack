// Present the same Evidence credential with a fresh holder proof for each session.
import assert from "node:assert/strict";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";

export function checkVerdict(session, expected) {
  const valid = expected === 0;
  assert.equal(session.status, valid ? "SUCCESSFUL" : "FAILED");
  const { vc_policies, vp_policies } = session.policy_results;
  const holder = Object.values(vp_policies.proof);
  assert.ok(holder.length && holder.every((p) => p.success === true), "holder proof failed");

  function policy(name) {
    const matches = vc_policies.filter(
      (p) => p.query_id === "proof" && (p.policy.id ?? p.policy.policy) === name,
    );
    assert.equal(matches.length, 1, `expected one ${name} result`);
    return matches[0];
  }
  assert.equal(policy("signature").success, true);
  const status = policy("credential-status");
  assert.equal(status.success, valid);
  if (valid) {
    // walt.id also returns success with policy_available=false for an absent claim.
    assert.deepEqual(status.result, {});
  } else {
    const message = `Status validation failed: expected one of [0], but got ${expected}`;
    assert.ok(status.error.endsWith(message), `expected status value ${expected}`);
  }
}

function presentation(credential, params) {
  const key = createPrivateKey({
    key: JSON.parse(readFileSync("holder/holder-p256-private-jwk", "utf8")),
    format: "jwk",
  });
  const encode = (data) => Buffer.from(JSON.stringify(data)).toString("base64url");
  const header = encode({ alg: "ES256", typ: "kb+jwt" });
  const payload = encode({
    iat: Math.floor(Date.now() / 1000),
    nonce: params.get("nonce"),
    aud: params.get("client_id"),
    sd_hash: createHash("sha256").update(credential).digest("base64url"),
  });
  const input = `${header}.${payload}`;
  const signature = sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
  return credential + input + "." + signature.toString("base64url");
}

async function verify(origin, expected) {
  // waltid-status.sh publishes the fixture verifier on this loopback port.
  const verifier = "http://127.0.0.1:18491";
  assert.ok(origin === verifier, `use the local walt.id verifier at ${verifier}`);
  const credential = readFileSync("credential.txt", "utf8").trim();
  assert.ok(credential.endsWith("~"));
  const expectedVct = "urn:example:evidence-type:adult-status:v1";
  const { vct } = JSON.parse(Buffer.from(credential.split(".")[1], "base64url"));
  assert.ok(vct === expectedVct, "expected the standalone adult status credential type");
  const base = verifier + "/verification-session";
  const created = await fetch(base + "/create", {
    method: "POST",
    redirect: "error",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      flow_type: "cross_device",
      core_flow: {
        signed_request: false,
        dcql_query: {
          credentials: [{ id: "proof", format: "dc+sd-jwt", meta: { vct_values: [expectedVct] } }],
        },
        policies: {
          vc_policies: [
            { policy: "signature" },
            { policy: "credential-status", argument: { discriminator: "ietf", value: 0 } },
          ],
        },
      },
    }),
  });
  assert.ok(created.ok, `session creation returned HTTP ${created.status}`);
  const { sessionId, fullAuthorizationRequestUrl } = await created.json();
  const params = new URL(fullAuthorizationRequestUrl).searchParams;
  const session = base + "/" + sessionId;
  assert.ok(params.get("response_uri") === session + "/response");
  assert.ok(params.get("nonce") && params.get("client_id") && params.get("state"));
  // A refused presentation can return HTTP 400. Only the session's policy
  // results distinguish a withdrawn credential from a malformed request.
  const response = await fetch(session + "/response", {
    method: "POST",
    redirect: "error",
    body: new URLSearchParams({
      state: params.get("state"),
      vp_token: JSON.stringify({ proof: [presentation(credential, params)] }),
    }),
  });
  assert.ok(response.ok || response.status === 400, `presentation returned HTTP ${response.status}`);
  const info = await fetch(session + "/info", { redirect: "error" });
  assert.ok(info.ok, `session lookup returned HTTP ${info.status}`);
  const result = await info.json();
  checkVerdict(result, expected);
  console.log(`   walt.id verifier-api2: ${result.status}, credential-status=${expected}`);
}

if (import.meta.main) await verify(process.argv[2], Number(process.argv[3]));

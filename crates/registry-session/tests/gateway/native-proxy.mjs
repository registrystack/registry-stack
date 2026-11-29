// SPDX-License-Identifier: Apache-2.0
// Numeric-loopback test application for the independently built Session binary.

import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { copyFile, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { startIssuerFixtureAdapter } from "./native-issuer-adapter.mjs";

const PROFILE = "registry-source-profile";
const SOURCE = "registry-source-authorization";
const MARKER = "registry-session-answer";
const CHECK_INPUT = ["cookie", "origin", "sec-fetch-site", "registry-client", PROFILE];
const CHECK_DENIAL = [MARKER, "location", "content-type", "cache-control"];
const SESSION_PATHS = ["/session/sign-in", "/session/callback", "/session/sign-out", "/session/signed-out", "/session/me"];
const read = async (file) => JSON.parse(await readFile(file, "utf8"));

function loopback(origin) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  return origin;
}

async function reservePort() {
  const server = createServer();
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

function appendIncoming(request) {
  const headers = new Headers();
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    const name = request.rawHeaders[i].toLowerCase();
    if (["host", "connection", "content-length", SOURCE].includes(name)) continue;
    headers.append(name, request.rawHeaders[i + 1]);
  }
  return headers;
}

async function send(response, upstream, allowed) {
  const headers = {};
  for (const [name, value] of upstream.headers) {
    if ([SOURCE, "transfer-encoding", "connection", "content-encoding", "content-length", "set-cookie"].includes(name)) continue;
    if (!allowed || allowed.includes(name)) headers[name] = value;
  }
  const cookies = upstream.headers.getSetCookie();
  if (!allowed && cookies.length) headers["set-cookie"] = cookies;
  response.writeHead(upstream.status, headers);
  response.end(Buffer.from(await upstream.arrayBuffer()));
}

function claims(bearer) {
  assert.match(bearer, /^Bearer /);
  return JSON.parse(Buffer.from(bearer.slice(7).split(".")[1], "base64url"));
}

async function app(file) {
  const run = await read(file);
  const directory = await mkdtemp(join(dirname(file), "session-proof-"));
  const issuer = loopback(run.oidc.issuer);
  const origin = loopback(run.origin);
  const issuerAdapter = await startIssuerFixtureAdapter({
    issuer, callback: origin + "/session/callback", client: "staff",
    clientSecret: (await readFile(run.oidc.clientSecretFile, "utf8")).trimEnd(),
  });
  const upstreams = {
    "registry-api": loopback(run.breg.baseUrl.replace(/\/$/, "")),
    "review-api": loopback(run.casework.baseUrl.replace(/\/$/, "")),
  };
  const [publicPort, checkPort] = [await reservePort(), await reservePort()];
  const session = "http://127.0.0.1:" + publicPort;
  const check = "http://127.0.0.1:" + checkPort;
  const modules = [
    { id: "registry-api", product: "breg", prefix: "/api/registry/", audience: "person",
      upstream: { cluster: "breg", prefixRewrite: "/" } },
    { id: "review-api", product: "casework", prefix: "/api/casework/", audience: run.casework.audience,
      signIns: ["staff"], sourceModule: "registry-api", upstream: { cluster: "casework", prefixRewrite: "/" } },
  ];
  const pages = [{ prefix: "/staff/", signIn: "staff", upstream: { cluster: "pages" } }];
  const config = join(directory, "runtime.yaml");
  await copyFile(run.oidc.clientSecretFile, join(directory, "staff-secret"));
  await writeFile(join(directory, "audit-key"), Buffer.alloc(32, 0x71), { mode: 0o600 });
  await writeFile(config, JSON.stringify({
    apiVersion: "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
    kind: "PlatformSessionRuntimeConfig",
    listener: { bind: "127.0.0.1:" + publicPort, tlsTermination: "development-loopback" },
    checkListener: "127.0.0.1:" + checkPort,
    publicOrigin: origin,
    issuer: { id: issuer, authorization: issuerAdapter + "/authorize", endSession: issuer + "/logout",
      token: issuerAdapter + "/token", revocation: issuerAdapter + "/revoke", jwks: issuer + "/jwks" },
    secretProviders: { file: { root: directory } },
    personAudience: run.breg.audience, modules, pages,
    signIns: { staff: { clientId: "staff", clientSecretRef: "secret:file/staff-secret",
      scopes: ["casework:staff", "registry:review"] } },
    audit: { hashKeyRef: "secret:file/audit-key", path: join(directory, "audit.jsonl") },
    gateway: { service: { host: "127.0.0.1", publicPort, checkPort } },
  }), { mode: 0o600 });
  const child = spawn(run.sessionBinary, ["--posture", "development", "--runtime-config", config],
    { stdio: ["ignore", "inherit", "inherit"] });
  process.on("SIGTERM", () => child.kill("SIGTERM"));
  child.on("exit", (code) => process.exit(code ?? 0));
  for (let attempt = 0; attempt < 80; attempt++) {
    try {
      if ((await fetch(check + "/readyz", { signal: AbortSignal.timeout(250) })).ok) break;
    } catch { /* The native listener is still starting. */ }
    if (attempt === 79) throw new Error("Session did not become ready");
    await delay(50);
  }
  const proof = { caseworkCalls: 0, bregCalls: 0, paired: 0, sameHuman: 0, exactAudiences: 0, leaked: 0 };
  const server = createServer(async (request, response) => {
    try {
      const target = new URL(request.url, origin);
      assert.equal(target.origin, origin);
      const method = request.method;
      const headers = appendIncoming(request);
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const init = { method, body, headers, redirect: "manual", signal: AbortSignal.timeout(5000) };
      if (target.pathname === "/health") return response.end("ok");
      if (target.pathname === "/_proof") return response.end(JSON.stringify(proof));
      if (SESSION_PATHS.includes(target.pathname)) {
        return await send(response, await fetch(session + target.pathname + target.search, init));
      }
      const route = [...modules, ...pages]
        .sort((left, right) => right.prefix.length - left.prefix.length)
        .find((candidate) => target.pathname.startsWith(candidate.prefix));
      if (!route) {
        response.writeHead(404).end();
        return;
      }
      // Envoy sends the check the original path and an allow-listed header set.
      const checkHeaders = new Headers();
      for (const name of CHECK_INPUT) {
        const value = headers.get(name);
        if (value !== null) checkHeaders.set(name, value);
      }
      const admission = await fetch(check + "/check" + target.pathname + target.search,
        { ...init, headers: checkHeaders, body: undefined });
      if (admission.status !== 200) return await send(response, admission, CHECK_DENIAL);
      // ext_authz overwrites the listed headers before applying its removal list.
      for (const name of ["authorization", SOURCE]) {
        const injected = admission.headers.get(name);
        if (injected !== null) headers.set(name, injected);
      }
      for (const name of (admission.headers.get("x-envoy-auth-headers-to-remove") ?? "").split(",")) {
        if (name.trim()) headers.delete(name.trim());
      }
      // The router preserves the source bearer only on the route with a source.
      headers.delete("cookie");
      if (!route.sourceModule) headers.delete(SOURCE);
      if (!route.id) {
        headers.delete("authorization");
        response.writeHead(200, { "content-type": "text/html" }).end("<!doctype html><title>Staff proof</title>");
        return;
      }
      if (route.product === "casework") proof.caseworkCalls++;
      if (route.product === "breg") proof.bregCalls++;
      const source = headers.get(SOURCE);
      if (source) {
        if (!route.sourceModule) proof.leaked++;
        const primary = claims(headers.get("authorization"));
        const secondary = claims(source);
        proof.paired++;
        if (primary.iss === secondary.iss && primary.iss === issuer &&
            primary.sub === secondary.sub && primary.sub === "staff") proof.sameHuman++;
        if (primary.aud === run.casework.audience && secondary.aud === run.breg.audience &&
            primary.aud !== secondary.aud) proof.exactAudiences++;
      }
      const path = route.upstream.prefixRewrite + target.pathname.slice(route.prefix.length);
      const upstream = await fetch(upstreams[route.id] + path + target.search, init);
      const browserHeaders = [...upstream.headers.keys()].filter((name) => name !== MARKER);
      await send(response, upstream, browserHeaders);
    } catch {
      response.writeHead(502).end("Loopback fixture request failed");
    }
  });
  server.listen(run.port, "127.0.0.1");
}

const args = process.argv.slice(2);
if (args[0] === "--version") {
  console.log("registry-session-native-fixture 1");
} else if (args[0] === "--deployment") {
  const deployment = await read(args[1]);
  const run = await read(args[args.indexOf("--run") + 1]);
  await writeFile(args[args.indexOf("--out") + 1], JSON.stringify({ ...run, ...deployment }), { mode: 0o600 });
} else if (args.length === 1) {
  assert.equal((await read(args[0])).schema, "registry-session-native-fixture/v1");
} else {
  await app(process.env.SESSION_PROOF_CONFIG);
}

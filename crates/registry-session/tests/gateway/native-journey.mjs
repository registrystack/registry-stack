// SPDX-License-Identifier: Apache-2.0
// Run with Node 24, a local Chromium executable and the six built binaries.

import { strict as assert } from "node:assert";
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cp, mkdtemp, readFile, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const [target, chromium] = process.argv.slice(2);
assert(target?.startsWith("/") && chromium?.startsWith("/"), "supply absolute binary directory and Chromium path");
const root = resolve(import.meta.dirname, "../../../..");
const base = join(root, "products/breg/acceptance/reviewed-evidence-journey");
const tmp = await mkdtemp(join(tmpdir(), "registry-session-native-"));
const project = join(tmp, "project");
await cp(base, project, { recursive: true });
const app = join(tmp, "app");
await cp(import.meta.dirname + "/native-proxy.mjs", app + "/proxy.mjs");
await cp(import.meta.dirname + "/native-issuer-adapter.mjs", app + "/native-issuer-adapter.mjs");
const image = "postgres:18.7@sha256:2ea8630df176ad090ec92136dee850397c5af8781e4bcf2e4162593691c61bbc";
const adminPassword = randomBytes(24).toString("hex");
const container = "session-proof-" + randomBytes(8).toString("hex");
const minimalEnv = { HOME: process.env.HOME, PATH: process.env.PATH };
const environment = {
  ...minimalEnv,
  RSTACK_DEV_STATE_DIR: join(tmp, "state"),
  RSTACK_BREG_BIN: join(target, "breg"),
  RSTACK_BREGCTL_BIN: join(target, "bregctl"),
  RSTACK_CASEWORK_BIN: join(target, "casework"),
  RSTACK_CASEWORKCTL_BIN: join(target, "caseworkctl"),
};

function command(binary, args, env = minimalEnv) {
  try {
    return execFileSync(binary, args, { encoding: "utf8", env, timeout: 400_000, stdio: ["ignore", "pipe", "pipe"] });
  } catch (error) {
    throw new Error(binary + " exited " + (error.status ?? error.code));
  }
}

const rstack = (...args) => JSON.parse(command(join(target, "rstack"),
  ["--install-root", join(tmp, "install"), "--format", "json", "dev", ...args], environment));

const dev = join(project, "dev.yaml");
const authored = await readFile(dev, "utf8");
const plan = authored.replace("issuer: https://issuer.example.test", "issuer: run").replace(
  "  bregReviewAuthority: {id: casework, producer: registry, identity: producer}",
  "  bregReviewAuthority:\n    id: casework\n    producer: registry\n    identity: producer\n" +
  "    runIssuerBinding:\n      producer: {expectedIssuer: https://issuer.example.test, expectedProfile: requester, expectedSubject: producer}\n" +
  "      initiator: {expectedIssuer: https://issuer.example.test, trust: run-test-people}",
);
assert.notEqual(plan, authored);
await writeFile(dev, plan + "\napplication:\n" +
  "  client: staff\n  callbackPath: /session/callback\n  healthPath: /health\n" +
  "  entry: proxy.mjs\n  prepare: proxy.mjs\n  checker: proxy.mjs\n" +
  "  deployment: session-proof.json\n  configSchema: registry-session-native-fixture/v1\n" +
  "  configEnvironment: SESSION_PROOF_CONFIG\n  prepareVersion: registry-session-native-fixture 1\n");
await writeFile(join(project, "session-proof.json"), JSON.stringify({ sessionBinary: join(target, "registry-session") }));
const journeys = join(project, "dev-journeys.yaml");
const maintained = await readFile(journeys, "utf8");
assert(maintained.includes("\n      - id: find-task"), "maintained seed steps");
// Let the maintained fixture own the BReg record field and Proposal workflow.
// The browser walks the human review steps after the three binaries start.
await writeFile(journeys, maintained.split("\n      - id: find-task")[0]
  .replace("issuer: https://issuer.example.test", 'issuer: "{{run.issuer}}"') + "\n");

async function until(action, message, seconds = 20) {
  const deadline = Date.now() + seconds * 1000;
  while (Date.now() < deadline) {
    const value = await action();
    if (value) return value;
    await delay(100);
  }
  throw new Error(message);
}

async function assertLogsCarryNoBearers(logs) {
  const compactJwt = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{32,}/;
  const entries = await readdir(logs, { withFileTypes: true });
  const files = entries.filter((entry) => entry.isFile() && entry.name.endsWith(".log"));
  assert(files.length > 0, "the native runs must produce log files");
  for (const file of files) {
    assert(!compactJwt.test(await readFile(join(logs, file.name), "utf8")),
      "a native service log contains a compact JWT");
  }
  return files.length;
}

async function driveBrowser(run) {
  const profile = join(tmp, "chromium");
  const browser = spawn(chromium, [
    "--headless", "--disable-background-networking", "--disable-sync", "--no-first-run",
    "--no-default-browser-check", "--no-sandbox", "--remote-debugging-port=0",
    "--user-data-dir=" + profile, "about:blank",
  ], { env: minimalEnv, stdio: "ignore" });
  let socket;
  try {
    const port = await until(async () => {
      try { return (await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]; }
      catch (error) { if (error.code === "ENOENT") return null; throw error; }
    }, "Chromium debugging listener did not start");
    const pages = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
    const endpoint = pages.find((page) => page.type === "page").webSocketDebuggerUrl;
    assert.match(endpoint, /^ws:\/\/127\.0\.0\.1:/);
    socket = new WebSocket(endpoint);
    await new Promise((accept, reject) => {
      socket.addEventListener("open", accept, { once: true });
      socket.addEventListener("error", reject, { once: true });
    });
    let id = 0;
    const replies = new Map();
    socket.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      const reply = replies.get(message.id);
      if (reply) {
        replies.delete(message.id);
        reply(message);
      }
    });
    const call = async (method, params = {}) => {
      const next = ++id;
      const reply = await new Promise((accept, reject) => {
        const timer = setTimeout(() => reject(new Error(method + " timed out")), 5000);
        replies.set(next, (message) => { clearTimeout(timer); accept(message); });
        socket.send(JSON.stringify({ id: next, method, params }));
      });
      assert(!reply.error, method + " failed");
      return reply.result;
    };
    const evaluate = async (expression) => {
      const result = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      assert(!result.exceptionDetails, "browser expression failed");
      return result.result.value;
    };
    const signIn = async () => {
      await call("Page.navigate", { url: run.application + "/session/sign-in?return=%2Fstaff%2F" });
      await until(async () => {
        const page = await call("Runtime.evaluate", {
          expression: "location.pathname === '/staff/' ? 'staff' : Boolean(document.querySelector('input[value=reviewer]'))",
          returnByValue: true,
        });
        const state = page.result.value;
        if (state === "staff") return true;
        if (state) {
          await evaluate("document.querySelector('input[value=reviewer]').click(); document.querySelector('form').requestSubmit(); true");
        }
        return false;
      }, "browser sign-in did not reach the staff route");
    };
    const api = async (path, options) => {
      const result = await evaluate(
      "(async () => { const r = await fetch(" + JSON.stringify(path) + ", " + JSON.stringify(options ?? {}) +
      "); const body = await r.text(); return { status: r.status, marker: r.headers.get('registry-session-answer')," +
      " sourceHeader: r.headers.has('registry-source-authorization'), primaryHeader: r.headers.has('authorization')," +
      " hasJwt: /eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]{32,}/.test(body)," +
      " body: body ? JSON.parse(body) : null }; })()",
      );
      assert(!result.sourceHeader && !result.primaryHeader && !result.hasJwt, "a browser response carries a bearer");
      return result;
    };
    const paired = { "Registry-Source-Profile": "reviewer" };
    const browserSource = { "Registry-Source-Authorization": "Bearer fixture-header-sample" };
    const list = "/api/casework/v1/review-tasks?queue=reviews&accessProfile=staff";
    const observations = () => api("/_proof");
    await signIn();
    const missing = await api(list, { headers: browserSource });
    assert.equal(missing.status, 401);
    assert.equal(missing.body.code, "source-authorization.required");
    assert.equal(missing.marker, null);
    assert.equal(missing.sourceHeader, false);
    const before = (await observations()).body.caseworkCalls;
    const refused = await api(list, { headers: { "Registry-Source-Profile": "reviewer,reviewer" } });
    assert.equal(refused.status, 403);
    assert.equal(refused.marker, "1");
    assert.equal((await observations()).body.caseworkCalls, before);
    const ordinary = await api("/api/registry/v1/records/records?accessProfile=reviewer",
      { headers: { ...paired, ...browserSource } });
    assert(ordinary.status < 500, "the ordinary BReg route reached the product");
    const tasks = await until(async () => {
      const result = await api(list, { headers: { ...paired, ...browserSource } });
      assert.equal(result.status, 200);
      return result.body.items[0];
    }, "the submitted Proposal did not appear in Casework");
    const task = "/api/casework/v1/review-tasks/" + tasks.taskId;
    const write = (revision, identity) => ({
      ...paired, "Registry-Client": "page", "If-Match": '"' + revision + '"',
      "Idempotency-Key": identity, "Content-Type": "application/json",
    });
    const claimed = await api(task + "/claim?accessProfile=staff", {
      method: "POST", headers: write(tasks.revision, "session-proof-claim"),
    });
    assert.equal(claimed.status, 200);
    assert.equal(claimed.body.taskId, tasks.taskId);
    const context = task + "/context?accessProfile=staff";
    const plan = await api(context, { headers: paired });
    assert.equal(plan.status, 200);
    assert.equal(plan.sourceHeader, false);
    assert.equal(plan.body.context.projection.display.currentStatus, "retired");
    assert.equal(plan.body.context.projection.display.proposedStatus, "active");
    const concealed = await api("/api/casework/v1/review-tasks/72529803-64e2-4e56-8813-396c7b5c97a1/context?accessProfile=staff", { headers: paired });
    assert.equal(concealed.status, 404);
    assert.equal(concealed.marker, null);
    const nonTarget = await api("/api/casework/v1/review-policies?accessProfile=staff", { headers: paired });
    assert.equal(nonTarget.status, 400, "Casework refuses source credentials on a non-target route");
    assert.equal(nonTarget.marker, null);

    const beforeExpired = (await observations()).body.caseworkCalls;
    assert(await evaluate("fetch('/session/sign-out', {method:'POST', redirect:'manual'}).then(() => true)"));
    const expired = await api(context, { headers: paired });
    assert.equal(expired.status, 401);
    assert.equal(expired.marker, "1");
    assert.equal(expired.body.code, "session.expired");
    assert.equal(expired.sourceHeader, false);
    assert.equal((await observations()).body.caseworkCalls, beforeExpired);
    await signIn();
    assert.equal((await api(context, { headers: paired })).status, 200);
    const decided = await api(task + "/decisions?accessProfile=staff", {
      method: "POST", headers: write(claimed.body.revision, "session-proof-approve"),
      body: JSON.stringify({ decision: { type: "approve", outcome: "approved" } }),
    });
    assert.equal(decided.status, 204);
    const terminal = await api(task + "?accessProfile=staff");
    assert.equal(terminal.status, 200);
    assert.equal(terminal.body.decidedByCaller, true);
    assert.equal(terminal.sourceHeader, false);

    const proof = (await observations()).body;
    assert(proof.paired >= 5);
    assert.equal(proof.bregCalls, 1);
    assert.equal(proof.paired, proof.sameHuman);
    assert.equal(proof.paired, proof.exactAudiences);
    assert.equal(proof.leaked, 0);
    const serviceLogs = await assertLogsCarryNoBearers(run.logs);
    console.log(JSON.stringify({ browser: "chromium", ...proof, serviceLogs }));
  } finally {
    socket?.close();
    browser.kill("SIGTERM");
  }
}

let run;
let started = false;
try {
  command("docker", ["image", "inspect", "--format", "{{.Id}}", image]);
  command("docker", ["run", "--pull=never", "--detach", "--rm", "--name", container,
    "--publish", "127.0.0.1::5432", "--env", "POSTGRES_PASSWORD", image],
  { ...minimalEnv, POSTGRES_PASSWORD: adminPassword });
  started = true;
  await until(() => {
    try { command("docker", ["exec", container, "pg_isready", "-h", "127.0.0.1"]); return true; }
    catch { return false; }
  }, "disposable PostgreSQL did not become ready");
  const binding = command("docker", ["port", container, "5432/tcp"]).trim();
  assert.match(binding, /^127\.0\.0\.1:\d+$/);
  environment.RSTACK_DEV_DATABASE_URL = "postgresql://postgres:" + adminPassword + "@" + binding + "/postgres?sslmode=disable";
  run = rstack("start", project, "--application-root", app, "--ttl", "10m");
  assert.equal(run.status, "ready");
  assert.match(run.application, /^http:\/\/127\.0\.0\.1:\d+$/);
  await driveBrowser(run);
} catch (error) {
  console.error(error.message);
  console.error("Fixture scratch directory " + tmp);
  process.exitCode = 1;
} finally {
  try {
    if (run?.run_id) rstack("stop", run.run_id);
  } finally {
    if (started) command("docker", ["stop", container]);
  }
}

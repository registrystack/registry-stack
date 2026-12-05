#!/usr/bin/env node
// Renders the deployment-specific inputs from identity-receipt.json and the
// kit's manifests. prepare-material.sh calls it. It writes a Helm values
// override and the kit's plain manifests with this deployment's issuer,
// namespaces, PostgreSQL host and required environment. It reads no secret
// value and prints none.
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const [receiptPath, kitDir, outputDir, agentCountText, frontGatewayPath] = process.argv.slice(2);
if (!receiptPath || !kitDir || !outputDir || !agentCountText || !frontGatewayPath) {
  throw new Error("usage: render-deployment.mjs RECEIPT KIT_DIR OUTPUT_DIR AGENT_COUNT FRONT_GATEWAY_ENVOY");
}
const agentCount = Number(agentCountText);
if (!Number.isSafeInteger(agentCount) || agentCount < 0) {
  throw new Error("agent count must be a non-negative integer");
}

// The kit's manifests carry these defaults. Each is replaced exactly.
const DEFAULT_NAMESPACE = "registry-identity-qualification";
const DEFAULT_HOST = "identity.registry-qualification.test";
const DEFAULT_POSTGRES_HOST = "registry-postgres.directory.svc.cluster.local";
const DEFAULT_POSTGRES_NAMESPACE = "directory";
const DEFAULT_CREDENTIAL_ENTRIES =
  "            - name: APP_KIT_CLIENT_SECRET\n" +
  "              valueFrom:\n" +
  "                secretKeyRef:\n" +
  "                  name: registry-identity-fixture-credentials\n" +
  "                  key: app-kit-client-secret\n" +
  "            - name: QUALIFICATION_OFFICER_PASSWORD\n" +
  "              valueFrom:\n" +
  "                secretKeyRef:\n" +
  "                  name: registry-identity-fixture-credentials\n" +
  "                  key: qualification-officer-password\n";

const namespace = process.env.IDENTITY_NAMESPACE;
const credentialsSecret = process.env.IDENTITY_CREDENTIALS_SECRET;
const postgresHost = process.env.POSTGRES_HOST;
const postgresNamespace = process.env.POSTGRES_NAMESPACE;

const receipt = JSON.parse(await readFile(receiptPath, "utf8"));

let issuerUrl;
try {
  issuerUrl = new URL(receipt.issuer);
} catch {
  issuerUrl = undefined;
}
if (!issuerUrl || issuerUrl.protocol !== "https:" || issuerUrl.origin !== receipt.issuer) {
  throw new Error("receipt issuer must be an HTTPS origin without a path or trailing slash");
}
const issuer = receipt.issuer;
const issuerHost = issuerUrl.hostname;

const environment = receipt.requiredEnvironment;
if (!Array.isArray(environment)) {
  throw new Error("receipt has no requiredEnvironment list");
}
for (const name of environment) {
  if (typeof name !== "string" || !/^[A-Z_][A-Z0-9_]*$/.test(name)) {
    throw new Error("receipt names an unsupported environment name");
  }
}
// One Secret key per variable: APP_KIT_CLIENT_SECRET reads app-kit-client-secret.
const secretKey = (name) => name.toLowerCase().replaceAll("_", "-");

function replaceExactly(file, text, needle, replacement, expected) {
  const count = text.split(needle).length - 1;
  if (count !== expected) {
    throw new Error(`${file}: expected exactly ${expected} match(es) of a kit default, found ${count}`);
  }
  return text.replaceAll(needle, replacement);
}

async function render(file, replacements) {
  let text = await readFile(path.join(kitDir, file), "utf8");
  for (const [needle, replacement, expected] of replacements) {
    text = replaceExactly(file, text, needle, replacement, expected);
  }
  await writeFile(path.join(outputDir, "manifests", file), text, { flag: "wx", mode: 0o600 });
}

await mkdir(path.join(outputDir, "manifests"), { mode: 0o700 });
await mkdir(path.join(outputDir, "helm"), { mode: 0o700 });

await render("edge.yaml", [
  [`namespace: ${DEFAULT_NAMESPACE}\n`, `namespace: ${namespace}\n`, 1],
  [`${DEFAULT_HOST}\n`, `${issuerHost}\n`, 2],
]);
await render("network-policy.yaml", [
  [`namespace: ${DEFAULT_NAMESPACE}\n`, `namespace: ${namespace}\n`, 2],
]);
// The generated front gateway file is mounted unedited. Its digest on the Pod
// template rolls the Pods when the file changes.
const frontGatewayDigest = createHash("sha256").update(await readFile(frontGatewayPath)).digest("hex");
await render("front-gateway.yaml", [
  [`namespace: ${DEFAULT_NAMESPACE}\n`, `namespace: ${namespace}\n`, 3],
  [
    `thunderid-service.${DEFAULT_NAMESPACE}.svc.cluster.local\n`,
    `thunderid-service.${namespace}.svc.cluster.local\n`,
    1,
  ],
  [
    "registrystack.org/front-gateway-sha256: unset\n",
    `registrystack.org/front-gateway-sha256: "${frontGatewayDigest}"\n`,
    1,
  ],
]);
await render("postgres-network-policy.yaml", [
  [`namespace: ${DEFAULT_POSTGRES_NAMESPACE}\n`, `namespace: ${postgresNamespace}\n`, 1],
  [
    `kubernetes.io/metadata.name: ${DEFAULT_NAMESPACE}\n`,
    `kubernetes.io/metadata.name: ${namespace}\n`,
    1,
  ],
]);
if (agentCount > 0) {
  const entries = environment
    .map(
      (name) =>
        `            - name: ${name}\n` +
        "              valueFrom:\n" +
        "                secretKeyRef:\n" +
        `                  name: ${credentialsSecret}\n` +
        `                  key: ${secretKey(name)}\n`,
    )
    .join("");
  const agentMount = (suffix) =>
    "            - name: agents\n" +
    `              mountPath: /opt/thunderid/bootstrap/80-registry-agent${suffix}.yaml\n` +
    `              subPath: agent${suffix}.yaml\n` +
    "              readOnly: true\n";
  const mounts = Array.from({ length: agentCount }, (_, i) => agentMount(i === 0 ? "" : `-${i + 1}`));
  await render("schema-bootstrap-job.yaml", [
    [`${DEFAULT_NAMESPACE}\n`, `${namespace}\n`, 2],
    [`/dev/tcp/${DEFAULT_POSTGRES_HOST}/5432`, `/dev/tcp/${postgresHost}/5432`, 1],
    [DEFAULT_CREDENTIAL_ENTRIES, entries, 1],
    [agentMount(""), mounts.join(""), 1],
  ]);
}

// JSON strings are valid YAML scalars, so every value is quoted safely.
const q = JSON.stringify;
const secretEnv = environment.length
  ? "\n" +
    environment
      .map(
        (name) =>
          `    - name: ${q(name)}\n` +
          `      secretName: ${q(credentialsSecret)}\n` +
          `      secretKey: ${q(secretKey(name))}\n` +
          "      optional: false\n",
      )
      .join("")
  : " []\n";
const database = ["config", "runtime_transient", "entity", "runtime_persistent"]
  .map((store) => `    ${store}:\n      postgres:\n        hostname: ${q(postgresHost)}\n`)
  .join("");
const values =
  "# Generated by prepare-material.sh from identity-receipt.json. Pass it after\n" +
  "# values.reference.yaml. Helm replaces each secretEnv list whole, so these\n" +
  "# lists name exactly the receipt's requiredEnvironment.\n" +
  "deployment:\n" +
  `  secretEnv:${secretEnv}` +
  "configuration:\n" +
  "  server:\n" +
  `    identifier: ${q(namespace)}\n` +
  `    publicUrl: ${q(issuer)}\n` +
  "  jwt:\n" +
  `    issuer: ${q(issuer)}\n` +
  "  database:\n" +
  database +
  "setup:\n" +
  `  secretEnv:${secretEnv}`;
await writeFile(path.join(outputDir, "helm", "values.deployment.yaml"), values, {
  flag: "wx",
  mode: 0o600,
});

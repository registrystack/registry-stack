// Linux test of Inji Mobile's Android verification and credential storage paths.
// The test supplies the native bridge, file system and storage primitives.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const home = process.env.INJI_STATUS_HOME;
const dependency = createRequire(path.join(home, "package.json"));
const ts = dependency("typescript");

const modules = {
  "react-native": {
    NativeModules: {
      VCVerifierModule: {
        getVerificationSummary(credential, format, purposes) {
          assert.equal(format, "dc+sd-jwt");
          assert.deepEqual(purposes, []);
          return JSON.parse(execFileSync(path.join(__dirname, "verify.sh"), process.argv.slice(3), {
            input: credential,
            stdio: ["pipe", "pipe", "inherit"],
          }));
        },
      },
    },
  },
  "react-native-fs": {
    DocumentDirectoryPath: process.cwd(),
    mkdir: (dir) => fs.mkdirSync(dir, { recursive: true }),
    readFile: fs.readFileSync,
    writeFile: fs.writeFileSync,
  },
  "react-native-mmkv-storage": {
    MMKVLoader: class {
      initialize() {
        return {
          setItem: (key, value) => fs.writeFileSync(key, value),
          getItem: (key) => fs.readFileSync(key, "utf8"),
        };
      }
    },
  },
  "shared/constants": { AuthorizationType: {}, isAndroid: () => true, isIOS: () => false },
  "shared/cryptoutil/cryptoUtil": {
    encryptJson: (_, data) => data,
    decryptJson: (_, data) => data,
    hmacSHA: (_, data) => createHash("sha256").update(data).digest("hex"),
  },
  "machines/backupAndRestore/backup/backupMachine": {
    BackupEvents: { DATA_BACKUP: () => ({ type: "DATA_BACKUP" }) },
  },
};

// Compile whole upstream modules, leaving unrelated UI and iOS imports inert.
function load(name) {
  const source = fs.readFileSync(`${home}/mobile/${name}.ts`, "utf8");
  const code = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
  }).outputText;
  function resolve(id) {
    if (id.startsWith(".")) id = path.join(path.dirname(name), id);
    if (Object.hasOwn(modules, id)) return modules[id];
    if (/^(xstate(\/.*)?|buffer|base64url|jwt-decode|@noble\/hashes\/sha2)$/.test(id)) return dependency(id);
    return {};
  }
  const exports = {};
  new Function("require", "exports", code)(resolve, exports);
  modules[name] = exports;
  return exports;
}

async function check(label) {
  const { VCFormat } = load("shared/VCFormat");
  load("shared/vcVerifier/VcVerifier");
  const { verifyCredential } = load("shared/vcjs/verifyCredential");
  const { VCMetadata } = load("shared/VCMetadata");
  load("shared/fileStorage");
  load("shared/storage");
  const store = load("machines/store");
  const { VCProcessor } = load("components/VC/common/VCProcessor");
  const { IssuersActions } = load("machines/Issuers/IssuersActions");
  const actions = IssuersActions(dependency("xstate/lib/model").createModel({}));
  const credential = fs.readFileSync("credential.txt", "utf8").trim();
  const format = VCFormat.dc_sd_jwt;
  const metadata = new VCMetadata({ id: "sample", format });
  const key = metadata.getVcKey();

  async function verify(bytes) {
    const result = await verifyCredential(bytes, format);
    assert.equal(result.isVerified, true);
    assert.equal(result.isRevoked, "FALSE");
    return result;
  }

  if (label === "valid") {
    const processedCredential = await VCProcessor.processForRendering({ credential }, format);
    assert.ok(processedCredential.fullResolvedPayload.status.status_list.uri);
    const data = await verify(credential);
    const vcMetadata = actions.setVerificationResult.assignment.vcMetadata({ vcMetadata: metadata }, { data });
    const event = actions.storeVerifiableCredentialData.event({
      vcMetadata,
      credentialWrapper: { format, verifiableCredential: { credential, processedCredential } },
    });
    assert.equal(event.type, "SET");
    await store.setItem(event.key, event.value, "");
  }

  const saved = await store.getItem(key, null, "");
  assert.ok(saved.verifiableCredential.credential === credential, "stored credential changed");
  assert.equal(saved.vcMetadata.isVerified, true);
  assert.ok(saved.verifiableCredential.processedCredential.fullResolvedPayload.status.status_list.uri);
  await verify(saved.verifiableCredential.credential);
  console.log(`   Inji Mobile ${label}: read back, verified, status unsupported, isRevoked=FALSE`);
}

check(process.argv[2]).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

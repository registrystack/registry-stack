// Product toolsets a tutorial journey runs against.
//
// A toolset puts the binaries under test on the reader's PATH, the way a
// reader has them after installing, and stops whatever long-running services
// the journey left behind, whether it passed or failed. This is the only
// product-specific code in the runner.

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { accessSync, closeSync, constants, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { chmod, copyFile, mkdir, readdir, stat, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { packageExamples } from '../generate-evidence-examples.mjs';
import { prepareManagedRstack } from '../managed-rstack.mjs';
import { stopGroup } from './background.mjs';

export class ToolsetError extends Error {}

function checkBinary(variable, path) {
  if (!isAbsolute(path)) throw new ToolsetError(`${variable} must be an absolute path: ${path}`);
  try {
    accessSync(path, constants.X_OK);
  } catch {
    throw new ToolsetError(`${variable} is not executable: ${path}`);
  }
}

// Runs cargo with args. On macOS, returns the directory holding the AWS-LC
// FIPS dylib the built binaries load at run time, which Cargo supplies only to
// the processes it launches itself; the build messages name it, and
// scripts/cargo_runtime_library_path.py reads them the way
// scripts/cargo-runtime-library-path.sh does for a reader's shell.
export function cargoBuild({ repoRoot, args, env = process.env, platform = process.platform }) {
  if (platform !== 'darwin') {
    const build = spawnSync('cargo', args, { cwd: repoRoot, stdio: 'inherit', env });
    if (build.status !== 0) throw new ToolsetError('cargo build failed');
    return undefined;
  }
  const build = spawnSync('cargo', [...args, '--message-format=json-render-diagnostics'], {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'inherit'],
    env,
    maxBuffer: 1 << 30,
  });
  const scratch = mkdtempSync(join(tmpdir(), 'tutorial-cargo-'));
  try {
    const messages = join(scratch, 'messages.json');
    writeFileSync(messages, build.stdout ?? '');
    const parser = join(repoRoot, 'scripts', 'cargo_runtime_library_path.py');
    if (build.status !== 0) {
      spawnSync('python3', [parser, '--render-diagnostics', messages], { stdio: ['ignore', 2, 'inherit'], env });
      throw new ToolsetError('cargo build failed');
    }
    const resolved = spawnSync('python3', [parser, messages], { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', env });
    if (resolved.status !== 0) throw new ToolsetError('could not find the AWS-LC FIPS runtime library of the build');
    return resolved.stdout.trim();
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// The tag a numbered release of this checkout's workspace version is built
// under, `v` and the [workspace.package] version of the root Cargo.toml. A
// binary built with it as REGISTRY_RELEASE_TAG reports that bare version
// (crates/registry-platform-buildinfo).
export function workspaceReleaseTag(repoRoot) {
  const manifest = readFileSync(join(repoRoot, 'Cargo.toml'), 'utf8');
  const version = /^\[workspace\.package\]$[^[]*?^version = "([^"]+)"$/mu.exec(manifest)?.[1];
  if (version === undefined) throw new ToolsetError(`${join(repoRoot, 'Cargo.toml')} has no [workspace.package] version`);
  return `v${version}`;
}

const quote = (value) => `'${value.replaceAll("'", `'\\''`)}'`;

// Serves each [name, path] binary by name from binDir. With a runtime library
// directory, each name is a wrapper that sets DYLD_FALLBACK_LIBRARY_PATH
// itself, because macOS drops that variable whenever a protected binary such
// as /bin/sh or /usr/bin/env starts a process.
export async function serveBinaries(binDir, entries, libraryDir) {
  await mkdir(binDir, { recursive: true });
  for (const [name, path] of entries) {
    const served = join(binDir, name);
    let executable = path;
    if (!libraryDir) {
      const binary = realpathSync(path);
      const parent = dirname(binary);
      const libraries = readdirSync(parent, { withFileTypes: true })
        .filter((file) => /^libaws_lc_fips_[A-Za-z0-9_]+\.dylib$/u.test(file.name));
      if (libraries.length === 0) {
        await symlink(path, served);
        continue;
      }

      // Match the native session's freeze input and keep loader-relative
      // dependencies beside the executable that owns them.
      const bundles = join(binDir, '.bundles');
      const bundle = join(bundles, name);
      await mkdir(bundles, { recursive: true, mode: 0o700 });
      await mkdir(bundle, { mode: 0o700 });
      for (const library of libraries) {
        if (!library.isFile()) throw new ToolsetError(`release runtime library must be a regular file: ${join(parent, library.name)}`);
        await copyFile(join(parent, library.name), join(bundle, library.name));
      }
      executable = join(bundle, name);
      await copyFile(binary, executable);
    }
    const environment = libraryDir
      ? `DYLD_FALLBACK_LIBRARY_PATH=${quote(libraryDir)}\${DYLD_FALLBACK_LIBRARY_PATH:+:\$DYLD_FALLBACK_LIBRARY_PATH}\nexport DYLD_FALLBACK_LIBRARY_PATH\n`
      : '';
    await writeFile(served, `#!/bin/sh\n${environment}exec ${quote(executable)} "$@"\n`);
    await chmod(served, 0o755);
  }
}

// A product toolset: its binaries, built from this checkout unless every one
// of their variables names an exact candidate or released binary, served by
// name from binDir; and its local development sessions, stopped in the order
// given when the journey ends, each with the arguments stopArgs gives for its
// project directory. With devRuns, the journey's `rstack dev` runs keep their
// state in a directory of the journey's own, and each is stopped when it ends.
function productToolset({
  label,
  binaries,
  cargoArgs,
  profileVariable,
  targetName,
  sessions = [],
  devRuns = false,
  managedComponents,
  stopArgs = (project) => ['dev', 'stop', project, '--remove'],
  buildEnv = () => ({}),
  ...rest
}) {
  const candidates = managedComponents === undefined ? binaries : [...binaries, ['rstack', 'RSTACK_BIN']];
  const variables = candidates.map(([, variable]) => variable);
  return {
    ...rest,
    buildEnv,

    // Returns the variables the journey's environment adds, if any.
    async prepare({ repoRoot, binDir, workRoot }) {
      const given = candidates.map(([, variable]) => process.env[variable] || undefined);
      if (given.some(Boolean) && !given.every(Boolean)) {
        const names = variables.length > 2 ? `${variables.slice(0, -1).join(', ')}, and ${variables.at(-1)}` : variables.join(' and ');
        const neither = variables.length > 2 ? 'none of them' : 'neither';
        throw new ToolsetError(`set ${names}, or ${neither} to build from source`);
      }
      let paths = given;
      let libraryDir = process.env.REGISTRY_CARGO_RUNTIME_LIBRARY_PATH || undefined;
      if (!given[0]) {
        const profile = process.env[profileVariable] ?? 'ci';
        if (!['ci', 'release'].includes(profile)) {
          throw new ToolsetError(`unsupported tutorial Cargo profile: ${profile} (expected ci or release)`);
        }
        const targetDir = join(repoRoot, 'target', targetName);
        try {
          libraryDir = cargoBuild({
            repoRoot,
            args: ['build', '--locked', '--profile', profile, ...cargoArgs, '--bins'],
            env: { ...process.env, ...buildEnv(repoRoot), CARGO_TARGET_DIR: targetDir },
          });
        } catch (error) {
          if (error instanceof ToolsetError) throw new ToolsetError(`building ${label} failed: ${error.message}`);
          throw error;
        }
        paths = candidates.map(([name, , output = name]) => join(targetDir, profile, output));
      } else if (libraryDir !== undefined && (!isAbsolute(libraryDir) || !statSync(libraryDir).isDirectory())) {
        throw new ToolsetError(`REGISTRY_CARGO_RUNTIME_LIBRARY_PATH must name an absolute directory: ${libraryDir}`);
      }
      candidates.forEach(([, variable], i) => checkBinary(variable, paths[i]));
      await serveBinaries(binDir, binaries.map(([name], i) => [name, paths[i]]), libraryDir);
      if (managedComponents !== undefined) {
        const exact = Object.fromEntries(candidates.map(([name], i) => [name, paths[i]]));
        const components = Object.fromEntries(
          Object.entries(managedComponents).map(([name, spec]) => [
            name,
            {
              entrypoint: spec.entrypoint,
              binaries: Object.fromEntries(spec.binaries.map((binary) => [binary, exact[binary]])),
            },
          ]),
        );
        await prepareManagedRstack({ repoRoot, workRoot, binDir, rstackBin: exact.rstack, components, libraryDir });
      }
      if (!devRuns) return {};
      const stateDir = join(workRoot, 'rstack-dev');
      await mkdir(stateDir, { mode: 0o700 });
      return { RSTACK_DEV_STATE_DIR: stateDir };
    },

    // Stop every local development session the journey started and reclaim
    // its container and volume, if it has one. A journey that fails halfway
    // leaves its sessions running, and deleting the reader directory alone
    // would orphan them. Stopping is idempotent. A session state file the
    // checkout copy carried in and the journey never rewrote (inherited maps
    // its path to the modification time it had) belongs to a committed example,
    // not to a session the journey started, so it is left alone. Returns false
    // when a session could not be stopped, so its project is kept for a second
    // attempt.
    async teardown({ readerDir, binDir, inherited = new Map() }) {
      let entries;
      try {
        entries = await readdir(readerDir, { recursive: true });
      } catch (error) {
        if (error.code === 'ENOENT') return true;
        throw error;
      }
      let stoppedAll = true;
      if (devRuns) {
        const stateDir = join(dirname(readerDir), 'rstack-dev');
        let runs = [];
        try {
          runs = (await readdir(stateDir, { withFileTypes: true })).filter((entry) => entry.isDirectory() && /^[0-9a-f]{32}$/u.test(entry.name));
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
        for (const { name: run } of runs) {
          const stop = spawnSync(join(binDir, 'rstack'), ['dev', 'stop', run], {
            encoding: 'utf8',
            env: { ...process.env, RSTACK_DEV_STATE_DIR: stateDir },
          });
          if (stop.status === 0) {
            console.log(`stopped the rstack dev run ${run}`);
          } else {
            console.error(`could not stop the rstack dev run ${run}:\n${stop.stdout}${stop.stderr}`);
            stoppedAll = false;
          }
        }
      }
      for (const [tool, state] of sessions) {
        for (const entry of entries.filter((path) => path.endsWith(state)).sort()) {
          if (inherited.get(entry) === (await stat(join(readerDir, entry))).mtimeMs) continue;
          const project = dirname(dirname(dirname(join(readerDir, entry))));
          const stop = spawnSync(join(binDir, tool), stopArgs(project), { encoding: 'utf8' });
          if (stop.status === 0) {
            console.log(`stopped the local development session in ${project}`);
          } else {
            console.error(`could not stop the local development session in ${project}:\n${stop.stdout}${stop.stderr}`);
            stoppedAll = false;
          }
        }
      }
      return stoppedAll;
    },
  };
}

// The unified client packages a reader installs from npm and PyPI at the
// registry's exact version, assembled from this checkout instead and served
// under their published names, so the page's own install commands run
// unchanged:
//
// - npm resolves the packages' scopes from serveNpmPackages, a registry on a
//   loopback port that serves only the packed tarballs, through the
//   npm_config_<scope>:registry variable, with an npm cache of the journey's
//   own. Every other package still comes from the reader's registry.
// - uv and pip install the matching wheel from this directory with index
//   access disabled, including when a tutorial creates its own environment.
//
// REGISTRY_CLIENT_PACKAGES_DIR names a directory a previous
// release/scripts/assemble-registry-client-packages.py run filled. Without
// it, assembleClientPackages builds the selected Node bindings and the Python
// wheel the way that script's prerequisites describe, once per run of the
// runner. On macOS the assembly bundles the AWS-LC FIPS dylib the bindings
// load into each package, so an installed package needs no library path, as
// a released one needs none.
const ASSEMBLE = 'release/scripts/assemble-registry-client-packages.py';
const CLIENT_PRODUCTS = ['discovery', 'evidence', 'breg', 'casework', 'messaging', 'scheduling', 'coordinator'];

// Serve every npm package packed in dir, as an npm registry on a loopback
// port: each package document lists the versions found, and a tarball is
// served at the address its document names. Resolves to { url, scopes,
// close }.
export async function serveNpmPackages(dir) {
  const tarballs = readdirSync(dir).filter((name) => name.endsWith('.tgz')).sort();
  if (tarballs.length === 0) throw new ToolsetError(`no npm package in ${dir}; assemble one with ${ASSEMBLE}`);
  const documents = new Map();
  const server = createServer((request, response) => {
    const path = decodeURIComponent(new URL(request.url, 'http://registry').pathname).slice(1);
    const tarball = path.startsWith('-/') ? path.slice(2) : undefined;
    if (tarball !== undefined && tarballs.includes(tarball)) {
      response.writeHead(200, { 'content-type': 'application/octet-stream' });
      response.end(readFileSync(join(dir, tarball)));
    } else if (documents.has(path)) {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(documents.get(path)));
    } else {
      response.writeHead(404, { 'content-type': 'application/json' });
      response.end('{"error":"not found"}');
    }
  });
  await new Promise((resolvePromise, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolvePromise);
  });
  const url = `http://127.0.0.1:${server.address().port}/`;
  const close = () => new Promise((resolvePromise) => server.close(() => resolvePromise()));
  try {
    for (const tarball of tarballs) {
      const read = spawnSync('tar', ['-xzOf', join(dir, tarball), 'package/package.json'], { encoding: 'utf8' });
      if (read.status !== 0) throw new ToolsetError(`could not read the manifest of ${join(dir, tarball)}:\n${read.stderr}`);
      const manifest = JSON.parse(read.stdout);
      const bytes = readFileSync(join(dir, tarball));
      const document = documents.get(manifest.name) ?? { name: manifest.name, 'dist-tags': {}, versions: {} };
      document.versions[manifest.version] = {
        ...manifest,
        dist: {
          tarball: `${url}-/${tarball}`,
          integrity: `sha512-${createHash('sha512').update(bytes).digest('base64')}`,
          shasum: createHash('sha1').update(bytes).digest('hex'),
        },
      };
      document['dist-tags'].latest = manifest.version;
      documents.set(manifest.name, document);
    }
  } catch (error) {
    await close();
    throw error;
  }
  const scopes = [...new Set([...documents.keys()].filter((name) => name.startsWith('@')).map((name) => name.split('/')[0]))];
  return { url, scopes, close };
}

// The variables that send npm to a served registry for its scopes, with a
// cache of the journey's own. A page's npm install neither audits nor asks
// for funding, so the gate calls no public npm endpoint for either.
export function npmEnvironment(registry, cache) {
  const env = { npm_config_cache: cache, npm_config_audit: 'false', npm_config_fund: 'false' };
  for (const scope of registry.scopes) env[`npm_config_${scope}:registry`] = registry.url;
  return env;
}

// Run steps one after another. A step is a description and what spawn takes.
// With a log file, the output of the steps goes there.
async function runSteps(steps, log) {
  const file = log === undefined ? undefined : openSync(log, 'a');
  try {
    for (const [description, command, args, options] of steps) {
      if (file === undefined) console.log(`# ${description}`);
      else writeFileSync(file, `# ${description}\n`);
      await new Promise((resolvePromise, reject) => {
        const child = spawn(command, args, { stdio: ['ignore', file ?? 'inherit', file ?? 'inherit'], ...options });
        child.once('error', (error) => reject(new ToolsetError(`building the client packages failed: ${description}: ${error.message}`)));
        child.once('close', (code) => {
          if (code === 0) resolvePromise();
          else reject(new ToolsetError(`building the client packages failed: ${description}`));
        });
      });
    }
  } finally {
    if (file !== undefined) closeSync(file);
  }
}

// Run two lists of steps at once. The second one writes to the log file, which
// is printed once both have ended, so their lines do not mix. A failure waits
// for the other list, so no build outlives this call.
export async function runTogether(shown, logged, log) {
  const results = await Promise.allSettled([runSteps(shown), runSteps(logged, log)]);
  process.stdout.write(readFileSync(log));
  const failed = results.find((result) => result.status === 'rejected');
  if (failed !== undefined) throw failed.reason;
}

// Build and assemble the client packages from this checkout into a directory
// removed when the runner exits. The Node bindings and the Python wheels
// build in separate Cargo target directories, because the macOS assembly
// takes the one AWS-LC FIPS dylib each target directory holds, and the two
// profiles build it differently. They share nothing else, so they build at
// once.
let assembled;
async function assembleClientPackages(repoRoot) {
  if (assembled !== undefined) return assembled;
  const targetRoot = join(repoRoot, 'target', 'breg-tutorial-client');
  const nodeTarget = join(targetRoot, 'node');
  const pythonTarget = join(targetRoot, 'python');
  const maturinEnv = join(targetRoot, 'maturin');
  const maturinPython = join(maturinEnv, 'bin', 'python');
  const output = mkdtempSync(join(tmpdir(), 'tutorial-client-packages-'));
  process.once('exit', () => rmSync(output, { recursive: true, force: true }));
  // The macOS packages are built for the deployment floor the release
  // assembly checks.
  const env = { ...process.env, MACOSX_DEPLOYMENT_TARGET: '11.0' };
  const darwin = process.platform === 'darwin';
  const assemble = (artifacts, target, args) => [
    join(repoRoot, ASSEMBLE),
    '--artifacts',
    artifacts,
    '--include-casework',
    '--include-messaging',
    '--include-scheduling',
    '--output-dir',
    output,
    '--work-dir',
    join(output, `staging-${artifacts}`),
    ...(darwin ? ['--macos-library-root', target] : []),
    ...args,
  ];
  const node = CLIENT_PRODUCTS.flatMap((product) => {
    const binding = join(repoRoot, 'crates', `registry-${product}-client-node`);
    return [
      [`install the ${product} Node binding's build tools`, 'npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: binding, env }],
      [`build the ${product} Node binding`, 'npm', ['run', 'build:debug'], { cwd: binding, env: { ...env, CARGO_TARGET_DIR: nodeTarget } }],
    ];
  });
  node.push(['assemble the Node packages', 'python3', assemble('node', nodeTarget, []), { cwd: repoRoot, env }]);
  const python = [
    ['make the maturin environment', 'uv', ['venv', '--allow-existing', '--quiet', maturinEnv], { cwd: repoRoot, env }],
    [
      'install the pinned maturin',
      'uv',
      ['pip', 'install', '--quiet', '--python', maturinPython, '--require-hashes', '--requirement', join(repoRoot, 'release', 'requirements', 'maturin-1.9.6.txt')],
      { cwd: repoRoot, env },
    ],
    [
      'build and assemble the Python wheel',
      'python3',
      assemble('python', pythonTarget, [
        '--python-profile',
        'ci',
        '--maturin',
        join(maturinEnv, 'bin', 'maturin'),
        ...(darwin ? [] : ['--zig-python', maturinPython]),
      ]),
      { cwd: repoRoot, env: { ...env, CARGO_TARGET_DIR: pythonTarget } },
    ],
  ];
  await runTogether(node, python, join(output, 'python.log'));
  assembled = output;
  return assembled;
}

async function clientPackages(repoRoot) {
  const given = process.env.REGISTRY_CLIENT_PACKAGES_DIR || undefined;
  if (given === undefined) return assembleClientPackages(repoRoot);
  if (!isAbsolute(given)) throw new ToolsetError(`REGISTRY_CLIENT_PACKAGES_DIR must be an absolute path: ${given}`);
  if (!existsSync(given) || !statSync(given).isDirectory()) {
    throw new ToolsetError(`REGISTRY_CLIENT_PACKAGES_DIR is not a directory: ${given}; assemble one with ${ASSEMBLE}`);
  }
  return given;
}

// A fence that installs the unified client packages.
const CLIENT_INSTALLS = /registry-stack-client[=@\s"']|@registrystack\/client(?:-node)?[@\s"']/u;

// The environment that serves the client packages to a journey whose steps
// install them, and the function that stops serving them. A journey that
// installs none needs no packages and gets no variables.
export async function clientEnvironment(steps, repoRoot, workRoot) {
  const installsClients = steps.some((step) => step.kind === 'run' && CLIENT_INSTALLS.test(step.code));
  if (!installsClients) return { env: {}, close: async () => {} };
  const packages = await clientPackages(repoRoot);
  const registry = await serveNpmPackages(packages);
  return {
    env: {
      ...npmEnvironment(registry, join(workRoot, 'npm-cache')),
      PIP_NO_INDEX: '1',
      PIP_FIND_LINKS: packages,
      UV_NO_INDEX: '1',
      UV_FIND_LINKS: packages,
    },
    close: registry.close,
  };
}

// Serve BReg and its operator tool by name for the rstack development runner.
const bregProduct = productToolset({
  label: 'breg and bregctl',
  // A page whose sh fences match this runs the toolset, so its gate must
  // cover it (tutorial-runner/gate.mjs). Project and state paths such as
  // tutorial-work/breg names no command, and neither does a value such as
  // serviceKind=breg.
  commands: /(^|[^\w./=-])(bregctl|breg)([^\w./-]|$)|(^|\s)rstack\s+breg(?:\s|$)/mu,
  binaries: [
    ['breg', 'BREG_BIN'],
    ['bregctl', 'BREGCTL_BIN'],
  ],
  cargoArgs: ['-p', 'registry-breg', '--features', 'registry-breg/runtime', '-p', 'registry-bregctl', '-p', 'registry-rstack'],
  profileVariable: 'BREG_TUTORIAL_CARGO_PROFILE',
  targetName: 'breg-tutorial-source',
  devRuns: true,
  managedComponents: { breg: { entrypoint: 'bregctl', binaries: ['bregctl', 'breg'] } },
  // A reader installs the client packages at the version `breg --version`
  // reports, and the journey's packages are assembled at the workspace
  // version, so the binaries report it as a release of it would.
  buildEnv: (repoRoot) => ({ REGISTRY_RELEASE_TAG: workspaceReleaseTag(repoRoot) }),
});

let closeClients = async () => {};
const breg = {
  ...bregProduct,

  // A journey whose fences match this installs the unified client packages.
  clients: CLIENT_INSTALLS,

  async prepare(context) {
    const productEnv = await bregProduct.prepare(context);
    const { env, close } = await clientEnvironment(context.steps ?? [], context.repoRoot, context.workRoot);
    closeClients = close;
    return { ...productEnv, ...env };
  },

  async teardown(context) {
    const stoppedAll = await bregProduct.teardown(context);
    await closeClients();
    closeClients = async () => {};
    return stoppedAll;
  },
};

// Registry Casework: casework and caseworkctl, with breg and bregctl because
// a Casework journey may review work a local registry holds. Its local runs
// are `rstack dev` runs, which resolve the product binaries from the managed
// install and keep their state in the journey's own directory.
const casework = productToolset({
  label: 'casework, caseworkctl, breg, and bregctl',
  commands: /(^|[^\w./=-])(caseworkctl|casework)([^\w./-]|$)|(^|\s)rstack\s+casework(?:\s|$)/mu,
  includes: ['breg'],
  binaries: [
    ['casework', 'CASEWORK_BIN'],
    ['caseworkctl', 'CASEWORKCTL_BIN'],
    ['breg', 'BREG_BIN'],
    ['bregctl', 'BREGCTL_BIN'],
  ],
  cargoArgs: ['-p', 'registry-casework', '-p', 'registry-caseworkctl', '-p', 'registry-breg', '--features', 'registry-breg/runtime', '-p', 'registry-bregctl', '-p', 'registry-rstack'],
  profileVariable: 'CASEWORK_TUTORIAL_CARGO_PROFILE',
  targetName: 'casework-tutorial-source',
  managedComponents: {
    breg: { entrypoint: 'bregctl', binaries: ['bregctl', 'breg'] },
    casework: { entrypoint: 'caseworkctl', binaries: ['caseworkctl', 'casework'] },
  },
  devRuns: true,
});

// Registry Coordinator's reviewed-notice journey composes the three product
// runtimes it actually calls. Its example-owned session helper owns teardown;
// the ordinary product-session sweep remains as an idempotent fallback when a
// reader interrupts startup before the helper records readiness.
// The source gate uses the published Messaging image pinned below. A release
// rehearsal may supply its own exact image.
const COORDINATOR_MESSAGING_IMAGE = 'ghcr.io/registrystack/messaging@sha256:2f0c0613fbf9843484d158f1c69496a6806b1b23f624d484cb4488a5abf5c49f';

export function coordinatorTutorialEnvironment(repoRoot, packages, image = process.env.COORDINATOR_TUTORIAL_MESSAGING_IMAGE ?? COORDINATOR_MESSAGING_IMAGE) {
  if (!/^ghcr\.io\/registrystack\/messaging@sha256:[0-9a-f]{64}$/u.test(image)) {
    throw new ToolsetError('Coordinator tutorial Messaging image requires an exact published digest');
  }
  const version = workspaceReleaseTag(repoRoot).slice(1);
  const wheels = readdirSync(packages).filter((name) => name.startsWith(`registry_stack_client-${version}-`) && name.endsWith('.whl'));
  if (wheels.length !== 1) throw new ToolsetError(`provide exactly one host wheel for registry-stack-client ${version} in ${packages}`);
  return {
    REGISTRY_STACK_VERSION: version,
    REGISTRY_STACK_CLIENT: join(packages, wheels[0]),
    MESSAGING_IMAGE: image,
  };
}

const coordinatorProduct = productToolset({
  label: 'coordinator, BReg, Casework, and Messaging',
  commands: /(^|[^\w./=-])(coordinatorctl|coordinator|reviewed-notice-input)([^\w./-]|$)|products\/coordinator\/examples\/reviewed-notice\/session\.py/mu,
  includes: ['breg', 'casework'],
  binaries: [
    ['rstack', 'RSTACK_BIN'],
    ['coordinator', 'COORDINATOR_BIN'],
    ['coordinatorctl', 'COORDINATORCTL_BIN'],
    ['breg', 'BREG_BIN'],
    ['bregctl', 'BREGCTL_BIN'],
    ['casework', 'CASEWORK_BIN'],
    ['caseworkctl', 'CASEWORKCTL_BIN'],
  ],
  cargoArgs: [
    '-p', 'registry-rstack',
    '-p', 'registry-coordinator',
    '-p', 'registry-breg', '--features', 'registry-breg/runtime', '-p', 'registry-bregctl',
    '-p', 'registry-casework', '-p', 'registry-caseworkctl',
  ],
  profileVariable: 'COORDINATOR_TUTORIAL_CARGO_PROFILE',
  targetName: 'coordinator-tutorial-source',
  sessions: [
    ['caseworkctl', '.casework/dev/state.json'],
  ],
  devRuns: true,
});

function reviewedNoticeSessionDir(readerDir) {
  return join(readerDir, 'tutorial-work', 'reviewed-notice');
}

const coordinator = {
  ...coordinatorProduct,

  async prepare(context) {
    const devEnv = await coordinatorProduct.prepare(context);
    const packages = await clientPackages(context.repoRoot);
    return {
      ...devEnv,
      COORDINATOR_TUTORIAL_BIN_DIR: context.binDir,
      REVIEWED_NOTICE_SESSION_DIR: reviewedNoticeSessionDir(context.readerDir),
      ...coordinatorTutorialEnvironment(context.repoRoot, packages),
    };
  },

  async teardown(context) {
    let helperStopped = true;
    const sessionDir = reviewedNoticeSessionDir(context.readerDir);
    if (existsSync(join(sessionDir, 'session.json'))) {
      const helper = join(context.readerDir, 'products', 'coordinator', 'examples', 'reviewed-notice', 'session.py');
      const stateDir = join(dirname(context.readerDir), 'rstack-dev');
      const stop = spawnSync('python3', [helper, 'stop', '--session-dir', sessionDir], {
        encoding: 'utf8',
        env: { ...process.env, RSTACK_DEV_STATE_DIR: stateDir },
      });
      if (stop.status !== 0) {
        console.error(`could not stop the reviewed-notice session:\n${stop.stdout}${stop.stderr}`);
        helperStopped = false;
      } else {
        console.log('stopped the reviewed-notice tutorial session');
      }
    }
    const productSessionsStopped = await coordinatorProduct.teardown(context);
    return helperStopped && productSessionsStopped;
  },
};

// Registry Discovery: discovery and discoveryctl. A page serves the index
// from a background fence, which the runner stops itself, so there is no
// local development session to stop here.
const discovery = productToolset({
  label: 'discovery and discoveryctl',
  // Not the discovery-project directory or the products/discovery/ paths a
  // page names.
  commands: /(^|[^\w./=-])(discoveryctl|discovery)([^\w./-]|$)/mu,
  binaries: [
    ['discovery', 'DISCOVERY_BIN'],
    ['discoveryctl', 'DISCOVERYCTL_BIN'],
  ],
  cargoArgs: ['-p', 'registry-discovery', '-p', 'registry-discoveryctl', '-p', 'registry-rstack'],
  profileVariable: 'DISCOVERY_TUTORIAL_CARGO_PROFILE',
  targetName: 'discovery-tutorial-source',
  managedComponents: { discovery: { entrypoint: 'discoveryctl', binaries: ['discoveryctl', 'discovery'] } },
  sessions: [],
});

// Registry Scheduling: scheduling and schedulingctl. A page authors and
// checks a project offline with schedulingctl; there is no local development
// session to stop here.
const scheduling = productToolset({
  label: 'scheduling and schedulingctl',
  // Not the ./scheduling project directory or the scheduling.yaml a page
  // names.
  commands: /(^|[^\w./=-])(schedulingctl|scheduling)([^\w./-]|$)/mu,
  binaries: [
    ['scheduling', 'SCHEDULING_BIN'],
    ['schedulingctl', 'SCHEDULINGCTL_BIN'],
  ],
  cargoArgs: ['-p', 'registry-scheduling', '-p', 'registry-schedulingctl'],
  profileVariable: 'SCHEDULING_TUTORIAL_CARGO_PROFILE',
  targetName: 'scheduling-tutorial-source',
  sessions: [],
});

// Evidence: evidence, evidencectl, and evidence-oid4vci. Three things a reader
// sets up themselves are set up here instead:
//
// - The example projects a reader downloads from the site are packaged from
//   products/evidence/examples into the reader's starting directory as
//   evidence-examples.tar.gz, by the same generator the site build runs.
// - The Python client package a reader installs with pip is unpacked from
//   REGISTRY_CLIENT_PY_WHEEL, a wheel assembled from this checkout with
//   release/scripts/assemble-registry-client-packages.py, onto PYTHONPATH.
//   The package declares no dependencies, so unpacking is enough, and its
//   bindings are built for the stable ABI, so it imports under any CPython.
// - The FHIR server a page reads is replaced by the sanitized local mock in
//   fixtures/fhir-tutorial-mock.py, at FHIR_TUTORIAL_TEST_BASE_URL, for every
//   journey.
//
// EVIDENCE_OID4VCI_BIN names the served evidence-oid4vci for the
// interoperability checks, which also take EVIDENCE_OID4VCI_INTEROP_TEST_BIN
// from the environment when it names a prebuilt interoperability test.
const FHIR_MOCK = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/fhir-tutorial-mock.py');
const FHIR_BASE_URL = 'http://127.0.0.1:8003';
const FHIR_READY_TIMEOUT_MS = 30_000;
const WHEEL_HINT = 'release/scripts/assemble-registry-client-packages.py';
const PYTHON_CLIENT = /(^|\s)(from|import)\s+registry_client(?:\.|\s|$)/mu;

function clientWheel() {
  const wheel = process.env.REGISTRY_CLIENT_PY_WHEEL ?? '';
  if (wheel === '') throw new ToolsetError(`REGISTRY_CLIENT_PY_WHEEL is unset: name a client wheel assembled with ${WHEEL_HINT}`);
  if (!isAbsolute(wheel)) throw new ToolsetError(`REGISTRY_CLIENT_PY_WHEEL must be an absolute path: ${wheel}`);
  if (!existsSync(wheel) || !statSync(wheel).isFile()) {
    throw new ToolsetError(`client wheel not found: ${wheel}; assemble one with ${WHEEL_HINT}`);
  }
  return wheel;
}

// Start the FHIR mock in its own process group and wait until it answers.
// Returns its process group.
async function startFhirMock(workRoot) {
  const log = join(workRoot, 'fhir-tutorial-mock.log');
  const fd = openSync(log, 'w');
  const child = spawn('python3', [FHIR_MOCK], { detached: true, stdio: ['ignore', fd, fd] });
  closeSync(fd);
  const failed = async (why) => {
    await stopGroup(child.pid);
    return new ToolsetError(`the FHIR tutorial mock ${why}:\n${readFileSync(log, 'utf8')}`);
  };
  const deadline = Date.now() + FHIR_READY_TIMEOUT_MS;
  for (;;) {
    if (child.exitCode !== null || child.signalCode !== null) throw await failed(`ended before ${FHIR_BASE_URL} answered`);
    try {
      const response = await fetch(`${FHIR_BASE_URL}/healthz`, { signal: AbortSignal.timeout(2000) });
      if (response.ok) break;
    } catch {
      // Not answering yet: the mock may still be starting.
    }
    if (Date.now() > deadline) throw await failed(`did not answer within ${FHIR_READY_TIMEOUT_MS / 1000} seconds`);
    await sleep(100);
  }
  // Another process may hold the port and have answered in its place.
  await sleep(100);
  if (child.exitCode !== null || child.signalCode !== null) throw await failed(`could not serve ${FHIR_BASE_URL}`);
  return child.pid;
}

const evidenceProduct = productToolset({
  label: 'evidence, evidencectl, and evidence-oid4vci',
  // Not a path such as .evidence/dev, which a page may name; but a page that
  // runs Evidence's own checks from a checkout runs Evidence.
  commands: /(^|[^\w./=-])(evidencectl|evidence-oid4vci|evidence)([^\w./-]|$)|(^|\s)rstack\s+evidence(?:\s|$)|(^|\s)products\/evidence\/scripts\//mu,
  binaries: [
    ['evidence', 'EVIDENCE_BIN'],
    ['evidencectl', 'EVIDENCECTL_BIN'],
    ['evidence-oid4vci', 'EVIDENCE_OID4VCI_BIN'],
  ],
  cargoArgs: ['-p', 'registry-evidence', '-p', 'registry-evidencectl', '-p', 'registry-evidence-oid4vci', '-p', 'registry-rstack'],
  profileVariable: 'EVIDENCE_TUTORIAL_CARGO_PROFILE',
  targetName: 'evidence-tutorial-source',
  managedComponents: { evidence: { entrypoint: 'evidencectl', binaries: ['evidencectl', 'evidence', 'evidence-oid4vci'] } },
  devRuns: true,
});

let fhirMock;
const evidence = {
  ...evidenceProduct,

  async prepare({ repoRoot, binDir, workRoot, readerDir, steps = [] }) {
    const needsPythonClient = steps.some((step) =>
      (step.kind === 'run' && PYTHON_CLIENT.test(step.code)) ||
      (step.kind === 'file' && PYTHON_CLIENT.test(step.text)) ||
      // An application from the example archive imports the client outside the page.
      (step.kind === 'skip' && /\bregistry-stack-client==/u.test(step.code)),
    );
    const wheel = needsPythonClient ? clientWheel() : undefined;
    const devEnv = await evidenceProduct.prepare({ repoRoot, binDir, workRoot });
    await packageExamples(join(repoRoot, 'products/evidence/examples'), join(readerDir, 'evidence-examples.tar.gz'));
    let pythonPath;
    if (wheel !== undefined) {
      const clientPackage = join(workRoot, 'client-package');
      const unpack = spawnSync('python3', ['-m', 'zipfile', '-e', wheel, clientPackage], { encoding: 'utf8' });
      if (unpack.status !== 0) throw new ToolsetError(`could not unpack ${wheel}:\n${unpack.stderr}`);
      pythonPath = process.env.PYTHONPATH ? `${clientPackage}:${process.env.PYTHONPATH}` : clientPackage;
    }
    fhirMock = await startFhirMock(workRoot);
    return {
      ...devEnv,
      ...(pythonPath === undefined ? {} : { PYTHONPATH: pythonPath }),
      EVIDENCE_OID4VCI_BIN: join(binDir, 'evidence-oid4vci'),
      FHIR_TUTORIAL_TEST_BASE_URL: FHIR_BASE_URL,
    };
  },

  async teardown(context) {
    const stoppedAll = await evidenceProduct.teardown(context);
    if (fhirMock !== undefined) await stopGroup(fhirMock);
    fhirMock = undefined;
    return stoppedAll;
  },
};

// No product binaries: the journey runs against what is already on PATH.
const none = {
  async prepare() {
    return {};
  },
  async teardown() {
    return true;
  },
};

export const TOOLSETS = { breg, casework, coordinator, discovery, evidence, scheduling, none };

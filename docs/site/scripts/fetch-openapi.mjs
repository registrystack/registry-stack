// Build-time OpenAPI fetch-at-ref (Wave 4, Phase B).
//
// Sources each product's OpenAPI spec from the sibling repo at the pinned ref
// declared in src/data/repo-docs.yaml, instead of relying on a hand-copied
// snapshot. The fetched specs land in openapi/<id>.openapi.json, which is what
// redocly.yaml (`npm run check:openapi`) and the starlight-openapi plugin read.
// The specs are a build artifact pinned to the same ref the docs pipeline uses,
// so the rendered API reference always matches the pulled product docs.
//
// Resolution mirrors scripts/sync-repo-docs.mjs: prefer the sibling checkout
// (extracting the spec at the pinned ref via `git show <ref>:<path>` so dev and
// CI builds are reproducible), otherwise shallow-clone the remote at the ref.
//
// No silent failures: a repo with no spec mapping is skipped explicitly with a
// warning; a missing ref, a missing spec at the ref, or invalid JSON fails the
// build loudly.

import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { access } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import YAML from 'yaml';
import {
  applyDocsetRefs,
  filterRepoDocsForDocset,
  getDocset,
  loadDocsets,
  selectedDocsetId,
  usesCheckedOutCandidate,
} from './docsets.mjs';
import { fetchRefWithRetry } from './git-fetch-retry.mjs';
import { projectOpenApiForRenderer } from './openapi-renderer.mjs';

const run = promisify(execFile);

const root = process.cwd();
const dataDir = resolve(root, 'src/data');
const openapiDir = resolve(root, 'openapi');
const cacheRoot = resolve(root, '.repo-docs-cache');

// Repo id -> the spec path within the repo. Only repos listed here publish an
// aggregated API reference; others are skipped.
const SPEC_SOURCES = {
  'registry-document-generation': 'products/document-generation/generated/registry-document-generation.openapi.json',
  'registry-discovery': 'crates/registry-discovery/openapi.json',
  'registry-casework': 'products/casework/generated/registry-casework.openapi.json',
  'registry-booking': 'products/booking/generated/registry-booking.openapi.json',
  'registry-notifications': 'products/notifications/generated/registry-notifications.openapi.json',
  'registry-coordinator': 'products/coordinator/generated/openapi/coordinator.openapi.json',
  'registry-documents': 'products/documents/generated/registry-documents.openapi.json',
  'registry-evidence': 'products/evidence/generated/registry-evidence.openapi.json',
  // The wallet-facing OID4VCI supporting service beside Evidence publishes its
  // own document, sourced from the same repository entry as Evidence.
  'registry-evidence-oid4vci': 'products/evidence/generated/registry-evidence-oid4vci.openapi.json',
  // The OpenID4VP verifier front end beside Evidence, sourced the same way.
  'registry-evidence-oid4vp': 'products/evidence/generated/registry-evidence-oid4vp.openapi.json',
  // A registry's OpenAPI document is compiled from its project, so the site
  // renders the facility template's compiled document as an example of what a
  // registry serves.
  'registry-breg': 'products/breg/generated/facility/generated/openapi.json',
};

// The Base Registry Engine pages are hand-authored, so repo-docs.yaml carries
// no registry-breg entry. Its document is sourced from the monorepo at the
// docset's registry-stack ref unless repo-docs.yaml declares an entry.
function bregRepo(docset) {
  const ref = docset.products['registry-stack']?.ref;
  if (!ref) fail(`registry-breg: docset ${docset.id} pins no registry-stack ref for the OpenAPI spec`);
  return { remote: 'https://github.com/registrystack/registry-stack', ref, local: '../..' };
}

// The v0.39.0 to v0.41.0 sources carry a facility document this renderer
// refuses (it holds `false` schemas), so release docsets from v0.42.0 onward
// publish it and older ones do not. astro.config.mjs uses the same test to
// decide whether to render it.
const bregOpenApiFloor = [0, 42, 0];
// The OID4VCI supporting service first shipped its document in v0.20.0.
const evidenceOid4vciOpenApiFloor = [0, 20, 0];
// The OpenID4VP verifier is in no release yet; v0.45.0 predates it, so the
// floor is the next release line.
const evidenceOid4vpOpenApiFloor = [0, 46, 0];
const documentGenerationOpenApiFloor = [0, 49, 0];

/**
 * The current docset publishes every document; a release docset publishes a
 * document from the release that first carried it.
 * @param {string} repoId
 * @param {number[]} floor
 * @param {{ id: string }} docset
 * @param {string} currentId
 */
function docsetPublishesFrom(repoId, floor, docset, currentId) {
  if (docset.id === currentId) return true;
  // The beta archives predate release version ids and every floor.
  if (/^beta-/.test(docset.id)) return false;
  const match = /^v(\d+)\.(\d+)\.(\d+)$/.exec(docset.id);
  if (!match) throw new Error(`${repoId}: docset id ${docset.id} is not a release version`);
  const version = match.slice(1).map(Number);
  for (let index = 0; index < version.length; index += 1) {
    if (version[index] !== floor[index]) return version[index] > floor[index];
  }
  return true;
}

/**
 * @param {{ id: string }} docset
 * @param {string} currentId
 */
export function docsetPublishesBregOpenApi(docset, currentId) {
  return docsetPublishesFrom('registry-breg', bregOpenApiFloor, docset, currentId);
}

/**
 * @param {{ id: string }} docset
 * @param {string} currentId
 */
export function docsetPublishesEvidenceOid4vciOpenApi(docset, currentId) {
  return docsetPublishesFrom('registry-evidence-oid4vci', evidenceOid4vciOpenApiFloor, docset, currentId);
}

/**
 * @param {{ id: string }} docset
 * @param {string} currentId
 */
export function docsetPublishesEvidenceOid4vpOpenApi(docset, currentId) {
  return docsetPublishesFrom('registry-evidence-oid4vp', evidenceOid4vpOpenApiFloor, docset, currentId);
}

/**
 * @param {{ id: string, products?: Record<string, unknown> }} docset
 * @param {string} currentId
 */
export function docsetPublishesDocumentGenerationOpenApi(docset, currentId) {
  return Boolean(docset.products?.['registry-document-generation'])
    && docsetPublishesFrom('registry-document-generation', documentGenerationOpenApiFloor, docset, currentId);
}

function fail(message) {
  console.error(`error: ${message}`);
  process.exitCode = 1;
  throw new Error(message);
}

async function isDir(path) {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

// Read the spec at the pinned ref from a local checkout, or null if the ref or
// the spec is unavailable there (caller falls back to a clone).
async function specFromLocal(localPath, ref, specPath) {
  if (ref === 'HEAD') {
    try {
      return await readFile(resolve(localPath, specPath), 'utf8');
    } catch {
      return null;
    }
  }
  try {
    const { stdout } = await run('git', ['show', `${ref}:${specPath}`], {
      cwd: localPath,
      maxBuffer: 64 * 1024 * 1024,
    });
    return stdout;
  } catch {
    return null;
  }
}

// Shallow-clone a single pinned commit, then read the spec from the worktree.
async function specFromClone(repoId, remote, ref, specPath) {
  const dest = join(cacheRoot, `${repoId}-openapi`);
  await rm(dest, { recursive: true, force: true });
  await mkdir(dest, { recursive: true });
  try {
    await run('git', ['init', '--quiet'], { cwd: dest });
    await run('git', ['remote', 'add', 'origin', remote], { cwd: dest });
    await fetchRefWithRetry(ref, dest);
    await run('git', ['checkout', '--quiet', 'FETCH_HEAD'], { cwd: dest });
  } catch (error) {
    fail(`${repoId}: failed to clone ${remote} at ${ref} for the OpenAPI spec: ${error.message}`);
  }
  return readFile(resolve(dest, specPath), 'utf8');
}

async function main() {
  const manifest = YAML.parse(await readFile(resolve(dataDir, 'repo-docs.yaml'), 'utf8'));
  if (!manifest || typeof manifest.repos !== 'object') {
    fail('repo-docs.yaml must contain a top-level `repos` map');
  }
  const docsets = await loadDocsets({ dataDir });
  const docset = getDocset(docsets, selectedDocsetId(docsets));
  // Filter before applying docset refs, as sync-repo-docs.mjs does. Repos with
  // published docs or an OpenAPI spec present in this docset use its product
  // ref; Casework has only an OpenAPI source in repo-docs.yaml.
  filterRepoDocsForDocset(manifest, docset);
  if (docset.id !== docsets.current) {
    applyDocsetRefs(manifest, docset);
    console.log(`Using archived docset ${docset.id} for OpenAPI refs.`);
  }

  await mkdir(openapiDir, { recursive: true });

  let written = 0;
  for (const [repoId, specPath] of Object.entries(SPEC_SOURCES)) {
    // Discovery first enters the docset line with independent product releases,
    // so archives without a Discovery selection publish no Discovery spec.
    if (repoId === 'registry-discovery' && !docset.products[repoId]) {
      console.log(`Skipped ${repoId} OpenAPI spec absent from docset ${docset.id}.`);
      continue;
    }
    // Casework, Booking, Notifications, the Coordinator, and the Document Store
    // first enter the docset line after the archives that predate them, so a
    // docset without the product pins no spec for it.
    if ((repoId === 'registry-casework' || repoId === 'registry-booking' || repoId === 'registry-notifications' || repoId === 'registry-coordinator' || repoId === 'registry-documents') && !docset.products[repoId]) {
      console.log(`Skipped ${repoId} OpenAPI spec absent from docset ${docset.id}.`);
      continue;
    }
    if (repoId === 'registry-document-generation' && !docsetPublishesDocumentGenerationOpenApi(docset, docsets.current)) {
      console.log(`Skipped ${repoId} OpenAPI spec absent from docset ${docset.id}.`);
      continue;
    }
    if (repoId === 'registry-breg' && !docsetPublishesBregOpenApi(docset, docsets.current)) {
      console.log(`Skipped ${repoId} OpenAPI spec absent from docset ${docset.id}.`);
      continue;
    }
    if (repoId === 'registry-evidence-oid4vci' && !docsetPublishesEvidenceOid4vciOpenApi(docset, docsets.current)) {
      console.log(`Skipped ${repoId} OpenAPI spec absent from docset ${docset.id}.`);
      continue;
    }
    if (repoId === 'registry-evidence-oid4vp' && !docsetPublishesEvidenceOid4vpOpenApi(docset, docsets.current)) {
      console.log(`Skipped ${repoId} OpenAPI spec absent from docset ${docset.id}.`);
      continue;
    }
    // The OID4VCI and OID4VP documents live beside the Evidence document, so they follow
    // the registry-evidence entry's ref and source, never its `openapi` path.
    const sourceRepoId = repoId === 'registry-evidence-oid4vci' || repoId === 'registry-evidence-oid4vp'
      ? 'registry-evidence'
      : repoId;
    const repo = manifest.repos[sourceRepoId] ?? (repoId === 'registry-breg' ? bregRepo(docset) : undefined);
    if (!repo) {
      fail(`${repoId}: no entry in repo-docs.yaml to source the OpenAPI spec ref from`);
    }
    const resolvedSpecPath = sourceRepoId === repoId && repo.openapi ? repo.openapi : specPath;
    if (!repo.ref) {
      fail(`${repoId}: no pinned ref in repo-docs.yaml for the OpenAPI spec`);
    }
    if (repoId === 'registry-casework' && docset.id !== docsets.current &&
        repo.ref !== docset.products[repoId].ref) {
      fail(`${repoId}: OpenAPI ref ${repo.ref} does not match docset ${docset.id} ref ${docset.products[repoId].ref}`);
    }

    const localPath = repo.local ? resolve(root, repo.local) : null;
    // The BReg document comes from the monorepo, so it follows the
    // registry-stack product's candidate source.
    const sourceProduct = repoId === 'registry-breg' && !docset.products[repoId]
      ? docset.products['registry-stack']
      : docset.products[sourceRepoId];
    const checkedOutCandidate = usesCheckedOutCandidate(docset, sourceProduct);
    const localRef = checkedOutCandidate ? 'HEAD' : repo.ref;
    let raw = null;
    let mode = null;
    if (localPath && (await isDir(localPath))) {
      raw = await specFromLocal(localPath, localRef, resolvedSpecPath);
      if (raw !== null) mode = 'local';
    }
    if (raw === null) {
      if (checkedOutCandidate) {
        fail(`${repoId}: candidate spec ${resolvedSpecPath} not found in the checked-out source`);
      }
      if (!repo.remote) {
        fail(`${repoId}: spec ${resolvedSpecPath} not found at ${repo.ref} locally and no remote to clone`);
      }
      raw = await specFromClone(repoId, repo.remote, repo.ref, resolvedSpecPath);
      mode = 'clone';
    }

    // Parse to fail loudly on malformed JSON, then preserve the product-owned
    // artifact bytes. Re-serializing through JavaScript reorders response keys
    // such as `4XX` after integer-like status codes and makes the docs copy look
    // different even though it came from the same generated source.
    let document;
    try {
      document = JSON.parse(raw);
    } catch (error) {
      fail(`${repoId}: spec at ${repo.ref}:${specPath} is not valid JSON: ${error.message}`);
    }

    const outFile = resolve(openapiDir, `${repoId}.openapi.json`);
    // Prepare before writing either output so an unsupported renderer schema
    // fails without emitting a misleading replacement for this product.
    const rendered = projectOpenApiForRenderer(document);
    await writeFile(outFile, raw.endsWith('\n') ? raw : `${raw}\n`);
    await writeFile(resolve(openapiDir, `${repoId}.render.openapi.json`), `${JSON.stringify(rendered, null, 2)}\n`);
    written += 1;
    console.log(
      `Fetched ${repoId} OpenAPI spec at ${repo.ref.slice(0, 12)} (${mode}) -> ${relative(root, outFile)}`,
    );
  }

  console.log(`Fetched ${written} OpenAPI spec(s) at pinned refs.`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  await main();
}

// Package reviewed teaching inputs. Development setup uses rstack dev.
import { mkdir, lstat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as tar from 'tar';

export const starterFiles = [
  'organization-selection.yaml',
  'registry/registry.yaml',
  'registry/dev.yaml',
  'registry/dev/scenarios.yaml',
  'registry/tests/journeys.yaml',
  'offline-starter/README.md',
  'offline-starter/evidence.yaml',
  'offline-starter/local-target.yaml',
  'offline-starter/dev-authority.yaml',
  'offline-starter/adapter-packs/record-status-extract/pack.yaml',
  'offline-starter/adapter-packs/record-status-extract/scripts/extract.rhai',
  'offline-starter/adapter-packs/record-status-extract/schemas/inputs.json',
  'offline-starter/adapter-packs/record-status-extract/schemas/facts.json',
  'offline-starter/adapter-packs/record-status-extract/schemas/response.json',
  'offline-starter/adapter-packs/record-status-extract/queries/record-status.sql',
  'offline-starter/functions/extract-record-active.rhai',
  'offline-starter/fixtures/extract-record-active.yaml',
  'starter/README.md',
  'starter/definitions.yaml.fragment',
  'starter/functions/record-active.rhai',
  'starter/functions/record-status-pair.rhai',
  'starter/fixtures/record-active.yaml',
  'starter/fixtures/record-status-pair.yaml',
].sort();

export async function packageStarter(source, output) {
  // Explicit inventory excludes credentials, local state, outputs and the
  // maintainer test driver even if they exist beside the teaching inputs.
  for (const file of starterFiles) {
    const info = await lstat(resolve(source, file));
    if (!info.isFile() || info.isSymbolicLink()) throw new Error(`Starter input is not a plain file: ${file}`);
  }
  await mkdir(dirname(output), { recursive: true });
  await tar.create({
    cwd: source,
    file: output,
    gzip: { level: 9, mtime: 0 },
    mtime: new Date(0),
    portable: true,
    noDirRecurse: true,
    noPax: true,
    strict: true,
    filter(_path, info) { info.mode = (info.mode & ~0o7777) | 0o644; return true; },
  }, starterFiles);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const site = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  await packageStarter(resolve(site, '../../products/breg/evidence'), resolve(site, 'public/examples/breg-evidence-starter.tar.gz'));
}

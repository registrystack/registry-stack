import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import YAML from 'yaml';

import { generateIdentitySurface, joinSurface, scans, scanSource } from './generate-identity-surface.mjs';

const exec = promisify(execFile);
const script = fileURLToPath(new URL('./generate-identity-surface.mjs', import.meta.url));
const scan = (source, text) => scanSource(text, { source: 'crates/example/src/lib.rs', ...source });

test('reads string and list constants and skips comments, strings and test items', () => {
  const found = scan({ constants: /(_HEADER|^RESERVED)$/u }, `
    //! const DOC_HEADER: &str = "doc";
    /* nested /* const COMMENT_HEADER: &str = "comment"; */ */
    const TEXT: &str = r#"const STRING_HEADER: &str = "string";"#;
    pub const CALL_HEADER: &str = "registry-call";
    pub(crate) const RESERVED: [&str; 2] = ["iss", "sub"];
    const SLICE_HEADER: &[&str] = &["one"];
    const OTHER: &str = "ignored";
    #[cfg(test)]
    mod tests { const TEST_HEADER: &str = "test"; }
  `);
  assert.deepEqual(found, [
    { source: 'crates/example/src/lib.rs', constant: 'CALL_HEADER', value: 'registry-call' },
    { source: 'crates/example/src/lib.rs', constant: 'RESERVED', value: ['iss', 'sub'] },
    { source: 'crates/example/src/lib.rs', constant: 'SLICE_HEADER', value: ['one'] },
  ]);
});

test('reads the literals of a named function and of a Default implementation', () => {
  const found = scan({ functions: ['reserved'], defaults: ['Names'] }, `
    fn reserved(claim: &str) -> bool {
      matches!(claim, "iss" | "aud") || claim.starts_with("registry_grant_")
    }
    fn other() -> &'static str { "ignored" }
    impl Default for Names {
      fn default() -> Self { Self { kind: "registry_actor_kind".to_owned() } }
    }
  `);
  assert.deepEqual(found.map(({ constant, value }) => [constant, value]), [
    ['reserved', ['iss', 'aud', 'registry_grant_']],
    ['Names::default', ['registry_actor_kind']],
  ]);
});

test('refuses a scanned constant that is not a literal and a missing function', () => {
  assert.throws(() => scan({ constants: /_HEADER$/u }, 'const A_HEADER: &str = OTHER;'), /string literal or a list/);
  assert.throws(() => scan({ constants: /^LIST$/u }, 'const LIST: [&str; 1] = [OTHER];'), /only string literals/);
  assert.throws(() => scan({ functions: ['gone'] }, 'fn other() {}'), /did not find gone/);
});

const row = (constant, extra = {}) => ({
  source: 'crates/example/src/lib.rs',
  constant,
  section: 'headers',
  meaning: 'm',
  set_by: 's',
  read_by: 'r',
  stripped: 'x',
  ...extra,
});
const item = (constant, value) => ({ source: 'crates/example/src/lib.rs', constant, value });
const claim = (name, extra = {}) => ({ name, standard: 'rfc-7519', readers: 'r', purpose: 'p', authority: 'a', ...extra });
const standards = new Set(['rfc-7519']);

test('joins each scanned name with its meaning', () => {
  const surface = joinSurface(
    [item('B_HEADER', 'b'), item('A_HEADER', 'a'), item('CLAIM', 'iss')],
    {
      constants: [row('A_HEADER'), row('B_HEADER'), row('CLAIM', { section: 'claim-names' })],
      claims: [claim('iss')],
    },
    standards,
  );
  assert.deepEqual(surface.sources, ['crates/example/src/lib.rs']);
  assert.deepEqual(surface.constants.map(({ constant, value }) => [constant, value]), [
    ['A_HEADER', 'a'],
    ['B_HEADER', 'b'],
    ['CLAIM', 'iss'],
  ]);
});

test('refuses a scanned name without a meaning and a meaning without a scanned name', () => {
  assert.throws(
    () => joinSurface([item('A_HEADER', 'a'), item('NEW_HEADER', 'n')], { constants: [row('A_HEADER'), row('GONE_HEADER')] }, standards),
    (error) => /NEW_HEADER is scanned but has no row/.test(error.message)
      && /GONE_HEADER has a row .* but the scan no longer finds it/.test(error.message),
  );
});

test('refuses a claim name without a claims row, an unknown standard and an incomplete row', () => {
  assert.throws(
    () => joinSurface([item('CLAIM', ['iss', 'registry_new'])], { constants: [row('CLAIM', { section: 'claim-names' })], claims: [claim('iss')] }, standards),
    /claim registry_new .* has no row under claims/,
  );
  assert.throws(
    () => joinSurface([], { claims: [claim('iss', { standard: 'rfc-0000' })] }, standards),
    /iss names standard rfc-0000, which is not in/,
  );
  assert.throws(() => joinSurface([], { constants: [row('A_HEADER', { stripped: '' })] }, standards), /is missing stripped/);
  assert.throws(() => joinSurface([], { constants: [row('A_HEADER', { section: 'other' })] }, standards), /unknown section other/);
});

// One scanned item per configured source, with its meaning.
function sampleSources() {
  const files = {};
  const constants = [];
  for (const [index, entry] of scans.entries()) {
    const name = entry.functions?.[0] ?? (entry.defaults ? entry.defaults[0] + '::default' : 'SAMPLE_' + index + '_HEADER');
    if (entry.functions) files[entry.source] = `fn ${name}(c: &str) -> bool { matches!(c, "v${index}") }`;
    else if (entry.defaults) files[entry.source] = `impl Default for ${entry.defaults[0]} { fn default() -> Self { "v${index}" } }`;
    else {
      // Pick a constant name the scan's pattern selects.
      const candidates = ['SAMPLE_HEADER', 'GRANT_TYPE', 'CLIENT_ASSERTION_TYP', 'PROTOCOL_CLAIMS', 'ISSUER_PROFILE_CLAIMS', 'RESERVED_SCOPE_CLAIMS', 'RESERVED', 'NON_SCOPE_CLAIMS', 'RECIPIENTS_CLAIM', 'REVIEW_COMPLETION_RECIPIENT_HEADER', 'DELEGATED_READER_HEADER'];
      const constant = candidates.find((candidate) => entry.constants.test(candidate));
      files[entry.source] = `const ${constant}: &str = "v${index}";`;
      constants.push(row(constant, { source: entry.source, section: 'reserved-lists', purpose: 'p', applies_to: 'a' }));
      continue;
    }
    constants.push(row(name, { source: entry.source, section: 'reserved-lists', purpose: 'p', applies_to: 'a' }));
  }
  return { files, constants };
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'identity-surface-'));
  t.after(() => rm(directory, { recursive: true }));
  const { files, constants } = sampleSources();
  files['docs/site/src/data/identity-surface.yaml'] = YAML.stringify({ constants, claims: [] });
  files['docs/site/src/data/standards.yaml'] = YAML.stringify([{ id: 'rfc-7519' }]);
  for (const [file, contents] of Object.entries(files)) {
    const path = join(directory, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, contents);
  }
  return directory;
}

test('check fails for a stale lookup and for a source that gains a name', async (t) => {
  const directory = await fixture(t);
  assert.equal((await generateIdentitySurface(directory)).constants.length, scans.length);
  await exec(process.execPath, [script, '--root', directory, '--write']);
  await exec(process.execPath, [script, '--root', directory, '--check']);
  const wire = join(directory, scans[0].source);
  await writeFile(wire, 'const SAMPLE_HEADER: &str = "changed";');
  await assert.rejects(exec(process.execPath, [script, '--root', directory, '--check']), /identity-surface\.json is out of date/);
  await writeFile(wire, 'const SAMPLE_HEADER: &str = "v0";\nconst ADDED_HEADER: &str = "added";');
  await assert.rejects(exec(process.execPath, [script, '--root', directory, '--check']), /ADDED_HEADER is scanned but has no row/);
});

test('committed lookup matches the scanned sources and their meanings', async () => {
  await exec(process.execPath, [script, '--check']);
});

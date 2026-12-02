import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

import { generatePostureDiagnostics } from './generate-posture-diagnostics.mjs';

const exec = promisify(execFile);
const script = fileURLToPath(new URL('./generate-posture-diagnostics.mjs', import.meta.url));

function setting(name, code, key = 'mode', condition = 'development mode is selected') {
  return `static ${name}: DevelopmentSetting = registry_platform_config::DevelopmentSetting {
    code: "${code}",
    key: "${key}",
    summary: "${condition}",
    production:
        "Set a production mode.",
};`;
}

async function fixture(t, files) {
  const directory = await mkdtemp(join(tmpdir(), 'posture-diagnostics-'));
  t.after(() => rm(directory, { recursive: true }));
  for (const [file, contents] of Object.entries(files)) {
    const path = join(directory, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, contents);
  }
  return directory;
}

test('collects live settings and preserves both keys for a shared code', async (t) => {
  const code = 'example.posture.mode';
  const first = 'crates/example/src/config.rs';
  const second = 'crates/example/src/lib.rs';
  const directory = await fixture(t, {
    [first]: `
      //! ${setting('DOCUMENTED', 'test.posture.doctest').replaceAll('\n', '\n//! ')}
      /* nested comment /* ${setting('COMMENT', 'test.posture.comment')} */ */
      const TEXT: &str = r#"${setting('STRING', 'test.posture.string')}"#;
      #[cfg(test)]
      mod fixtures { ${setting('TEST', 'test.posture.inline')} }
      #[cfg(feature = "native")]
      fn discover() {
        ${setting('SECOND', code, 'origin')}
      }
    `,
    [second]: `pub(crate) ${setting('FIRST', code).replace('static', 'const')}
      ${setting('DUPLICATE', code)}`,
    'crates/example/src/config_tests.rs': setting('TEST', 'test.posture.external'),
    'crates/example/tests/config.rs': setting('TEST', 'test.posture.integration'),
  });
  const { sources, diagnostics, explicit } = await generatePostureDiagnostics(directory);
  assert.deepEqual(sources, [first, second]);
  assert.deepEqual(diagnostics, ['mode', 'origin'].map((key) => ({
    code,
    key,
    condition: 'development mode is selected',
    remedy: 'Set a production mode.',
    crates: ['example'],
  })));
  assert.deepEqual(explicit, []);
});

test('lists explicit production settings and every crate that declares a code', async (t) => {
  const explicitSetting = (name, code) => `static ${name}: registry_platform_config::ExplicitProductionSetting = ExplicitProductionSetting {
    code: "${code}",
    key: "allowedClients",
    summary: "admits every client the issuer signs for",
};`;
  const directory = await fixture(t, {
    'crates/first/src/lib.rs': setting('FIRST', 'example.posture.mode') + explicitSetting('OPEN', 'platform.posture.open'),
    'crates/second/src/lib.rs': setting('SECOND', 'example.posture.mode'),
    // A product's own type of the same name is not a declaration.
    'crates/third/src/check.rs': 'struct ExplicitProductionSetting { code: String }\nfn f() -> ExplicitProductionSetting { ExplicitProductionSetting { code: String::new() } }\n',
  });
  const { sources, diagnostics, explicit } = await generatePostureDiagnostics(directory);
  assert.deepEqual(sources, ['crates/first/src/lib.rs', 'crates/second/src/lib.rs']);
  assert.deepEqual(diagnostics.map(({ code, crates }) => [code, crates]), [['example.posture.mode', ['first', 'second']]]);
  assert.deepEqual(explicit, [{
    code: 'platform.posture.open',
    key: 'allowedClients',
    condition: 'admits every client the issuer signs for',
    crates: ['first'],
  }]);
});

test('rejects conflicting metadata and unsupported field expressions', async (t) => {
  const code = 'example.posture.mode';
  const path = 'crates/example/src/lib.rs';
  const directory = await fixture(t, {
    [path]: [setting('FIRST', code), setting('SECOND', code, 'mode', 'different condition')].join('\n'),
  });
  await assert.rejects(generatePostureDiagnostics(directory), /conflicting metadata.*example\.posture\.mode/);
  await writeFile(join(directory, path), setting('FIRST', code).replace('"Set a production mode."', 'REMEDY'));
  await assert.rejects(generatePostureDiagnostics(directory), /crates\/example\/src\/lib\.rs.*production.*string literal/);
  await writeFile(join(directory, path), setting('FIRST', code, 'mode', 'Development mode is selected.'));
  await assert.rejects(generatePostureDiagnostics(directory), /summary is a message fragment/);
});

test('check fails for stale committed input without rewriting it', async (t) => {
  const path = 'crates/example/src/lib.rs';
  const code = 'example.posture.mode';
  const directory = await fixture(t, { [path]: setting('FIRST', code) });
  await exec(process.execPath, [script, '--root', directory, '--write']);
  await exec(process.execPath, [script, '--root', directory, '--check']);
  await writeFile(join(directory, path), setting('FIRST', code, 'mode', 'changed condition'));
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(
      exec(process.execPath, [script, '--root', directory, '--check']),
      /posture-diagnostics\.json is out of date/,
    );
  }
  await exec(process.execPath, [script, '--root', directory, '--write']);
  await exec(process.execPath, [script, '--root', directory, '--check']);
});

test('committed lookup matches the owned declarations', async () => {
  await exec(process.execPath, [script, '--check']);
});

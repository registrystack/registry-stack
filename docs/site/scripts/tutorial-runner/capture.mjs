#!/usr/bin/env node
// Copy exactly one value from a displayed output line. A path can contain
// spaces. Keep the value in a journey file, never in shell source or the log.
import { readFile, writeFile } from 'node:fs/promises';

const [source, target, request] = process.argv.slice(2);
const lines = (await readFile(source, 'utf8')).split(/\r?\n/u).map((line) => line.trimStart());
let previous = -1;
for (const [index, { before, after, placeholder }] of JSON.parse(request).entries()) {
  const matches = [];
  for (const [number, text] of lines.entries()) {
    if (!text.startsWith(before) || !text.endsWith(after)) continue;
    const value = text.slice(before.length, text.length - after.length);
    if (value.trim() && !value.includes('\0')) matches.push({ number, value });
  }
  if (matches.length !== 1) {
    console.error(`test-capture ${placeholder} needs exactly one matching line, found ${matches.length}`);
    process.exit(1);
  }
  const [{ number, value }] = matches;
  if (number <= previous) {
    console.error(`test-capture ${placeholder} is out of order`);
    process.exit(1);
  }
  previous = number;
  await writeFile(`${target}.${index}`, value, { mode: 0o600 });
}

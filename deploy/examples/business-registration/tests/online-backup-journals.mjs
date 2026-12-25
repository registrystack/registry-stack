// Compare the audit journals of an online backup with those of the instance it
// was taken from.
//
//   online-backup-journals.mjs mark REFERENCE_CONFIG
//     prints, as JSON, the last event of each journal at this moment
//   online-backup-journals.mjs compare ORIGINAL_CONFIG COPY_CONFIG MARK_FILE
//     fails unless the copy holds every event of the original up to its mark.
//     An event that is in two files of the copy must have the same content.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const products = ['breg', 'casework', 'coordinator', 'messaging', 'session']

// Every complete line of each journal in write order: sealed files by number,
// then the active file.
function journals(config) {
  const found = {}
  for (const product of products) {
    const directory = join(config, product, 'audit')
    const files = readdirSync(directory).filter(name => /^audit(\.[a-z]+)?\.jsonl(\.\d+)?$/.test(name))
    for (const active of new Set(files.map(name => name.replace(/\.\d+$/, '')))) {
      const sealed = files.filter(name => /\.\d+$/.test(name) && name.replace(/\.\d+$/, '') === active)
        .sort((left, right) => Number(left.split('.').at(-1)) - Number(right.split('.').at(-1)))
      const names = files.includes(active) ? [...sealed, active] : sealed
      found[product + '/' + active] = names.flatMap(name =>
        readFileSync(join(directory, name), 'utf8').split('\n').slice(0, -1).map(line => ({ id: JSON.parse(line).eventId, line })))
    }
  }
  return found
}

const [mode, original, copy, markFile] = process.argv.slice(2)
if (mode === 'mark') {
  console.log(JSON.stringify(Object.fromEntries(
    Object.entries(journals(original)).map(([name, events]) => [name, events.at(-1).id]))))
} else {
  assert.equal(mode, 'compare', 'Choose mark or compare.')
  const marks = JSON.parse(readFileSync(markFile, 'utf8'))
  for (const product of products) assert.ok(marks[product + '/audit.jsonl'], `The original has no ${product} journal.`)
  assert.ok(marks['breg/audit.bregctl.jsonl'], 'The original has no operator journal.')
  const [full, copied] = [journals(original), journals(copy)]
  const summary = {}
  for (const [name, mark] of Object.entries(marks)) {
    assert.ok(copied[name], `The backup has no journal ${name}.`)
    const held = new Map()
    let doubles = 0
    for (const { id, line } of copied[name]) {
      if (held.has(id)) {
        assert.equal(held.get(id), line, `An event of ${name} is in the backup twice with different content.`)
        doubles++
      }
      held.set(id, line)
    }
    const last = full[name].findIndex(event => event.id === mark)
    assert.ok(last >= 0, `The original lost the marked event of ${name}.`)
    const missing = full[name].slice(0, last + 1).filter(({ id, line }) => held.get(id) !== line)
    assert.equal(missing.length, 0, `The backup lost ${missing.length} of ${last + 1} events of ${name}.`)
    summary[name] = { events: last + 1, doubles }
  }
  console.log(JSON.stringify(summary))
}

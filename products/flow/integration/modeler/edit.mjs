// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import pkg from './package.json' with { type: 'json' };

const path = name => fileURLToPath(new URL(name, import.meta.url));

// Use the stock bundles. No additional moddle descriptors, XML rewriting or
// network services participate in the round trip.
export async function edit() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || '/usr/bin/chromium',
  });
  try {
    const page = await browser.newPage({ offline: true });
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.setContent('<main style="width: 900px; height: 500px"></main>');
    for (const lib of ['bpmn', 'dmn']) {
      const dist = path(`./node_modules/${lib}-js/dist`);
      await page.addScriptTag({ path: `${dist}/${lib}-modeler.production.min.js` });
    }
    const original = {
      process: await readFile(path('./quote.bpmn'), 'utf8'),
      decision: await readFile(path('../../examples/quote/decisions/fee_band.dmn'), 'utf8'),
    };
    const result = await page.evaluate(async ({ process, decision }) => {
      async function open(editor, xml) {
        const { warnings } = await editor.importXML(xml);
        if (warnings.length) throw Error(warnings.map(w => w.message).join('\n'));
      }
      async function save(editor) {
        const { xml } = await editor.saveXML({ format: true });
        return xml;
      }
      const bpmn = new BpmnJS({ container: 'main' });
      await open(bpmn, process);
      const savedProcess = await save(bpmn);
      const fee = bpmn.get('elementRegistry').get('fee');
      bpmn.get('modeling').updateLabel(fee, 'Classify counter request');
      bpmn.get('modeling').moveShape(fee, { x: 10, y: 0 });
      const editedProcess = await save(bpmn);
      await open(bpmn, editedProcess);
      bpmn.destroy();

      const dmn = new DmnJS({ container: 'main' });
      await open(dmn, decision);
      const savedDecision = await save(dmn);
      const view = dmn.getActiveViewer();
      const model = view.get('modeling');
      model.editDecisionTableName('Counter fee band');
      const editedDecision = await save(dmn);
      const table = view.get('sheet').getRoot().businessObject;
      const row = table.rule.find(r => r.id === 'standard');
      model.editCell(row.outputEntry[0], '"lower"');
      const changedRule = await save(dmn);
      await open(dmn, changedRule);
      dmn.destroy();
      return {
        saved: { process: savedProcess, decision: savedDecision },
        edited: { process: editedProcess, decision: editedDecision },
        changedRule,
      };
    }, original);
    assert.deepEqual(errors, []);
    const { saved, edited, changedRule } = result;
    assert.match(original.decision, /hitPolicy="UNIQUE"/);
    assert.doesNotMatch(saved.decision, /hitPolicy=/);
    assert.match(edited.process, /<flow:input name="level" from="start.level"/);
    assert.match(edited.process, /<bpmn:lane id="Lane_Clerk"/);
    assert.match(edited.process, /<bpmn:textAnnotation id="Annotation_1"/);
    assert.match(edited.process, /<dc:Bounds x="220" y="180"/);
    assert.match(edited.process, /default="other"/);
    assert.doesNotMatch(edited.process, /gatewayDirection=/);
    assert.match(edited.process, /name="Classify counter request"/);
    assert.match(edited.decision, /name="Counter fee band"/);
    assert.match(changedRule, /<rule id="standard">[\s\S]*<text>"lower"<\/text>/);
    return { original, ...result, chromium: browser.version() };
  } finally {
    await browser.close();
  }
}

export function summary({ chromium, saved }) {
  const hash = text => 'sha256:' + createHash('sha256').update(text).digest('hex');
  return {
    chromium, packages: pkg.devDependencies,
    savedBpmnDigest: hash(saved.process), savedDmnDigest: hash(saved.decision),
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(summary(await edit())));
}

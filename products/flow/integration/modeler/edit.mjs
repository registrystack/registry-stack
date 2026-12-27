// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import pkg from './package.json' with { type: 'json' };

const path = name => fileURLToPath(new URL(name, import.meta.url));

const drawings = [
  { project: 'renewal', file: 'service', process: 'renewal', step: 'review', label: 'Review licence renewal' },
  { project: 'renewal-findings', file: 'service', process: 'renewal_findings', step: 'decide', label: 'Decide licence renewal' },
  { project: 'waiting-room', file: 'accept', process: 'accept', step: 'assess', label: 'Review the filing' },
  { project: 'waiting-room', file: 'classify', process: 'classify', step: 'choose' },
];

async function loadDrawing(spec) {
  const relative = `processes/${spec.file}.bpmn`;
  const source = await readFile(path(`../../examples/${spec.project}/${relative}`), 'utf8');
  const layout = await readFile(path(`./${spec.file === 'service' ? spec.project : spec.file}-di.xml`), 'utf8');
  // The checked examples contain no DI. Supply presentation only before
  // import. The checker compares this to the untouched source separately.
  const xml = source.replace('</definitions>', layout + '</definitions>');
  assert.notEqual(xml, source);
  return { ...spec, relative, xml };
}

// Use stock bundles with no extra moddle descriptors and no network.
// Save and check exactly what the editors export.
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
    const diagrams = await Promise.all(drawings.map(loadDrawing));
    const result = await page.evaluate(async ({ process, decision, diagrams }) => {
      async function open(editor, xml) {
        const { warnings } = await editor.importXML(xml);
        if (warnings.length) throw Error(warnings.map(w => w.message).join('\n'));
      }
      async function save(editor) {
        const { xml } = await editor.saveXML({ format: true });
        return xml;
      }
      // Check every foreign extension before the compiler sees a saved file.
      // Otherwise a tool could drop an unsupported operation and leave behind
      // a well-formed file that appears safe to approve.
      function extensions(xml) {
        const doc = new DOMParser().parseFromString(xml, 'application/xml');
        if (doc.querySelector('parsererror')) throw Error('Invalid editor XML');
        function normalized(node) {
          const attrs = Array.from(node.attributes)
            .filter(a => a.namespaceURI !== 'http://www.w3.org/2000/xmlns/')
            .map(a => [a.namespaceURI, a.localName, a.value])
            .sort();
          const content = [...node.childNodes]
            .map(c => c.nodeType === 1 ? normalized(c) : c.textContent.trim())
            .filter(Boolean);
          return [node.namespaceURI, node.localName, attrs, content];
        }
        return JSON.stringify([...doc.getElementsByTagNameNS(
          'http://www.omg.org/spec/BPMN/20100524/MODEL', 'extensionElements',
        )].map(e => [e.parentElement.id, normalized(e)]));
      }
      function compareExtensions(input, output) {
        if (extensions(input) !== extensions(output)) {
          throw Error('An executable extension changed during the modeler round trip');
        }
      }
      const bpmn = new BpmnJS({ container: 'main' });
      await open(bpmn, process);
      const savedProcess = await save(bpmn);
      const fee = bpmn.get('elementRegistry').get('fee');
      bpmn.get('modeling').updateLabel(fee, 'Classify counter request');
      bpmn.get('modeling').moveShape(fee, { x: 10, y: 0 });
      const editedProcess = await save(bpmn);
      await open(bpmn, editedProcess);
      compareExtensions(process, savedProcess);
      compareExtensions(process, editedProcess);
      const unknown = process.replace('<flow:decision ',
        '<unlisted:execute xmlns:unlisted="urn:example:unsupported" instruction="sensitive-canary"/><flow:decision ');
      // Deliberately compare against a stripped copy as a negative control.
      if (extensions(unknown) === extensions(process)) {
        throw Error('The extension loss check was ineffective');
      }
      await open(bpmn, unknown);
      const retained = await save(bpmn);
      compareExtensions(unknown, retained);
      await open(bpmn, retained);
      compareExtensions(unknown, await save(bpmn));

      const projects = [];
      for (const diagram of diagrams) {
        await open(bpmn, diagram.xml);
        const saved = await save(bpmn);
        const node = bpmn.get('elementRegistry').get(diagram.step);
        const model = bpmn.get('modeling');
        if (diagram.label) model.updateLabel(node, diagram.label);
        const x = node.x;
        model.moveShape(node, { x: 10, y: 0 });
        const edited = await save(bpmn);
        await open(bpmn, edited);
        if (bpmn.get('elementRegistry').get(diagram.step).x !== x + 10) {
          throw Error('The editor did not retain the geometry change');
        }
        const reopened = await save(bpmn);
        for (const copy of [saved, edited, reopened]) compareExtensions(diagram.xml, copy);
        projects.push({ ...diagram, saved, edited, reopened });
      }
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
        changedRule, projects, unknown, retained,
      };
    }, { ...original, diagrams });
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
    assert.match(result.retained, /unlisted:execute/);
    assert.match(changedRule, /<rule id="standard">[\s\S]*<text>"lower"<\/text>/);
    return { original, ...result, chromium: browser.version() };
  } finally {
    await browser.close();
  }
}

export function summary({ chromium, saved, projects, retained }) {
  const hash = text => 'sha256:' + createHash('sha256').update(text).digest('hex');
  return {
    chromium, packages: pkg.devDependencies,
    savedBpmnDigest: hash(saved.process), savedDmnDigest: hash(saved.decision),
    reopenedDiagrams: projects.length, unsupportedExtensionDigest: hash(retained),
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(summary(await edit())));
}

// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import pkg from './package.json' with { type: 'json' };

const path = name => fileURLToPath(new URL(name, import.meta.url));

// The native call-site tests keep the table beside the project, so that
// the decision reader and both editors use exactly the same reviewed source.
const rules = new URL('../../../../crates/registry-flow-core/tests/fixtures/rules/', import.meta.url);

export function projectDir(project) {
  return project === 'fees' ? new URL('calls/', rules) : new URL(`../../examples/${project}/`, import.meta.url);
}

const drawings = [
  { project: 'fees', file: 'quote', process: 'quote', step: 'others' },
  { project: 'fees', file: 'assess', process: 'assess', step: 'fee' },
  { project: 'renewal', file: 'service', process: 'renewal', step: 'review', label: 'Review licence renewal' },
  { project: 'renewal-findings', file: 'service', process: 'renewal_findings', step: 'decide', label: 'Decide licence renewal' },
  { project: 'waiting-room', file: 'accept', process: 'accept', step: 'assess', label: 'Review the filing' },
  { project: 'waiting-room', file: 'classify', process: 'classify', step: 'choose' },
];

async function loadDrawing(spec) {
  const relative = `processes/${spec.file}.bpmn`;
  const source = await readFile(new URL(relative, projectDir(spec.project)), 'utf8');
  if (spec.project === 'fees') return { ...spec, relative, xml: source };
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
      levels: await readFile(new URL('levels.dmn', rules), 'utf8'),
    };
    const diagrams = await Promise.all(drawings.map(loadDrawing));
    const result = await page.evaluate(async ({ process, decision, levels, diagrams }) => {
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

      // Reopen the two-column table before changing the explanation only.
      // Compare both cells again after the stock editor saves the edit.
      await open(dmn, levels);
      const fees = { xml: levels, saved: await save(dmn) };
      await open(dmn, fees.saved);
      fees.reopened = await save(dmn);
      function ordinary() {
        const table = dmn.getActiveViewer().get('sheet').getRoot().businessObject;
        if (table.id !== 'levels' || table.output.map(c => c.name).join(',') !== 'band,reason') {
          throw Error('The saved schedule changed the output columns');
        }
        return table.rule.find(r => r.id === 'ordinary').outputEntry;
      }
      const cells = ordinary();
      if (cells[0].text !== '"higher"' || cells[1].text !== '"standard_rate"') {
        throw Error('The stock editor changed the fee rule while saving');
      }
      dmn.getActiveViewer().get('modeling').editCell(cells[1], '"concession"');
      fees.changed = await save(dmn);
      await open(dmn, fees.changed);
      if (ordinary()[0].text !== '"higher"' || ordinary()[1].text !== '"concession"') {
        throw Error('The stock editor did not retain the single-column edit');
      }
      dmn.destroy();
      return {
        saved: { process: savedProcess, decision: savedDecision },
        edited: { process: editedProcess, decision: editedDecision },
        changedRule, projects, fees, unknown, retained,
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

export function summary({ chromium, saved, projects, fees, retained }) {
  const hash = text => 'sha256:' + createHash('sha256').update(text).digest('hex');
  return {
    chromium, packages: pkg.devDependencies,
    savedBpmnDigest: hash(saved.process), savedDmnDigest: hash(saved.decision),
    reopenedFeesDigest: hash(fees.reopened), changedFeesDigest: hash(fees.changed),
    reopenedDiagrams: projects.length, unsupportedExtensionDigest: hash(retained),
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(summary(await edit())));
}

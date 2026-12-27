# Check stock editor round trips

Use Node.js 24.11 or later, a local Chromium executable and the Flow checker
built from the same checkout. From this directory run

```sh
npm ci --ignore-scripts --no-audit --no-fund
CHROMIUM=/usr/bin/chromium FLOW=/absolute/path/to/flow npm test
```

The test loads the unmodified bpmn-js and dmn-js modelers in an offline
browser. It saves, edits and reopens the diagrams without a Flow plugin.
It reproduces the v1alpha1 refusal after the DMN editor omits the default
UNIQUE policy. It then checks a temporary v1alpha2 copy of the quote example.
The saved bytes require fresh approval. Both checked examples must agree
after a normal save, a task move and label edits. A changed rule must fail
the old expectation. An unknown extension attribute must give a positioned
diagnostic without echoing the attribute value.

Run `npm run test:editor` to isolate browser import, edit and export problems.
The full check also requires the `flow` binary. These npm packages are only
for this integration check.

# Open a facility and request an address correction

This small staff page uses plain HTML and the TypeScript client. A training
officer opens one facility by its exact record ID, requests a change and prints
a copy of the registered address. The browser uses scripted replies from the
client tests. Nothing is stored or sent to a registry. Reload to reset the demo.

## Run the page

Use Node 24 with npm and `bregctl` from the same release as this checkout.
Start at the Registry Stack repository root in Bash. The commands build a
local client tarball and install it in a fresh directory outside the checkout.
The project compiler can report a related disclosure warning about operators.
This page never reads linked operators.

```sh
client="$PWD/clients/typescript"
app="$(mktemp -d)"
npm --prefix "$client" ci
npm --prefix "$client" run build
archive="$(npm pack "$client" --ignore-scripts --silent --pack-destination "$app")"
cp "$client"/examples/facility/{index.html,page.ts,fixture.ts} "$app/"
mkdir "$app/fixtures"
cp "$client"/tests/fixtures/tasks/proposal-{draft-optional,submitted,approved,applied}.json "$app/fixtures/"
npm --prefix "$app" install --save-exact "$app/$archive" vite@7.3.8 typescript@5.9.3
node "$app/node_modules/.bin/registry-generate" \
  --register "facility=$PWD/products/breg/examples/facility" \
  --author-profile facility=facility-correction-author \
  --output "$app/service.ts"
"$app/node_modules/.bin/tsc" --strict --target ES2023 --module ESNext \
  --moduleResolution Bundler --resolveJsonModule --noEmit "$app/page.ts"
"$app/node_modules/.bin/vite" "$app" --host 127.0.0.1
```

Open the local URL Vite prints.

1. Choose **Open record** with the supplied ID. North Clinic is at 14 River Road.
2. Change **Address line** to `28 River Road`. Choose **Save draft**, check the
   proposed address and choose **Submit for review**.
3. Choose **Refresh status** once. The fixture returns an approval with application
   pending. **Print certificate** still shows 14 River Road.
4. Choose **Refresh status** again. The fixture returns an applied Proposal.
   The page reads the facility again. The certificate now shows 28 River Road.
5. Change a digit in the record ID and choose **Open record**. The page clears
   the certificate and shows the same message for a missing or concealed record.

Stop Vite with Ctrl+C. To repeat the journey automatically with Playwright's
Chromium installed, run these commands in the same shell. The test starts its own Vite server.

```sh
node "$client/node_modules/playwright-core/cli.js" install chromium
node "$client/tests/facility-browser.mjs" "$app"
```

## Adapt the page

Start with [page.ts](page.ts). The generated `service.ts` and `service.facility.ts`
belong to the generator. Regenerate them when the project changes. For JavaScript,
keep the same imports and calls and remove the type annotations and type imports.
Vite resolves the `.js` imports to the TypeScript sources.

- `facility.read` opens a record directly. Its `data` holds only fields the caller
  may read. A facility code is a different field. This project offers no filter
  for that code, so the page never scans a list to find it.
- `proposals.start` creates a draft. A declared author profile selects a route.
  BReg checks the caller on each request. Offer **Submit for review** only when
  `draft.can.submit.available` allows it. The helper uses the served condition.
- `proposals.get` reads the request by ID. The fixture advances on each refresh.
  In a service, a reviewer decides and a separately authorized actor applies the
  change. A refresh only reads. The certificate is an unsigned browser printout
  of the record revision shown. It uses no proposed values or reviewer comments.

For a real service, replace the fixture import, example ID and `fetch: fixture`
with your own record input and a page client behind Registry Session.

```ts
import { createRegistryClient } from './service.js'

const { facility } = createRegistryClient({ baseUrl: '/registry' })
```

The example service assigns `facility-reader` to a service and
`facility-correction-author` to a person. It does not give one signed-in
officer both permissions. Only offer the combined journey where your
approved project and Session routes already allow it for that person.
Keep tokens and service credentials out of the page. The [service preview
guide](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#preview-a-browser-service)
shows how to run a different project with sign-in and a declared function.

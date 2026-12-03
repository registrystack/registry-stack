# First-hour recipe reading

The drivers count the prose in the named sections they reach. These sections
describe the reader-facing portions of the commands and fixtures in each driver.
Each section is read once per product cell. A section describes the route even
when a later command is refused.

## rstack-dev

Start from the product's starter project. Check the generated development plan if the starter cannot use the managed plan directly. Start the project and use the reported local address. For a protected route, ask the development issuer for the named reader's bearer token and send it in an Authorization header. Keep the token file private.

## own-provider

Prepare the starter package and runtime file before serving. Choose the issuer, audience, allowed caller and required scopes. Provide the declared secret references and, for products with durable state, separate database credentials for setup and serving. Start the service in development posture and wait for readiness before obtaining credentials and calling the API.

## keycloak

Use the realm's caller client and the product's resource audience. Select the client's service-account grants and request the product scopes when obtaining the access token. Use the same issuer in the runtime and the token request.

## thunderid

Choose the product resource audience and the caller allowed to request it. Assign and request the product scopes. Configure the issuer for signed access tokens and the scope claim the issuer supplies. Where the route requires a person, sign in as the fixture user.

## breg

Use the editor's record read authority. Address the starter register and record in the URL and read the authorized record. Keep the record identifier for the later retained read.

## casework

Use the staff profile to list review policies on the managed path. Use the requester profile on the own-provider path. Select the profile in the request, since the service and human callers have distinct authority.

## messaging

Use the configured sender profile and an authorized caller. Send the starter reminder with its reviewed template, destination and idempotency key. Read the receipt with the same request and key when the managed starter has already submitted it.

## evidence

Use an authorized caller to read the available assertion definitions. Check that the selected issuer admits that caller. The starter binds a fixture source for the service to use when answering an assertion request.

## scheduling

Read the catalogue with the catalogue reader's token. Booking authority is a separate task grant with the resource, scope, and offering location fixed by the approved task.

## documents

Use the custodian caller and read the configured custody policies. The staff profile is separate from the custodian's document access. Keep the policy identifier for a subsequent reservation.

## coordinator

Use the admitted caller for the starter workflow and read the published workflow metadata. Keep the workflow identifier and version when creating or reading a run.

## adapter

Start the fixture source and use an allowed caller. Read the effective contract on the managed path. Submit the starter JSON request to the configured operation on the own-provider path. The facade uses its own binding when it calls the source.

## render

Package the starter bundle and use the authorized render caller. Read the document types on the managed path. On the own-provider path, select a declared type, send the fixture fields and issuance time, and check the returned PDF.

## discovery

Use the generated starter index and the public read route. This publication has no bearer-token step, so its public response does not supply an authenticated-read endpoint.

## breg-keep

Create a contact with the editor, wait for the signed creation event and retain its record identifier. Restart the managed process and read that same contact back using the editor's new token.

## coordinator-keep

Start a run with the pinned workflow version and a caller-chosen idempotency key. Restart the managed process and read the previously created run by its returned identifier.

## documents-keep

Reserve a version using the custody policy, the content digest and the byte length calculated from the file. Upload the bytes at the returned path and check delivery of the ready event. After restart, use the same document identifier to retrieve the exact ready version.

## messaging-keep

Send a second reminder with a distinct idempotency key. Retain the receipt identifier, restart the managed process and read that same receipt with the authenticated caller.

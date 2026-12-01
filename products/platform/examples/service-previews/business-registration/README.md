# Register a business

Start this project using the [preview instructions](../README.md). Open the
printed URL, enter a synthetic business name and registration number such as
`BR-BROWSER-2026-001` and select **Register business**. The confirmation reads
the new business Record from BReg.

- [service.yaml](service.yaml) names the register, frontend and function.
- [The BReg project](project/registry.yaml) defines the Record, unique
  registration number, Action and registrar access profile.
- [The startup journey](dev-journeys.yaml) seeds a separate business through
  the same Action.
- [dev.yaml](dev.yaml) selects the synthetic registrar and permits business
  reads and the registration function.
- [The registration function](functions/register-business/index.ts) receives
  a typed BReg client for the request and invokes the Action as the registrar.
- [The page code](web/src/page.ts) calls the function and reads the created
  Record with the generated client.

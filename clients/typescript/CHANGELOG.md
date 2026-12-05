# Changelog

## Unreleased

- Function bindings count request bytes before invoking a handler and return
  `function.body-too-large` when the request exceeds the function's limit.
- Function bindings generate a typed client for each declared product,
  including separately named BReg registers. Calls address products by the
  function's authored reference. Adapter and Render clients are server-only.

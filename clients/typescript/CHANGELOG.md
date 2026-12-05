# Changelog

## Unreleased

- Function bindings count request bytes before invoking a handler and return
  `function.body-too-large` when the request exceeds the function's limit.

# registry-flow-feel

The conditions of Registry Flow: a small part of FEEL, over typed values.
The crate reads a condition of a gateway or a cell of a decision table, checks
its names and types, answers it, and proves which paths of a gateway a value can
take. It reads no project, opens no file and knows no product.

The [checker guide](../registry-flow-core/README.md#conditions) describes the
language for authors of a process.

## Limits against hostile input

| Limit | Value |
| --- | --- |
| Text of one condition or cell | 16,384 bytes |
| Nested brackets | 32 |
| Comparisons in all conditions of one step | 10,000 |
| Written number | 19 digits before the point and 18 after it |
| Combinations of values that a proof walks | 16,384 |

Reaching a limit is an error and never an answer. Every comparison of a
condition is evaluated, so its cost depends on the condition and not on the
values. The parser checks the length first and the depth while it reads, so the
stack cannot run out.

## Answers

A condition answers yes, no or missing. A comparison with a missing value is
missing, also for `!=`. Only `= null` and `!= null` ask whether a value is
there. `choose` asks the paths of a gateway in their order. The first one that
is not surely no decides. If its answer is missing, the path that asks `= null`
for the missing value is taken.

`review` proves the same choice before a run. Conditions compare with written
values only, so all values between two of them behave alike. One example for each
such class proves the result for all of them. The order of two process values is
an extra case, which can include combinations that never happen. The proof then
covers more than can happen and never less.

An error names the value and what to do. It never carries the content of a value
that a run observed or of a text that the author wrote.

## Origin

The lexer, the parser and the evaluation are adapted from the FEEL engine of
[NanoBPM](https://github.com/nanobpm/nano-bpm) 0.30.1, licensed under
Apache-2.0. Some tests use rows of its table of
[feel-scala](https://github.com/camunda/feel-scala) behavior. The head of each
file names the original and the commit. These points were changed on purpose:

- a wrong type and an unknown name are errors, where FEEL gives `null`
- a comparison with a missing value has no answer, where `!=` is true in
  feel-scala
- numbers are exact decimals of any size
- a date and time needs `Z` or an offset
- calculations, functions, lists, `if`, `for` and `not` outside a table cell are
  refused

# Registry Stack HTTP API Conventions

Every generated OpenAPI document committed under `products/*/generated/` follows
these baseline conventions. `products/platform/scripts/check-api-conventions.py`
checks them automatically, and `products/platform/api-conventions-allowlist.yaml`
records existing exceptions as a strict ratchet (unrecorded deviations and stale
entries both fail).

## Rules

- **API-PROB-1 (Problem envelope):** `components.schemas.Problem` declares both
  `code` and `traceId` properties so every RFC 9457 problem response carries a
  stable machine code and trace identifier.
- **API-IDEM-1 (`Idempotency-Key` header):** Any operation declaring an
  `Idempotency-Key` header parameter uses `maxLength: 256` and pattern
  `^[!-~]+$` (or `^[\x21-\x7E]+$`, accepting all visible ASCII bytes including
  `,` and `;`), and documents `idempotency.key-invalid` in its `400` response.
- **API-PAGE-1 (Paginated list member):** Any `2xx` JSON response carrying
  `nextCursor` or `pageInfo` exposes its page items under the `items` member.
- **API-RESP-1 (Response description):** Every response other than `200`, `201`,
  and `204` says what that status means for the operation. Its `description` is
  not empty and not a success text such as `Success` or `OK`.
- **API-INT-1 (64-bit integer format):** Integer properties named
  `observedRevision`, `predecessorRevision`, `revision`, `byteSize`, or `length`
  declare `format: int64` or `format: uint64`.
- **API-FILE-1 (File size spelling):** Object schemas representing a file
  reference (containing `digest` or `mediaType`) use `byteSize` instead of bare
  `length`.
- **API-DESC-1 (No internal issue references):** Public OpenAPI documents do not
  contain parenthesized issue tracker numbers such as `(#1234)`.

## Updating the allowlist

Prefer fixing the owning OpenAPI generator over adding an allowlist entry. When
an exception is required (for example, a protocol-defined error envelope or a
legacy route awaiting a breaking revision), add one entry with `rule`, `spec`,
`location`, and `reason` to `products/platform/api-conventions-allowlist.yaml`.
Remove entries in the same change that fixes the underlying deviation.

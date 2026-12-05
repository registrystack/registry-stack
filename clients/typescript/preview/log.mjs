// SPDX-License-Identifier: Apache-2.0

// Keep each message on one line, including when it contains Unicode separators.
export function singleLogLine(message) {
  return message.replace(/\n|\r/g, '').replace(/[\p{Cc}\u2028\u2029]/gu, '')
}

export function functionDiagnosticScrubber(secrets, connections) {
  const values = new Set()
  for (const value of Object.values(secrets)) {
    values.add(value)
    if (value.isWellFormed()) values.add(encodeURIComponent(value))
  }
  for (const connection of Object.values(connections)) {
    if (connection.kind !== 'postgres') continue
    values.add(connection.url)
    values.add(encodeURIComponent(connection.url))
    const parsed = new URL(connection.url)
    for (const part of [parsed.username, parsed.password]) {
      values.add(part)
      try {
        values.add(decodeURIComponent(part))
      } catch {
        // A malformed escape still leaves the exact component available above.
      }
    }
  }
  const literals = [...values].filter(Boolean).sort((a, b) => b.length - a.length).map(RegExp.escape)
  const pattern = new RegExp(['rsp1_[A-Za-z0-9_-]*', ...literals].join('|'), 'gu')
  return message => message.replace(pattern, '[redacted]')
}

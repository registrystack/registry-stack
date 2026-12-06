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
    const { password } = new URL(connection.url)
    values.add(password)
    values.add(encodeURIComponent(password))
    try {
      values.add(decodeURIComponent(password))
    } catch {
      // A malformed escape still leaves the URL's password available above.
    }
  }
  const literals = [...values].filter(Boolean).sort((a, b) => b.length - a.length).map(RegExp.escape)
  const pattern = new RegExp(['rsp1_[A-Za-z0-9_-]*', ...literals].join('|'), 'gu')
  return message => message.replace(pattern, '[redacted]')
}

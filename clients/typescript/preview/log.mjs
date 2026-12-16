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
    const { password } = connection
    if (typeof password !== 'string' || !password) continue
    values.add(password)
    if (password.isWellFormed()) {
      const encodedPassword = encodeURIComponent(password)
      const urlPassword = Object.assign(new URL('postgresql://host'), { password }).password
      values.add(encodedPassword)
      values.add(encodeURIComponent(encodedPassword))
      values.add(urlPassword)
      values.add(encodeURIComponent(urlPassword))
    }
  }
  const literals = [...values].filter(Boolean).sort((a, b) => b.length - a.length).map(RegExp.escape)
  const pattern = new RegExp(['rsp1_[A-Za-z0-9_-]*', ...literals].join('|'), 'gu')
  return message => message.replace(pattern, '[redacted]')
}

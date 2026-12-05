// SPDX-License-Identifier: Apache-2.0

// Keep each message on one line, including when it contains Unicode separators.
export function singleLogLine(message) {
  return message.replace(/\n|\r/g, '').replace(/[\p{Cc}\u2028\u2029]/gu, '')
}

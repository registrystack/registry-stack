// The trace join for one signed function call: the identifier Session returns to the
// caller as registry-call-id is the callId of the call's admit and swap entries in Session's
// journal, and the record.traceId BReg writes for the request the swap let through. When the
// call also reaches Casework, it is the record.traceId of a Casework audit entry too.
// It reads journal text only, and reports which journal lacks the identifier, never an entry.
import assert from 'node:assert/strict'

// Complete lines only. A writer can leave an unfinished final line, which its reader skips.
export function journalRecords(text) {
  const end = text.lastIndexOf('\n')
  if (end < 0) return []
  return text.slice(0, end).split('\n').map(line => {
    try {
      return JSON.parse(line).record
    } catch {
      throw new Error('A journal has a malformed complete entry.')
    }
  })
}

export function traceJoin(callId, { session, breg, casework }) {
  assert.match(callId, /^[0-9a-f]{32}$/u, 'A call ID is 32 lowercase hex digits.')
  const actions = [...new Set(journalRecords(session)
    .filter(record => record?.callId === callId && record.outcome === 'ok')
    .map(record => record.action))].sort()
  assert.ok(actions.includes('function-admit') && actions.includes('function-swap'),
    'The Session journal does not hold an admit and a swap with the returned call ID.')
  const traced = journalRecords(breg).filter(record => record?.traceId === callId).length
  assert.ok(traced > 0, 'The BReg audit holds no entry with the call\'s trace ID.')
  if (casework === undefined) return { session: actions, breg: traced }
  const reviewed = journalRecords(casework).filter(record => record?.traceId === callId).length
  assert.ok(reviewed > 0, 'The Casework audit holds no entry with the call\'s trace ID.')
  return { session: actions, breg: traced, casework: reviewed }
}

// The swaps Session allowed for one call: the product each reached and under which authority.
export function callSwaps(callId, session) {
  return journalRecords(session)
    .filter(record => record?.callId === callId && record.action === 'function-swap' && record.outcome === 'ok')
    .map(record => [record.product, record.authority, record.serviceRole].filter(Boolean).join(' '))
    .sort()
}

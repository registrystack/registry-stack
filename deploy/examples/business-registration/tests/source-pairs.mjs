// The reviewed-source journey's check of the source pair on the calls that
// reached Casework.

// The identifier the sender accepts in a path: a lower-case hyphenated UUID.
const identifier = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

// The shape a Casework call matches, if any: the method as written, each
// fixed segment byte for byte, each {placeholder} an identifier. The query
// does not take part.
export function shapeOf(shapes, method, path) {
  const written = path.split('?')[0].split('/')
  return shapes.find(shape => {
    const segments = shape.path.split('/')
    return shape.method === method && segments.length === written.length && segments.every((segment, index) =>
      /^\{[A-Za-z]+\}$/.test(segment) ? identifier.test(written[index]) : segment === written[index])
  })
}

// Each recorded call that breaks the rule: a call of a shape carries the
// whole pair with the expected profile; any other call carries neither
// source header.
export function pairViolations(calls, shapes, profile) {
  const violations = []
  for (const call of calls) {
    const headers = [call.sourceProfile, call.sourceAuthorization]
    const reason = shapeOf(shapes, call.method, call.path)
      ? headers.includes(null) ? 'shape call without the pair'
        : call.sourceProfile !== profile || call.sourceAuthorization !== 'B' ? 'shape call with another profile' : undefined
      : headers.some(value => value !== null) ? 'source header off the sender shapes' : undefined
    if (reason) violations.push({ method: call.method, path: call.path.split('?')[0], reason })
  }
  return violations
}

// The Casework review routes that take the reviewer's source credential
// (Registry-Source-Authorization with Registry-Source-Profile), each with the
// query names Casework defines for it. A copy of
// products/casework/contracts/source-pair-routes.json, which the preview tests
// hold this list equal to, because the published preview does not ship that file.
export const sourcePairShapes = Object.freeze([
  { method: 'POST', path: '/v1/directory/caseload/apply', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/directory/caseload/preview', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/directory/clocks/recompute/apply', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/directory/clocks/recompute/preview', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-requests/{requestId}/clocks', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-requests/{requestId}/history', query: ['accessProfile', 'cursor', 'limit'] },
  { method: 'POST', path: '/v1/review-requests/{requestId}/notes', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-tasks', query: ['accessProfile', 'cursor', 'limit', 'marker', 'ownership', 'queue', 'reference', 'sort', 'subjectDigest', 'subjectId', 'subjectSource', 'subjectType', 'subjectVersion'] },
  { method: 'GET', path: '/v1/review-tasks/holdings', query: ['accessProfile', 'cursor', 'limit', 'marker', 'ownership', 'queue', 'reference', 'sort', 'subjectDigest', 'subjectId', 'subjectSource', 'subjectType', 'subjectVersion'] },
  { method: 'GET', path: '/v1/review-tasks/next', query: ['accessProfile', 'cursor', 'limit', 'marker', 'ownership', 'queue', 'reference', 'sort', 'subjectDigest', 'subjectId', 'subjectSource', 'subjectType', 'subjectVersion'] },
  { method: 'GET', path: '/v1/review-tasks/own-decisions', query: ['accessProfile', 'cursor', 'limit', 'queue'] },
  { method: 'GET', path: '/v1/review-tasks/supervision', query: ['accessProfile', 'cursor', 'limit', 'queue', 'requestId'] },
  { method: 'GET', path: '/v1/review-tasks/{taskId}', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/asks', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/assign', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/claim', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-tasks/{taskId}/context', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/decisions', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/delegate', query: ['accessProfile'] },
  { method: 'DELETE', path: '/v1/review-tasks/{taskId}/draft', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-tasks/{taskId}/draft', query: ['accessProfile'] },
  { method: 'PUT', path: '/v1/review-tasks/{taskId}/draft', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-tasks/{taskId}/task-grants', query: ['accessProfile'] },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/task-grants', query: ['accessProfile'] },
  { method: 'GET', path: '/v1/review-tasks/{taskId}/task-templates', query: ['accessProfile'] },
].map(shape => Object.freeze({ ...shape, query: Object.freeze(shape.query) })))

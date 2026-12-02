function bounded(value: unknown, maximumLength: number) {
  return typeof value === 'string' && value.length > 0 && value.length <= maximumLength ? value : undefined
}

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

// The digest of the exact application content the Coordinator read, as one
// JSON array, so Casework's review subject names that content.
export async function digestApplication(applicationId: string, revisionId: string, activity: string, site: string) {
  const canonical = new TextEncoder().encode(JSON.stringify([applicationId, revisionId, activity, site]))
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', canonical))
  return 'sha256:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

export async function handleDigest(request: Request) {
  if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)
  let submitted: Record<string, unknown> | null
  try {
    submitted = await request.json()
  } catch {
    return answer({ message: 'Send the application content as JSON.' }, 400)
  }
  const applicationId = bounded(submitted?.applicationId, 64)
  const revisionId = bounded(submitted?.revisionId, 64)
  const activity = bounded(submitted?.activity, 160)
  const site = bounded(submitted?.site, 160)
  if (!applicationId || !revisionId || !activity || !site) {
    return answer({ message: 'Send the application ID, revision, activity and site.' }, 400)
  }
  return answer({ digest: await digestApplication(applicationId, revisionId, activity, site) }, 200)
}

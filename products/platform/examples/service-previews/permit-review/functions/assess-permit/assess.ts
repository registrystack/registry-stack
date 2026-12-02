export type Assessment = 'standard' | 'conditions'

// Night work or work on a public road carries standard conditions. The
// assessment is advice the Coordinator records; it decides nothing.
export function assess(activity: string, site: string): Assessment {
  const text = (activity + ' ' + site).toLowerCase()
  return /\bnight\b|\broad\b/u.test(text) ? 'conditions' : 'standard'
}

function bounded(value: unknown, maximumLength: number) {
  if (typeof value !== 'string') return undefined
  const text = value.trim()
  return text.length > 0 && text.length <= maximumLength ? text : undefined
}

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

export async function handleAssessment(request: Request) {
  if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)
  let submitted: { activity?: unknown; site?: unknown } | null
  try {
    submitted = await request.json()
  } catch {
    return answer({ message: 'Send the application details as JSON.' }, 400)
  }
  const activity = bounded(submitted?.activity, 160)
  const site = bounded(submitted?.site, 160)
  if (!activity || !site) return answer({ message: 'Send an activity and a site.' }, 400)
  return answer({ assessment: assess(activity, site) }, 200)
}

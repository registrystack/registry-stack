import { RegistryError } from '@registrystack/client/core'
import { FunctionProblem } from '@registrystack/client/functions'

type RegistrationCommand = {
  input: { legalName: string; registrationNumber: string }
  idempotencyKey: string
}

type RegistrationResult = { recordId: string } | { status: number }

type RegistrationBody = {
  legalName?: unknown
  registrationNumber?: unknown
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

function boundedText(value: unknown, maximumLength: number) {
  if (typeof value !== 'string') return undefined
  const text = value.trim()
  return text.length > 0 && text.length <= maximumLength ? text : undefined
}

export function makeRegistrationHandler(
  register: (command: RegistrationCommand) => Promise<RegistrationResult>,
) {
  return async (request: Request) => {
    if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)

    const idempotencyKey = request.headers.get('idempotency-key')
    if (!idempotencyKey || !uuid.test(idempotencyKey)) {
      return answer({ message: 'Send the registration attempt key.' }, 400)
    }

    let submitted: RegistrationBody | null
    try {
      submitted = await request.json()
    } catch {
      return answer({ message: 'Send the business details as JSON.' }, 400)
    }
    const legalName = boundedText(submitted?.legalName, 160)
    const registrationNumber = boundedText(submitted?.registrationNumber, 32)
    if (!legalName || !registrationNumber) {
      return answer({ message: 'Send a business name and registration number within the stated limits.' }, 400)
    }

    try {
      const result = await register({
        idempotencyKey,
        input: { legalName, registrationNumber },
      })
      if ('status' in result) {
        const status = result.status >= 400 && result.status < 500 ? result.status : 502
        return answer({ message: 'BReg refused the business registration.' }, status)
      }
      if (!uuid.test(result.recordId)) throw new Error('BReg returned no business Record.')
      return answer({ recordId: result.recordId }, 200)
    } catch (error) {
      if (error instanceof FunctionProblem ||
        error instanceof RegistryError && (error.status === 401 || error.status === 429)) throw error
      return answer({
        message: 'The registration outcome is unavailable. Check the register before trying again.',
      }, 502)
    }
  }
}

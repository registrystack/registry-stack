/** An application problem an author can return by throwing from a function. */
export class FunctionProblem extends Error {
  readonly status: number
  readonly code: string
  readonly detail?: string
  readonly extras: Readonly<Record<string, unknown>>

  constructor(status: number, code: string, detail?: string, extras: Record<string, unknown> = {}) {
    if (!Number.isInteger(status) || status < 400 || status > 599 || !/^[a-z0-9][a-z0-9_.-]{0,127}$/u.test(code)) {
      throw new TypeError('A function problem needs an HTTP error status and a problem code.')
    }
    super(detail ?? code)
    this.name = 'FunctionProblem'
    this.status = status
    this.code = code
    this.detail = detail
    this.extras = Object.freeze({ ...extras })
  }
}

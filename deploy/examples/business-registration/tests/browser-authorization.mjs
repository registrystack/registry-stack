export class BrowserAuthorizationError extends Error {}

export class BrowserAuthorizationHeaders {
  #inspections = []

  observe(request) {
    const inspection = {
      label: `request #${this.#inspections.length + 1} (${request.method()} ${request.resourceType()})`,
      status: 'inspection pending',
    }
    inspection.done = (async () => {
      try {
        inspection.status = await request.headerValue('authorization') === null ? 'absent' : 'present'
      } catch {
        inspection.status = 'inspection rejected'
      }
    })()
    this.#inspections.push(inspection)
  }

  async assertAbsent(timeoutMs = 10_000) {
    let timer
    const deadline = new Promise(resolve => {
      timer = setTimeout(resolve, timeoutMs, 'deadline')
    })
    try {
      // Include requests observed during inspection under the same deadline.
      let checked = 0
      while (checked < this.#inspections.length) {
        const batch = this.#inspections.slice(checked)
        const completed = Promise.all(batch.map(inspection => inspection.done))
        if (await Promise.race([completed, deadline]) === 'deadline') break
        checked += batch.length
      }
    } finally {
      clearTimeout(timer)
    }

    const failures = this.#inspections
      .filter(({ status }) => status !== 'absent')
      .map(({ label, status }) => {
        const detail = status === 'inspection pending' ? `${status} after ${timeoutMs} ms` : status
        return `${label}: Authorization header ${detail}`
      })
    if (failures.length) throw new BrowserAuthorizationError(failures.join('\n'))
  }
}

const dateOnly = /^\d{4}-\d{2}-\d{2}$/

export function nextExpiry(value: unknown) {
  if (typeof value !== 'string' || !dateOnly.test(value)) return undefined
  const date = new Date(value + 'T00:00:00Z')
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value
    || date.getUTCFullYear() === 9999) return undefined
  const month = date.getUTCMonth()
  date.setUTCFullYear(date.getUTCFullYear() + 1)
  if (date.getUTCMonth() !== month) date.setUTCDate(0)
  return date.toISOString().slice(0, 10)
}

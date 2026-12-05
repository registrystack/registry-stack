export type Registration = { legalName: string; registrationNumber: string }

/**
 * Prepare register-business's input from the page's two fields. It is pure, so a retry of the
 * same attempt prepares the same input.
 */
export function prepare({ legalName, registrationNumber }: Registration): Registration {
  return { legalName: legalName.trim(), registrationNumber: registrationNumber.trim() }
}

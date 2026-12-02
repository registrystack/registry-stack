export type Registration = { legalName: string; registrationNumber: string }

/**
 * Prepare register-business's input from the page's two fields. It is pure, so a retry of the
 * same attempt prepares the same input. The reference host runs only this export, with its own
 * reviewed client and the caller's credential; this function never sees either.
 */
export function prepare({ legalName, registrationNumber }: Registration): Registration {
  return { legalName: legalName.trim(), registrationNumber: registrationNumber.trim().toUpperCase() }
}

import type { casework } from '@registrystack/client-node'

declare const policy: casework.ReviewPolicy
declare const closure: casework.ReviewPolicyClosure

for (const answer of [policy.requiredAnswers?.sample, closure.requiredAnswers?.sample]) {
  if (answer) {
    const version: string = answer.version
    const digest: casework.ContentDigest = answer.digest
    const outcome: string = answer.outcome
    const intervals: readonly number[] = answer.expiresAfterSeconds
    void version; void digest; void outcome; void intervals
  }
}

const policyLimit: number | undefined = policy.outcomes?.[0]?.maximumPublicReasonLength
const closureLimit: number | undefined = closure.outcomes?.[0]?.maximumPublicReasonLength
void policyLimit; void closureLimit

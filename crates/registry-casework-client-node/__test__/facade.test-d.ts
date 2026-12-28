import './ask-timing.test-d'
import { CaseworkClient, CaseworkClientError, submissionDigest, type ContentDigest, type SubjectBinding,
  type HumanIdentity, type PolicyBinding, type ReviewCreateRequest, type ReviewRequestAccepted,
  type ReviewTask, type SupervisoryReviewTask, type StaffingDiagnostic, type ReviewTaskDecisionRequest, type ReviewStaffingQuery, type ReviewTaskMarker,
  type ReviewCaseloadMoveRequest, type ReviewClockRecomputeRequest, type ReviewPolicyClosure,
  type ReviewStagePolicy, type RoutingRule, type ReviewResultFile, type ReviewTaskFile,
  type RequiredReviewAnswer } from '../client'
const client = new CaseworkClient({ baseUrl: 'https://casework.example.test/', attemptTimeoutMilliseconds: 1500, maximumResponseBytes: 1500, maximumMutationRetries: 0 })
// @ts-expect-error the public response-bound name is maximumResponseBytes
new CaseworkClient({ baseUrl: 'https://casework.example.test/', maxResponseBytes: 1500 })
// @ts-expect-error null is not an omission in JavaScript configuration
new CaseworkClient({ baseUrl: 'https://casework.example.test/', attemptTimeoutMilliseconds: null })
// @ts-expect-error trust roots are PEM text, not binary data
new CaseworkClient({ baseUrl: 'https://casework.example.test/', trustedRootCertificates: Buffer.from('certificate') })
// @ts-expect-error the per-exchange timeout is named for one attempt
new CaseworkClient({ baseUrl: 'https://casework.example.test/', requestTimeoutMilliseconds: 1500 })
// @ts-expect-error the retry ceiling uses the authored maximum spelling
new CaseworkClient({ baseUrl: 'https://casework.example.test/', maxMutationRetries: 0 })
const token = 'one-call-secret', profile = 'staff', id = '00000000-0000-4000-8000-000000000001'
const digest: ContentDigest = `sha256:${'a'.repeat(64)}`
const subject: SubjectBinding = { source: 'registry', type: 'proposal', id: 'proposal-1', version: '1', digest }
const policy: PolicyBinding = { id: 'review', version: '1', digest }
declare const explainedPolicy: ReviewPolicyClosure
const answerPin = { version: '1', digest, outcome: 'found' }
const source = { policy: 'fire_safety', procedure: 'permit', step: 'inspect',
  question: { venue: 'venue' }, result: { access: 'access' } }
const answers: NonNullable<ReviewPolicyClosure['requiredAnswers']> = {
  legacy: { ...answerPin, expiresAfterSeconds: [3600] },
  timed: { ...answerPin, from: { ...source, untimed: false }, expiresAfterSeconds: [3600] },
  inspection: { ...answerPin, from: { ...source, untimed: true } },
}
const step: string | undefined = explainedPolicy.requiredAnswers?.inspection.from?.step
const access: string | undefined = answers.inspection.from?.result?.access
// @ts-expect-error a missing interval needs an explicitly untimed source
const missingInterval: RequiredReviewAnswer = { ...answerPin, from: source }
// @ts-expect-error an untimed source cannot also require a timer
const mixedTiming: RequiredReviewAnswer = { ...answerPin, from: { ...source, untimed: true }, expiresAfterSeconds: [3600] }
void step; void access; void missingInterval; void mixedTiming
declare const explainedStage: ReviewStagePolicy
declare const explainedRule: RoutingRule
const policyLabel: string | undefined = explainedPolicy.label
const stageLabel: string | undefined = explainedStage.label
const stagePublicProgressCode: string | undefined = explainedStage.publicProgressCode
const stageOutcomes: ReadonlyArray<string> | undefined = explainedStage.outcomes
const ruleLabel: string | undefined = explainedRule.label
void policyLabel; void stageLabel; void stagePublicProgressCode; void stageOutcomes; void ruleLabel
const submitted: ReviewCreateRequest = { policy, subject, requesterReference: 'proposal-1', context: { mode: 'submitted', snapshot: { reference: 'proposal-1' } } }
const initiator: HumanIdentity = { issuer: 'https://issuer.example.test', principalClaim: 'sub', subject: 'person-1' }
const initiated: ReviewCreateRequest = { ...submitted, initiator, title: 'Review application' }
void initiated
// @ts-expect-error a human identity must carry the claim that gives its value meaning
const unboundInitiator: HumanIdentity = { issuer: 'https://issuer.example.test', subject: 'person-1' }
void unboundInitiator
const corrected: ReviewCreateRequest = { ...submitted, firstSubmittedAt: '2026-01-05T08:00:00.123456Z', changedInputs: ['child-name'], comparedSubmissionDigest: digest }
const untimed: string | undefined = submitted.firstSubmittedAt
void corrected; void untimed
const asked: ReviewCreateRequest = { ...submitted, work: { procedure: 'small-event-permit', step: 'check-place', round: 2 } }
const askedFirst: ReviewCreateRequest = { ...submitted, work: { procedure: 'small-event-permit', step: 'check-place' } }
void asked; void askedFirst
// @ts-expect-error work names a step of its procedure
const askedWithoutStep: ReviewCreateRequest = { ...submitted, work: { procedure: 'small-event-permit' } }
void askedWithoutStep
const current: ReviewCreateRequest = { ...submitted, context: { mode: 'current-source', binding: { reference: 'proposal-1' } } }
void client.createOrRecoverReviewRequest(token, 'requester', 'submit-1', current, digest)
const computed: ContentDigest = submissionDigest('producer', subject.source, submitted)
void client.createOrRecoverReviewRequest(token, 'requester', 'submit-2', submitted, computed)
// @ts-expect-error admission requires the expected immutable policy binding
const missingPolicy: ReviewCreateRequest = { subject, requesterReference: 'proposal-1', context: { mode: 'submitted', snapshot: {} } }
void missingPolicy
const query: ReviewStaffingQuery = { queue: 'review', ownership: 'assigned-to-me', subjectSource: subject.source, subjectType: subject.type, subjectId: subject.id, subjectVersion: subject.version, subjectDigest: subject.digest, sort: 'due', limit: 25 }
void client.reviewTasks(token, profile, query).then(({ value }) => { const task: ReviewTask | undefined = value.items[0]; void task })
void client.reviewTasks(token, profile, query).then(({ value }) => { const unread: number | undefined = value.items[0]?.unreadMessages; void unread })
void client.nextReviewTask(token, profile, query).then(({ value }) => { const task: ReviewTask | null = value; void task })
void client.reviewTaskHoldings(token, profile, query)
void client.reviewPolicies(token, profile)
void client.reviewPolicy(token, profile, 'review')
const accepted: ReviewRequestAccepted = { requestId: id, subject, policy, submissionDigest: digest }
void client.reviewRequest(token, 'requester', id)
void client.reviewResult(token, 'requester', accepted)
void client.reviewResults(token, 'requester', { limit: 25 })
void client.cancelReviewRequest(token, 'requester', accepted, 'cancel-1', { subject, reason: 'Superseded' })
void client.claimReviewTask(token, profile, id, 1, 'claim-1')
void client.releaseReviewTask(token, profile, id, 2, 'release-1')
void client.assignReviewTask(token, profile, id, 2, 'assign-1', { assignee: { issuer: 'https://issuer.example', subject: 'staff-2' } })
void client.delegateReviewTask(token, profile, id, 2, 'delegate-1', { delegate: { issuer: 'https://issuer.example', subject: 'staff-2' } })
void client.reviewTaskDraft(token, profile, id)
void client.saveReviewTaskDraft(token, profile, id, 2, 'draft-1', { body: { note: 'Private' } })
void client.deleteReviewTaskDraft(token, profile, id, 2, 'delete-1')
const file: ReviewResultFile = { documentId: id, versionId: id, digest, mediaType: 'application/pdf', byteSize: 3 }
void client.attachReviewTaskFile(token, profile, id, 'application/pdf', Buffer.from('pdf')).then(({ value }) => { const attached: ReviewTaskFile = value; void attached })
void client.reviewTaskFile(token, profile, id).then(({ value }) => { const ready: boolean = value.status === 'ready'; void ready })
void client.removeReviewTaskFile(token, profile, id)
void client.openReviewTaskFile(token, profile, id, file).then(({ value }) => { const bytes: Buffer = value; void bytes })
void client.openReviewTaskContextFile(token, profile, id, file).then(({ value }) => { const bytes: Buffer = value; void bytes })
void client.openReviewResultFile(token, 'requester', id, file).then(({ value }) => { const bytes: Buffer = value; void bytes })
// @ts-expect-error a file reference names one exact version
void client.openReviewResultFile(token, 'requester', id, { documentId: id })
const decision: ReviewTaskDecisionRequest = { decision: { type: 'approve', outcome: 'approved', publicReason: 'Approved as submitted.' } }
// @ts-expect-error an approval names one of the policy's approval outcomes
const bareApproval: ReviewTaskDecisionRequest = { decision: { type: 'approve' } }
void bareApproval
void client.decideReviewTask(token, profile, id, 2, 'decision-1', decision)
void client.askApplicant(token, profile, id, 2, 'ask-1', { text: 'Send the signed form.', wants: [{ kind: 'answer' }] }).then(({ value }) => { const marker: ReviewTaskMarker | undefined = value.task.marker; void marker })
void client.reviewHistory(token, profile, id, { limit: 25 })
void client.ownReviewDecisions(token, profile, { limit: 25 }).then(({ value }) => {
  const title: string | undefined = value.items[0]?.title
  void title
})
void client.reviewTask(token, profile, id).then(({ value }) => {
  const held: boolean = value.heldByCaller
  const title: string | undefined = value.title
  void held; void title
})
void client.reviewTaskContext(token, profile, id).then(({ value }) => {
  const title: string | undefined = value.title
  void title
})
void client.supervisoryReviewTasks(token, 'supervisor', { requestId: id, limit: 25 })
for (const state of ['open', 'held', 'decided'] as const) {
  void client.supervisoryReviewTasks(token, 'supervisor', { queue: 'review', requestId: id, state, cursor: id, limit: 25 })
}
// @ts-expect-error reviewer ownership is not a supervisory task state
void client.supervisoryReviewTasks(token, 'supervisor', { state: 'unclaimed' })
void client.reviewAccountability(token, 'supervisor', id)
const movement: ReviewCaseloadMoveRequest = { from: { issuer: 'https://issuer.example', subject: 'staff-1' }, to: { issuer: 'https://issuer.example', subject: 'staff-2' }, reason: 'Cover' }
void client.previewCaseloadMove(token, 'administrator', movement)
void client.applyCaseloadMove(token, 'administrator', 'move-1', { previewId: id })
const recompute: ReviewClockRecomputeRequest = { taskIds: [id] }
void client.previewClockRecompute(token, 'administrator', recompute)
void client.applyClockRecompute(token, 'administrator', 'recompute-1', { previewId: id })
const error = {} as CaseworkClientError
const unknown: boolean = error.outcomeUnknown
const problemType: string | undefined = error.problemType
void unknown
void problemType
// @ts-expect-error WorkItem lifecycle was removed
void client.listWorkItems(token, profile, {})
// @ts-expect-error generic source action execution was removed
void client.decideWorkItem(token, profile, {})

// @ts-expect-error partial SubjectBinding selectors cannot name exact work
const partial: ReviewStaffingQuery = { subjectId: "proposal-1" }
void partial

void client.previewReviewTaskTemplates(token, profile, { taskId: id, sourceProfile: 'source-reviewer' })
void client.listReviewTaskGrants(token, profile, { taskId: id })
// @ts-expect-error positional source profile and task ID cannot name a task grant read
void client.previewReviewTaskTemplates(token, profile, 'source-reviewer', id)
// @ts-expect-error positional source profile and task ID cannot name a task grant read
void client.listReviewTaskGrants(token, profile, 'source-reviewer', id)

const currentPolicyRequest: ReviewCreateRequest = { ...submitted, policy: { id: 'review' } }
void client.createOrRecoverReviewRequest(token, 'requester', 'default-policy', currentPolicyRequest, digest)
// @ts-expect-error a strict policy selector needs both version and digest
const missingPolicyDigest: ReviewCreateRequest = { ...submitted, policy: { id: 'review', version: '1' } }
// @ts-expect-error a strict policy selector needs both version and digest
const missingPolicyVersion: ReviewCreateRequest = { ...submitted, policy: { id: 'review', digest } }
// @ts-expect-error an accepted request must retain a concrete policy binding
const unboundAccepted: ReviewRequestAccepted = { ...accepted, policy: { id: 'review' } }
void missingPolicyDigest; void missingPolicyVersion; void unboundAccepted

const staffingNotice: StaffingDiagnostic = 'no-cover-available'
const supervisionNotice: SupervisoryReviewTask = { taskId: id, requestId: id, queue: 'review', revision: 1, state: 'open', staffingDiagnostic: staffingNotice }
void supervisionNotice
void client.reviewTasks(token, profile).then(({ value }) => {
  const diagnostic: StaffingDiagnostic | undefined = value.items[0]?.staffingDiagnostic
  void diagnostic
})
// @ts-expect-error staffing diagnostics use a closed vocabulary
const unknownStaffingNotice: StaffingDiagnostic = 'unavailable'
void unknownStaffingNotice
// @ts-expect-error AssignmentContext was unused and removed from the maintained contract
import type { AssignmentContext } from '../client'

const sourceCredential: import('../client').HumanSourceCredential = { sourceProfile: 'source-reader', token: 'separate-call-secret' }
const nativeSourceContract: string = client.humanSourceCredentialContract()
void nativeSourceContract
void client.reviewTasks(token, profile, undefined, undefined, sourceCredential)
void client.claimReviewTask(token, profile, id, 1, 'claim', undefined, sourceCredential)
void client.previewReviewTaskTemplates(token, profile, { taskId: id, sourceCredential })
// @ts-expect-error the explicit source selector is required with a source bearer
void client.reviewTasks(token, profile, undefined, undefined, { token: 'source' })
// @ts-expect-error credentials are opaque strings, not decoded claim objects
void client.reviewTasks(token, profile, undefined, undefined, { sourceProfile: 'source-reader', token: { sub: 'person' } })

const liveAnswer: import("../client").ReviewContextAnswer = { text: "Why", documents: [], answeredAt: "2026-11-27T00:00:00Z" }
void liveAnswer

void client.operatorReviewRequests(token, 'operator', { state: 'reviewing', minAgeSeconds: 300, limit: 1 })
void client.operatorReviewRequest(token, 'operator', id)
void client.completionDeliveries(token, 'operator', { requestId: id, state: 'dead-lettered', cursor: id })
void client.completionDelivery(token, 'operator', id)
void client.completionDelivery(token, 'recovery', id).then(({ value }) => {
  if (value.redeliveryGeneration !== undefined) {
    void client.redeliverCompletion(token, 'recovery', id, value.redeliveryGeneration, 'wake', { reasonCode: 'incident' })
  }
})
// @ts-expect-error the redelivery reason is a closed code
void client.redeliverCompletion(token, 'recovery', id, 7, 'wake', { reasonCode: 'free-text' })
// @ts-expect-error delivery states cannot select review requests
void client.operatorReviewRequests(token, 'operator', { state: 'pending' })
// @ts-expect-error operator reads take no source profile
void client.completionDelivery(token, 'operator', id, 'source')

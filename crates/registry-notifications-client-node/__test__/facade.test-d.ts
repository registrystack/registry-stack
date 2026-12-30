import {
  NotificationsClient,
  NotificationsClientError,
  type MessageReceipt,
  type MessageView,
  type NotificationsOutcome,
  type NotificationsProblemCode,
  type NotificationsProtocolFailure,
  type SubmitMessageRequest,
  type TemplatePreview,
  type TemplatePreviewRequest,
} from '../client'

const client = new NotificationsClient({
  baseUrl: 'https://notifications.example.test/',
  maximumResponseBytes: 1500,
  trustedRootCertificates: '-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----',
})
// @ts-expect-error the public response-bound name is maximumResponseBytes
new NotificationsClient({ baseUrl: 'https://notifications.example.test/', maxResponseBytes: 1500 })
// @ts-expect-error null is not an omission in JavaScript configuration
new NotificationsClient({ baseUrl: 'https://notifications.example.test/', attemptTimeoutMilliseconds: null })
const once = new NotificationsClient({ baseUrl: 'https://notifications.example.test/', maximumMutationRetries: 0 })
void once
const token: string = 'header.payload.signature'
const messageId = '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d'
const templated: SubmitMessageRequest = {
  senderProfile: 'reminders-sms',
  to: { phone: '+15550100' },
  template: { id: 'appointment-reminder', version: '1' },
  locale: 'en',
  data: { time: '10:00' },
  correlationId: 'case-42',
}
const direct: SubmitMessageRequest = {
  senderProfile: 'notices-email',
  to: { email: 'person@example.test' },
  fixedRecipient: true,
  content: { subject: 'Notice', text: 'Your appointment is confirmed.' },
  notBefore: '2026-09-25T10:00:00Z',
  expiresAt: '2026-09-26T10:00:00Z',
}

const health: Promise<NotificationsOutcome<null>> = client.health()
const ready: Promise<NotificationsOutcome<null>> = client.ready()
const receipt: Promise<NotificationsOutcome<MessageReceipt>> = client.submit(token, 'reminder-1', templated)
void client.submit(token, 'notice-1', direct)
const view: Promise<NotificationsOutcome<MessageView>> = client.message(token, messageId)
const previewRequest: TemplatePreviewRequest = { locale: 'en', data: { time: '10:00' } }
const cancelled: Promise<NotificationsOutcome<MessageView>> = client.cancel(token, messageId)
const preview: Promise<NotificationsOutcome<TemplatePreview>> = client.preview(token, 'appointment-reminder', '1', previewRequest)
void cancelled
void preview
void health
void ready
void receipt
void view

async function statusOf(): Promise<string> {
  const outcome = await client.message(token, messageId)
  const traceId: string = outcome.traceId
  void traceId
  const attempts: ReadonlyArray<{ readonly outcome: string }> = outcome.value.attempts
  void attempts
  return outcome.value.status
}
void statusOf

function recover(error: unknown): NotificationsProblemCode | NotificationsProtocolFailure | undefined {
  if (!(error instanceof NotificationsClientError)) return undefined
  if (error.kind === 'problem') return error.code
  return error.protocolFailure
}
void recover

const known: NotificationsProblemCode = 'idempotency.key-reused'
void known

const refusals: ReadonlyArray<NotificationsProblemCode> = ['acting-for.unsupported', 'call-context.invalid']
void refusals

const limits: ReadonlyArray<NotificationsProblemCode> = ['rate-limit.exceeded', 'quota.exceeded', 'recipient-quota.exceeded']
void limits

function waitFor(error: NotificationsClientError): number | undefined {
  if (error.kind === 'problem' && error.status === 429) return error.retryAfterSeconds
  return undefined
}
void waitFor

// @ts-expect-error the recipient is one email address or one phone number
const neither: SubmitMessageRequest = { senderProfile: 'reminders-sms', to: {}, content: { text: 'x' } }
void neither
// @ts-expect-error the idempotency key is required
void client.submit(token, templated)

async function segmentsOf(): Promise<number | undefined> {
  const outcome = await client.preview(token, 'appointment-reminder', '1', previewRequest)
  const text: string = outcome.value.parts.text
  void text
  return outcome.value.sms?.segments
}
void segmentsOf

// @ts-expect-error a preview names its locale
void client.preview(token, 'appointment-reminder', '1', { data: {} })

function mayHaveTakenEffect(error: NotificationsClientError): boolean {
  const unknown: boolean = error.outcomeUnknown
  return unknown
}
void mayHaveTakenEffect

const observedReceipt: Promise<NotificationsOutcome<MessageReceipt>> = client.messageReceipt(token, 'original-key', templated)
void observedReceipt
const unresolved: NotificationsProblemCode = 'receipt.unresolved'
void unresolved
// @ts-expect-error receipt observation requires the original caller key
void client.messageReceipt(token, templated)

// Turns one Casework task event into one message for Registry Notifications.

export type Mailboxes = Record<string, { name: string, email: string }>

// The hook ids in casework.yaml. Each has a template with the same id.
const notices = ['task-opened', 'task-reminder'] as const

export type Notice = {
  senderProfile: 'officer-notices'
  to: { email: string }
  template: { id: typeof notices[number], version: '1' }
  locale: 'en'
  data: { queue: string, task: string, due: string }
}

function member(value: unknown, name: string): unknown {
  return typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[name] : undefined
}

// The message, or the reason this service cannot send one.
export function notice(event: unknown, mailboxes: Mailboxes): Notice | { refused: string } {
  const id = notices.find(known => known === member(event, 'type'))
  if (!id) return { refused: 'This service has no notice for this hook.' }
  const data = member(event, 'data')
  const queue = member(data, 'queue')
  const task = member(data, 'taskId')
  const due = member(data, 'dueAt')
  if (typeof queue !== 'string' || typeof task !== 'string') return { refused: 'The event names no queue or no task.' }
  const mailbox = Object.hasOwn(mailboxes, queue) ? mailboxes[queue] : undefined
  if (!mailbox) return { refused: 'mailboxes.json has no mailbox for queue ' + queue + '.' }
  return {
    senderProfile: 'officer-notices',
    to: { email: mailbox.email },
    template: { id, version: '1' },
    locale: 'en',
    data: {
      queue: mailbox.name,
      task,
      due: typeof due === 'string' ? due.slice(0, 16).replace('T', ' ') + ' UTC' : 'no deadline',
    },
  }
}

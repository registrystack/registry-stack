import { createRegistryClient } from '../../generated/service.js'
import { functions } from '../../generated/routes.js'

const { people } = createRegistryClient()
const issueInvitation = functions.attempt('issue-invitation')
const redeemInvitation = functions.attempt('redeem-invitation')
const uncertain = 'The request may have gone through. Check the register before reloading this page to try again.'

function element<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error('The page needs #' + id)
  return node as T
}

const issue = element<HTMLFormElement>('issue')
const issueSubmit = element<HTMLButtonElement>('issue-submit')
const issueStatus = element('issue-status')
const issueError = element('issue-error')
const invitation = element('invitation')
const issuedCode = element('issued-code')
const redeem = element<HTMLFormElement>('redeem')
const redeemSubmit = element<HTMLButtonElement>('redeem-submit')
const redeemStatus = element('redeem-status')
const redeemError = element('redeem-error')
const code = element<HTMLInputElement>('code')
let page = new AbortController()

function clearCode() {
  issuedCode.textContent = ''
  invitation.hidden = true
  issue.hidden = false
  issueStatus.textContent = ''
}

element('clear-code').addEventListener('click', () => {
  clearCode()
  element('profile').focus()
})

issue.addEventListener('submit', async event => {
  event.preventDefault()
  if (issueSubmit.disabled || issue.hidden) return
  issueSubmit.disabled = true
  issueError.textContent = ''
  issueStatus.textContent = 'Issuing invitation.'
  try {
    const accessProfile = element<HTMLSelectElement>('profile').value
    const party = element<HTMLInputElement>('party').value
    const mandateUntil = new Date(element<HTMLInputElement>('mandate-until').value + 'Z').toISOString()
    const body = { accessProfile, party, mandateUntil }
    const { ok, data, outcomeUnknown } = await issueInvitation({ body, signal: page.signal })
    if (outcomeUnknown) {
      issueError.textContent = uncertain
      return
    }
    if (!ok) {
      issueError.textContent = 'We could not issue the invitation. Check your profile and the party UUID.'
    } else {
      if (typeof data !== 'object' || data === null || !('code' in data) || typeof data.code !== 'string' || !data.code) {
        throw new Error('Missing invitation code.')
      }
      issue.reset()
      issue.hidden = true
      issuedCode.textContent = data.code
      invitation.hidden = false
    }
    issueSubmit.disabled = false
  } catch {
    issueError.textContent = uncertain
  } finally {
    issueStatus.textContent = invitation.hidden ? '' : 'Invitation issued. Your code appears below.'
  }
})

async function showParty(result: unknown) {
  redeemStatus.textContent = 'Invitation redeemed. Loading the record.'
  try {
    if (typeof result !== 'object' || result === null || !('party' in result) || typeof result.party !== 'string') {
      throw new Error('Missing party ID.')
    }
    const { data } = await people.read('person', result.party, { accessProfile: 'delegate', signal: page.signal })
    if (!data.name) throw new Error('Missing name.')
    redeemStatus.textContent = 'Invitation redeemed. You represent ' + data.name + '.'
  } catch {
    redeemStatus.textContent = ''
    redeemError.textContent = 'Invitation redeemed, but we could not load the record.'
  }
}

redeem.addEventListener('submit', async event => {
  event.preventDefault()
  if (redeemSubmit.disabled) return
  redeemSubmit.disabled = true
  redeemError.textContent = ''
  redeemStatus.textContent = 'Redeeming invitation.'
  const body = { code: code.value }
  code.value = ''
  try {
    const answer = await redeemInvitation({ body, signal: page.signal })
    redeemStatus.textContent = ''
    if (answer.outcomeUnknown || answer.redirect) {
      redeemError.textContent = uncertain
      return
    }
    if (answer.ok) await showParty(answer.data)
    else redeemError.textContent = 'The code could not be used.'
    redeemSubmit.disabled = false
  } catch {
    redeemStatus.textContent = ''
    redeemError.textContent = uncertain
  }
})

window.addEventListener('pagehide', () => {
  // A late response must not put a code or name back on the page after sign-out.
  page.abort()
  page = new AbortController()
  clearCode()
  issue.reset()
  code.value = ''
  redeemStatus.textContent = ''
})

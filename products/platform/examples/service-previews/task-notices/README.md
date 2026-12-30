# Email officers about their tasks

A person asks for a permit. Casework opens a review task and tells this service.
A function sends one email to the mailbox of the task's queue. A second email is
sent when the task's reminder is due. All people and addresses are synthetic.

1. [casework.yaml](casework/casework.yaml) declares two `hooks`, one for a new
   task and one for a reminder. An event holds the task ID, the queue and the
   due time. It holds no case content and no name.
2. [notify-officers](functions/notify-officers/index.ts) receives each event as
   a signed webhook. It finds the queue in
   [mailboxes.json](functions/notify-officers/mailboxes.json) and asks
   Registry Notifications to send the message.
3. [notifications.yaml](notifications/notifications.yaml) holds the two message
   templates and the one sender the function may use.

Casework stores no email address and does not call Notifications. If the
function is down, officers keep working and Casework sends the event again
later, with the same event ID. The function's Notifications client uses that ID
as its idempotency key, so a repeated event sends no second email.

## Run it

Install the client as the [preview instructions](../README.md) describe. You
also need `casework`, `caseworkctl`, `notifications` and `notificationsctl` from
the same release. Then create the key that signs the events:

```sh
mkdir -p fixture
(umask 077; openssl rand -hex 32 | tr -d '\n' > fixture/casework-notices)
rstack dev start .
```

The start report prints the address of Mailpit, a local mailbox. Open it. The
startup steps already sent one request, so you see two emails: one for the new
task and one reminder. The demonstration deadline is short, so the reminder is
due at once.

Open the **Application** address and sign in as the applicant to send another
request. Sign in as the officer in a private window to approve it.

## Use it in your office

- Write one entry for each queue in `mailboxes.json`. Use a shared mailbox, not
  a personal address. A queue without an entry sends nothing: the function
  answers 422 and Casework reports the event as not delivered.
- Change the clock in `casework.yaml` to your real deadline and reminder.
- To use another channel, change the function. Casework stays the same.

Connect a deployment with `destinations.hooks.officer-notices` in Casework's
runtime file. See
[Casework hooks](https://docs.registrystack.org/configure/casework-task-hooks/).

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

test('oversized object keys are refused before the native client sees the token', () => {
  const indexPath = require.resolve('../index');
  const clientPath = require.resolve('../client');
  const previousIndex = require.cache[indexPath];
  const previousClient = require.cache[clientPath];
  let submitCalls = 0;

  class NativeNotificationsClient {
    submit() {
      submitCalls += 1;
      return Promise.resolve();
    }
  }

  require.cache[indexPath] = {
    id: indexPath,
    filename: indexPath,
    loaded: true,
    exports: { NotificationsClient: NativeNotificationsClient },
  };
  delete require.cache[clientPath];

  try {
    const { NotificationsClient, NotificationsClientError } = require('../client');
    const client = new NotificationsClient({ baseUrl: 'https://notifications.example/' });
    const oversizedKey = 'k'.repeat(1024 * 1024 + 1);

    assert.throws(
      () => client.submit('token-canary', 'key-1', { [oversizedKey]: null }),
      (error) => {
        assert.ok(error instanceof NotificationsClientError);
        assert.equal(error.kind, 'invalid-request');
        assert.equal(error.message, 'Notifications client arguments are invalid');
        assert.equal(error.outcomeUnknown, false);
        return true;
      },
    );
    assert.equal(submitCalls, 0);
  } finally {
    if (previousIndex === undefined) delete require.cache[indexPath];
    else require.cache[indexPath] = previousIndex;
    if (previousClient === undefined) delete require.cache[clientPath];
    else require.cache[clientPath] = previousClient;
  }
});

test('a native rejection without a failure envelope is a protocol failure with an unknown outcome', async () => {
  const indexPath = require.resolve('../index');
  const clientPath = require.resolve('../client');
  const previousIndex = require.cache[indexPath];
  const previousClient = require.cache[clientPath];

  class NativeNotificationsClient {
    submit() {
      return Promise.reject(new Error('Failed to convert the result: token-canary'));
    }
  }

  require.cache[indexPath] = {
    id: indexPath,
    filename: indexPath,
    loaded: true,
    exports: { NotificationsClient: NativeNotificationsClient },
  };
  delete require.cache[clientPath];

  try {
    const { NotificationsClient, NotificationsClientError } = require('../client');
    const client = new NotificationsClient({ baseUrl: 'https://notifications.example/' });

    await assert.rejects(
      client.submit('token-canary', 'key-1', { template: 't' }),
      (error) => {
        assert.ok(error instanceof NotificationsClientError);
        assert.equal(error.kind, 'protocol');
        assert.equal(error.outcomeUnknown, true);
        assert.equal(error.message, 'Registry Notifications client failed');
        assert.doesNotMatch(error.message, /token-canary/);
        return true;
      },
    );
  } finally {
    if (previousIndex === undefined) delete require.cache[indexPath];
    else require.cache[indexPath] = previousIndex;
    if (previousClient === undefined) delete require.cache[clientPath];
    else require.cache[clientPath] = previousClient;
  }
});

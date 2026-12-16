import assert from 'node:assert/strict';
import { test } from 'node:test';

import { reviewStatusLabel } from '../src/lib/review-status.mjs';

test('renders an honest label for unreviewed generated pages', () => {
  assert.equal(reviewStatusLabel('unreviewed'), 'No source review recorded');
});

test('renders the existing label for reviewed pages', () => {
  assert.equal(reviewStatusLabel('2026-07-10'), 'Last reviewed 2026-07-10');
});

test('unquoted YAML dates keep their calendar day regardless of the build timezone', () => {
  const day = new Date('2026-11-28T00:00:00Z');
  assert.equal(reviewStatusLabel(day), reviewStatusLabel('2026-11-28'));
});

test('omits the review label when metadata is absent', () => {
  assert.equal(reviewStatusLabel(undefined), undefined);
});

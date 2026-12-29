'use strict';

// One assignment per namespace, never a `module.exports` object literal: Node
// scans this file for these statements to synthesise the named exports an ESM
// consumer imports, and `require()` sees the same product properties either way.
exports.discovery = require('./discovery/client');
exports.evidence = require('./evidence/client');
exports.breg = require('./breg/client');
exports.casework = require('./casework/client');
exports.notifications = require('./notifications/client');
exports.booking = require('./booking/client');
exports.documentGeneration = require('./document-generation/client');
exports.documents = require('./documents/client');

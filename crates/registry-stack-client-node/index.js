'use strict';

// One assignment per namespace, never a `module.exports` object literal: Node
// scans this file for these statements to synthesise the named exports an ESM
// consumer imports, and `require()` sees the same product properties either way.
exports.discovery = require('./discovery/client');
exports.evidence = require('./evidence/client');
exports.breg = require('./breg/client');
exports.casework = require('./casework/client');
exports.messaging = require('./messaging/client');
exports.scheduling = require('./scheduling/client');
exports.render = require('./render/client');
exports.coordinator = require('./coordinator/client');
exports.documents = require('./documents/client');

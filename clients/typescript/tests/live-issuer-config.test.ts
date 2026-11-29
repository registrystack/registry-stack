import assert from 'node:assert/strict'
import test from 'node:test'
import { parse } from 'yaml'
import { mcpResourceServer, oid4vciOffers, oid4vpTokenRoles } from './live/harness.ts'

const issuer = { origin: 'http://127.0.0.1:8111', jwksUri: 'http://127.0.0.1:8111/jwks' }
const jwksSource = { type: 'uri', uri: issuer.jwksUri }

test('OID4VP writes separate issuer sets for applicants and Evidence result readers', () => {
  const audience = 'https://verifier.example.org'
  const entry = { issuer: issuer.origin, audience, jwksSource, algorithms: ['EdDSA'] }

  assert.deepEqual(parse(oid4vpTokenRoles(issuer, audience), { maxAliasCount: 0 }), {
    applicantTokens: {
      issuers: { primary: { ...entry, allowedClients: 'unrestricted' } },
      requiredScope: 'oid4vp:session',
    },
    evidenceCredentials: {
      issuers: { primary: { ...entry, allowedClients: ['evidence'] } },
      requiredScope: 'oid4vp:read-result',
    },
  })
})

test('OID4VCI writes one offer issuer with the delivery audience and offer scope', () => {
  const audience = 'http://127.0.0.1:8112'

  assert.deepEqual(parse(oid4vciOffers(issuer, audience)), {
    offers: {
      issuers: {
        primary: {
          issuer: issuer.origin,
          audience,
          jwksSource,
          algorithms: ['ES256'],
          allowedClients: ['adopter-front-end'],
        },
      },
      requiredScopes: ['oid4vci:offer'],
    },
  })
})

test('MCP writes an issuer with the exact protected resource audience', () => {
  const resource = 'http://127.0.0.1:8113/mcp'

  assert.deepEqual(mcpResourceServer(issuer, resource), {
    resource,
    issuers: {
      main: {
        issuer: issuer.origin,
        audience: resource,
        allowInsecureHttp: true,
        jwksSource,
        algorithms: ['ES256'],
        allowedClients: ['live-mcp-client'],
        maximumTokenLifetimeSeconds: 3600,
      },
    },
    requiredScopes: ['records:read'],
  })
})

/**
 * Runtime-neutral live environment manifest written by `harness.ts` to an
 * owner-only file so Node, Deno, and Chromium tests all exercise the same
 * running product binaries without duplicating startup or leaking tokens into
 * process arguments.
 */
export interface LiveManifest {
  readonly products: {
    readonly breg: string
    readonly casework: string
    readonly coordinator: string
    readonly documents: string
    readonly evidence: string
    readonly messaging: string
    readonly scheduling: string
    readonly render: string
    readonly discovery: string
    readonly adapter: string
    readonly evidenceOid4vp: string
    readonly evidenceOid4vci: string
    readonly registryMcp: string
  }
  readonly tokens: {
    readonly bregEditor: string
    readonly caseworkAdmin: string
    readonly caseworkStaff: string
    readonly caseworkRequester: string
    readonly coordinatorCaller: string
    readonly documentsCustodian: string
    readonly evidenceCaller: string
    readonly messagingSender: string
    readonly messagingOperator: string
    readonly schedulingReader: string
    readonly renderCaller: string
    readonly adapterReader: string
    readonly adapterWriter: string
    readonly oid4vpApplicant: string
    readonly oid4vciOfferer: string
    readonly mcpCaller: string
  }
  readonly adapter: {
    readonly upstreamStatsUrl: string
    readonly contractDigest: string
    readonly personRecordId: string
  }
  readonly browser: {
    readonly gatewayOrigin: string
    readonly staffPageUrl: string
    readonly signInUrl: string
    readonly evidencePageUrl: string
    readonly evidenceSignInUrl: string
    readonly crossOriginBregUrl: string
  }
  readonly metadata: {
    readonly issuer: string
    readonly caseworkStaffSubject: string
    readonly coordinatorWorkflow: string
    readonly renderDocumentType: string
    readonly oid4vpPolicy: string
    readonly oid4vciConfigurationId: string
    readonly mcpToolName: string
  }
}

export const liveManifestEnv = 'REGISTRY_TS_LIVE_MANIFEST'

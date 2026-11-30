import { RegistryError, Transport, rejectRetiredTransportOptions, type ClientOptions, type JsonValue, type Operation } from './core.ts'
import { clientVersion } from './generated-client-version.ts'

export interface McpClientOptions extends Pick<ClientOptions,
  'baseUrl' | 'transport' | 'fetch' | 'timeoutMs' | 'maxResponseBytes' | 'refuseDevelopmentPeer'> {
  token: () => string | Promise<string>
}

export interface McpCallOptions {
  signal?: AbortSignal
}

type JsonObject = { [key: string]: JsonValue }

export interface McpServerInfo {
  protocolVersion: string
  capabilities: JsonObject
  serverInfo: { name: string; version: string }
  instructions?: string
}

export interface McpTool {
  name: string
  description?: string
  inputSchema: JsonObject
}

export interface McpToolList {
  tools: McpTool[]
  nextCursor?: string
}

export interface McpToolResult {
  resultType?: 'complete'
  content: (JsonObject & { type: string })[]
  structuredContent?: JsonValue
  isError?: boolean
}

// The locked rmcp gateway's latest version supporting initialize and its acknowledgement.
const protocolVersion = '2025-11-25'
const accept = 'application/json, text/event-stream'

const refusalCodes: Record<number, readonly string[]> = {
  401: ['unauthorized', 'invalid-token', 'platform.task-grant.development-assertion'],
  403: ['forbidden', 'insufficient-scope'],
  404: ['not-found'],
  429: ['rate-limited'],
  503: ['temporarily-unavailable'],
}

const jsonResponse = [{ mediaType: 'application/json', mode: 'json' }] as const
const rpcRefusals = { 400: jsonResponse, 404: jsonResponse }

const post: Operation = {
  method: 'POST',
  path: '/mcp',
  requestMediaType: 'application/json',
  responses: { 200: jsonResponse, ...rpcRefusals },
  problemValidators: Object.fromEntries(Object.entries(refusalCodes).map(([status, codes]) => [
    status, (problem: unknown) => object(problem) && problem.type === 'about:blank'
      && typeof problem.code === 'string' && codes.includes(problem.code),
  ])),
}
const notification: Operation = { ...post, responses: { 202: [{ mode: 'empty' }] } }
const catalog: Operation = {
  ...post,
  filterJson: (data, reflectsCredential) => {
    if (!object(data) || !object(data.error) || data.error.code !== -32603) return data
    return { ...data, error: { ...data.error, data: filterProviderMetadata(data.error.data, reflectsCredential) } }
  },
}
const invocation: Operation = {
  ...post,
  mutating: true,
  filterJson: (data, reflectsCredential) => {
    if (!object(data) || !object(data.result) || data.result.isError !== true) return data
    return { ...data, result: { ...data.result,
      structuredContent: filterProviderMetadata(data.result.structuredContent, reflectsCredential) } }
  },
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function serverInfo(value: unknown): value is McpServerInfo {
  return object(value) && value.protocolVersion === protocolVersion && object(value.capabilities)
    && object(value.serverInfo) && typeof value.serverInfo.name === 'string' && typeof value.serverInfo.version === 'string'
    && (value.instructions === undefined || typeof value.instructions === 'string')
}

function toolList(value: unknown): value is McpToolList {
  return object(value) && Array.isArray(value.tools) && value.tools.every(tool => object(tool)
    && typeof tool.name === 'string' && object(tool.inputSchema)
    && (tool.description === undefined || typeof tool.description === 'string'))
    && (value.nextCursor === undefined || typeof value.nextCursor === 'string')
}

function toolResult(value: unknown): value is McpToolResult {
  return object(value) && (value.resultType === undefined || value.resultType === 'complete')
    && (value.isError === undefined || typeof value.isError === 'boolean')
    && Array.isArray(value.content) && value.content.every(block => object(block) && typeof block.type === 'string')
}

function filterProviderMetadata(value: unknown, reflectsCredential: (value: unknown) => boolean) {
  if (!object(value) || !object(value.error)) return undefined
  const { code, traceId } = value.error
  if (typeof code !== 'string' || reflectsCredential(code)) return undefined
  return { error: { code, traceId: typeof traceId === 'string' && !reflectsCredential(traceId) ? traceId : undefined } }
}

function providerProblem(value: unknown, fallback: string): { code: string; traceId?: string } {
  if (!object(value) || !object(value.error)) return { code: fallback }
  const { code, traceId } = value.error
  if (typeof code !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/u.test(code)) {
    return { code: fallback }
  }
  if (typeof traceId === 'string' && traceId.length > 0 && !/[\p{Cc}\p{Cs}]/u.test(traceId)
    && new TextEncoder().encode(traceId).length <= 256) {
    return { code, traceId }
  }
  return { code }
}

function invalidAnswer(outcomeUnknown = false, status = 200): RegistryError {
  return new RegistryError({ kind: 'unexpected', reason: 'schema', status, outcomeUnknown })
}

type Request =
  | { method: 'initialize'; params: JsonObject }
  | { method: 'tools/list'; params: JsonObject }
  | { method: 'tools/call'; params: { name: string; arguments: JsonObject } }
  | { method: 'notifications/initialized' }

/** The bounded JSON operations served by Registry MCP. */
export class McpClient {
  readonly #transport: Transport
  #sessionId?: string

  constructor(options: McpClientOptions) {
    rejectRetiredTransportOptions(options)
    const { token, transport, fetch, timeoutMs, maxResponseBytes, refuseDevelopmentPeer } = options
    const baseUrl = String(options.baseUrl)
    if (typeof token !== 'function') throw new TypeError('Registry MCP requires a token source')
    if ((globalThis as { document?: unknown }).document !== undefined) {
      throw new TypeError('Registry MCP requires a server runtime')
    }
    this.#transport = new Transport({ baseUrl, transport, fetch, timeoutMs, maxResponseBytes, refuseDevelopmentPeer,
      token: async () => {
        const value = await token()
        if (typeof value !== 'string' || value.length === 0 || /\s/u.test(value)) {
          throw new TypeError('Registry MCP requires a bearer token')
        }
        return value
      },
    })
  }

  async initialize(options?: McpCallOptions): Promise<McpServerInfo> {
    this.#sessionId = undefined
    const { result, headers } = await this.#send({
      method: 'initialize', params: { protocolVersion, capabilities: {}, clientInfo: {
        name: '@registrystack/client', version: clientVersion,
      } },
    }, undefined, options)
    if (!serverInfo(result)) throw invalidAnswer()
    const sessionId = headers.get('mcp-session-id') ?? undefined
    if (sessionId !== undefined && !/^[\x21-\x2b\x2d-\x7e]{1,256}$/u.test(sessionId)) throw invalidAnswer()
    await this.#send({ method: 'notifications/initialized' }, sessionId, options)
    this.#sessionId = sessionId
    return result
  }

  async listTools(options?: McpCallOptions): Promise<McpToolList> {
    const { result } = await this.#send({ method: 'tools/list', params: {} }, this.#sessionId, options)
    if (!toolList(result)) throw invalidAnswer()
    return result
  }

  async callTool(name: string, args: JsonObject, options?: McpCallOptions): Promise<McpToolResult> {
    if (typeof name !== 'string' || !/^[A-Za-z0-9_.-]{1,256}$/u.test(name) || !object(args)) {
      throw new TypeError('Registry MCP requires a tool name and a JSON object')
    }
    const { result } = await this.#send({ method: 'tools/call', params: { name, arguments: args } },
      this.#sessionId, options)
    if (!toolResult(result)) throw invalidAnswer(true)
    if (result.isError === true) {
      throw new RegistryError({ kind: 'refused', reason: 'status', status: 200,
        problem: providerProblem(result.structuredContent, 'mcp.tool-error'), outcomeUnknown: true })
    }
    return result
  }

  async #send(request: Request, sessionId: string | undefined, options?: McpCallOptions) {
    const notify = request.method === 'notifications/initialized'
    const mutating = request.method === 'tools/call'
    const id = notify ? undefined : crypto.randomUUID()
    const operation = notify ? notification : mutating ? invocation : request.method === 'tools/list' ? catalog : post
    const answer = await this.#transport.call<unknown>(operation, {
      body: { jsonrpc: '2.0', id, ...request }, accept, signal: options?.signal,
      headers: {
        'mcp-protocol-version': protocolVersion,
        'mcp-session-id': sessionId,
      },
    }).catch((error: unknown) => {
      if (!(error instanceof RegistryError)) throw error
      // Keep the validated problem fields and drop raw bytes and extensions.
      const problem = error.problem && { type: error.problem.type, status: error.status, code: error.code,
        ...(error.detail === undefined ? {} : { detail: error.detail }) }
      throw new RegistryError({ kind: error.kind, reason: error.reason, status: error.status,
        problem, outcomeUnknown: error.outcomeUnknown })
    })
    const { data, headers, status } = answer
    if (notify) return { result: undefined, headers }
    if (!object(data) || data.jsonrpc !== '2.0' || data.id !== id) throw invalidAnswer(mutating && status === 200, status)
    if (Object.hasOwn(data, 'error')) {
      const { error } = data
      if (Object.hasOwn(data, 'result') || !object(error) || typeof error.code !== 'number'
        || !Number.isSafeInteger(error.code) || typeof error.message !== 'string') throw invalidAnswer(mutating && status === 200, status)
      throw new RegistryError({ kind: 'refused', reason: 'status', status,
        problem: { ...providerProblem(request.method === 'tools/list' && error.code === -32603 ? error.data : undefined,
          'mcp.json-rpc-error'), rpcCode: error.code },
        outcomeUnknown: mutating && status === 200 && error.code !== -32602 })
    }
    if (status !== 200 || !Object.hasOwn(data, 'result')) throw invalidAnswer(mutating && status === 200, status)
    return { result: data.result, headers }
  }
}

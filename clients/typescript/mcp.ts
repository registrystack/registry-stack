import { RegistryError, Transport, type ClientOptions, type JsonValue, type Operation } from './core.ts'
import { clientVersion } from './generated-client-version.ts'

export interface McpClientOptions extends Pick<ClientOptions, 'baseUrl' | 'fetch' | 'timeoutMs' | 'maxResponseBytes' | 'refuseDevelopmentPeer'> {
  token: NonNullable<ClientOptions['token']>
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

const protocolVersion = '2026-07-28'
const metadata = {
  'io.modelcontextprotocol/protocolVersion': protocolVersion,
  'io.modelcontextprotocol/clientCapabilities': {},
}
const accept = 'application/json, text/event-stream'

const refusalCodes: Record<number, readonly string[]> = {
  401: ['unauthorized', 'invalid-token'],
  403: ['forbidden', 'insufficient-scope'],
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
  problemValidators: {
    default: problem => object(problem) && problem.type === 'about:blank' && typeof problem.status === 'number'
      && typeof problem.code === 'string' && refusalCodes[problem.status]?.includes(problem.code) === true,
  },
}
const notification: Operation = { ...post, responses: { 202: [{ mode: 'empty' }] } }
const invocation: Operation = { ...post, mutating: true }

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

function invalidAnswer(outcomeUnknown = false, status = 200): RegistryError {
  return new RegistryError({ kind: 'unexpected', reason: 'schema', status, outcomeUnknown })
}

type Request =
  | { method: 'initialize'; params: JsonObject }
  | { method: 'tools/list'; params: JsonObject }
  | { method: 'tools/call'; params: { name: string; arguments: JsonObject; _meta: JsonObject } }
  | { method: 'notifications/initialized' }

/** The bounded JSON operations served by Registry MCP. */
export class McpClient {
  readonly #transport: Transport
  #sessionId?: string

  constructor(options: McpClientOptions) {
    const { token, fetch, timeoutMs, maxResponseBytes, refuseDevelopmentPeer } = options
    const baseUrl = String(options.baseUrl)
    if (typeof token !== 'function') throw new TypeError('Registry MCP requires a token source')
    const origin = globalThis.location?.origin
    if (typeof origin === 'string') {
      let target: URL
      try {
        target = new URL(baseUrl, origin)
      } catch {
        throw new TypeError('Invalid registry base URL')
      }
      if (target.origin !== origin) throw new TypeError('Registry MCP calls must use the current origin')
    }
    this.#transport = new Transport({ baseUrl, token, fetch, timeoutMs, maxResponseBytes, refuseDevelopmentPeer })
  }

  async initialize(options?: McpCallOptions): Promise<McpServerInfo> {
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
    const { result } = await this.#send({ method: 'tools/list', params: { _meta: metadata } }, this.#sessionId, options)
    if (!toolList(result)) throw invalidAnswer()
    return result
  }

  async callTool(name: string, args: JsonObject, options?: McpCallOptions): Promise<McpToolResult> {
    if (typeof name !== 'string' || !/^[A-Za-z0-9_.-]{1,256}$/u.test(name) || !object(args)) {
      throw new TypeError('Registry MCP requires a tool name and a JSON object')
    }
    const { result } = await this.#send({ method: 'tools/call', params: { name, arguments: args, _meta: metadata } },
      this.#sessionId, options)
    if (!toolResult(result)) throw invalidAnswer(true)
    if (result.isError === true) {
      throw new RegistryError({ kind: 'refused', reason: 'status', status: 200,
        problem: { code: 'mcp.tool-error' }, outcomeUnknown: true })
    }
    return result
  }

  async #send(request: Request, sessionId: string | undefined, options?: McpCallOptions) {
    const notify = request.method === 'notifications/initialized'
    const mutating = request.method === 'tools/call'
    const id = notify ? undefined : crypto.randomUUID()
    const answer = await this.#transport.call<unknown>(notify ? notification : mutating ? invocation : post, {
      body: { jsonrpc: '2.0', id, ...request }, accept, signal: options?.signal,
      headers: {
        'mcp-protocol-version': protocolVersion,
        'mcp-method': request.method,
        'mcp-name': mutating ? request.params.name : undefined,
        'mcp-session-id': sessionId,
      },
    }).catch((error: unknown) => {
      if (!(error instanceof RegistryError)) throw error
      // Keep the validated refusal and transport classification. The raw body may contain tool data.
      throw new RegistryError({ kind: error.kind, reason: error.reason, status: error.status,
        problem: error.problem, outcomeUnknown: error.outcomeUnknown })
    })
    const { data, headers, status } = answer
    if (notify) return { result: undefined, headers }
    if (!object(data) || data.jsonrpc !== '2.0' || data.id !== id) throw invalidAnswer(mutating && status === 200, status)
    if (Object.hasOwn(data, 'error')) {
      const { error } = data
      if (Object.hasOwn(data, 'result') || !object(error) || typeof error.code !== 'number'
        || !Number.isSafeInteger(error.code) || typeof error.message !== 'string') throw invalidAnswer(mutating && status === 200, status)
      throw new RegistryError({ kind: 'refused', reason: 'status', status,
        problem: { code: 'mcp.json-rpc-error', rpcCode: error.code },
        outcomeUnknown: mutating && status === 200 && error.code !== -32602 })
    }
    if (status !== 200 || !Object.hasOwn(data, 'result')) throw invalidAnswer(mutating && status === 200, status)
    return { result: data.result, headers }
  }
}

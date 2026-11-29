// Generated for Stack version 0.49.0, client version 0.49.0.
// Source SHA-256 821ccde256b78c9362e95dba2c615b639fa66dd4e8ee963a3a61372f57e5a66b
import { assertClientVersion, type Transport, type Answer, type CallOptions, type JsonValue, type Operation, type Page, type RequestValues, type ResponseVariant, type WireBytes, type WireText } from "../core.ts"
import { validator } from "../schema.ts"

export type Schema_Problem = ({ "type": (string); "title": (string); "status": (number); "detail": (string); "code": (string); "traceId": (string); "pointers"?: (Array<(string)>) })
export type Schema_Digest = (string)

export interface Operations {
  "getHealth": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: ({ "status": "ok"; "projectVersion": (string); "bundleHash": (string); "rendererVersion": (string); "typstPin": (string) }) }
  "getReady": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: ({ "status": "ready"; "posture": ("development" | "production"); "developmentSettings": (Array<({ "code": (string); "pointer"?: (string) })>); "signing"?: (Record<string, JsonValue>) }) }
  "getV1DocumentTypes": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: ({ "documentTypes": (Array<({ "id": (string); "version": (number); "seal"?: (string) })>); "projectVersion": (string); "bundleHash": (string); "rendererVersion": (string); "typstPin": (string) }) }
  "postV1RenderByType": { input: CallOptions & { path: { "type": (string) } } & ({ body: ({ "locale"?: (string); "issuedAt": (string); "data": (Record<string, JsonValue>); "assets"?: (Record<string, (string)>) }) }) & { accept?: "application/pdf" | "application/json" | "*/*" }; required: true; output: WireBytes<"application/pdf"> | ({ "pdfBase64": (string); "pdfDigest": Schema_Digest; "dataDigest": Schema_Digest; "documentVersion": (string); "warnings": (Array<(string)>) }) }
  "postV1SealByType": { input: CallOptions & { path: { "type": (string) } } & ({ body: ({ "locale"?: (string); "issuedAt": (string); "data": (Record<string, JsonValue>); "assets"?: (Record<string, (string)>) }) }) & { accept?: "application/pdf" | "application/json" | "*/*" }; required: true; output: WireBytes<"application/pdf"> | ({ "pdfBase64": (string); "documentDigest": Schema_Digest; "signedFileDigest": Schema_Digest; "dataDigest": Schema_Digest; "documentVersion": (string); "packageDigest": Schema_Digest; "warnings": (Array<(string)>); "seal": ({ "id": (string); "level": ("B-T" | "B-B") & (string); "certificateDigest": Schema_Digest; "timestampedAt"?: (string); "testOnly"?: true & (boolean) }) }) }
}

const rules: Record<string, unknown> = Object.fromEntries([
  ["/components/schemas/Digest", JSON.parse("{\"type\":\"string\",\"pattern\":\"^sha256:[0-9a-f]{64}$\"}")],
  ["/components/schemas/Problem", JSON.parse("{\"type\":\"object\",\"required\":[\"type\",\"title\",\"status\",\"detail\",\"code\",\"traceId\"],\"properties\":{\"type\":{\"type\":\"string\"},\"title\":{\"type\":\"string\"},\"status\":{\"type\":\"integer\"},\"detail\":{\"type\":\"string\"},\"code\":{\"type\":\"string\"},\"traceId\":{\"type\":\"string\",\"pattern\":\"^[0-9a-f]{32}$\"},\"pointers\":{\"type\":\"array\",\"maxItems\":32,\"items\":{\"type\":\"string\",\"maxLength\":256}}}}")],
  ["/paths/~1health/get/responses/200/content/application~1json/schema", JSON.parse("{\"type\":\"object\",\"required\":[\"status\",\"projectVersion\",\"bundleHash\",\"rendererVersion\",\"typstPin\"],\"properties\":{\"status\":{\"const\":\"ok\"},\"projectVersion\":{\"type\":\"string\"},\"bundleHash\":{\"type\":\"string\"},\"rendererVersion\":{\"type\":\"string\"},\"typstPin\":{\"type\":\"string\"}}}")],
  ["/paths/~1ready/get/responses/200/content/application~1json/schema", JSON.parse("{\"type\":\"object\",\"required\":[\"status\",\"posture\",\"developmentSettings\"],\"properties\":{\"status\":{\"const\":\"ready\"},\"posture\":{\"enum\":[\"development\",\"production\"]},\"developmentSettings\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"code\"],\"properties\":{\"code\":{\"type\":\"string\"},\"pointer\":{\"type\":\"string\"}}}},\"signing\":{\"type\":\"object\"}}}")],
  ["/paths/~1v1~1document-types/get/responses/200/content/application~1json/schema", JSON.parse("{\"type\":\"object\",\"required\":[\"documentTypes\",\"projectVersion\",\"bundleHash\",\"rendererVersion\",\"typstPin\"],\"properties\":{\"documentTypes\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"id\",\"version\"],\"properties\":{\"id\":{\"type\":\"string\"},\"version\":{\"type\":\"integer\",\"minimum\":1},\"seal\":{\"type\":\"string\"}}}},\"projectVersion\":{\"type\":\"string\"},\"bundleHash\":{\"type\":\"string\"},\"rendererVersion\":{\"type\":\"string\"},\"typstPin\":{\"type\":\"string\"}}}")],
  ["/paths/~1v1~1render~1{type}/post/responses/200/content/application~1json/schema", JSON.parse("{\"type\":\"object\",\"required\":[\"pdfBase64\",\"pdfDigest\",\"dataDigest\",\"documentVersion\",\"warnings\"],\"properties\":{\"pdfBase64\":{\"type\":\"string\"},\"pdfDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"dataDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"documentVersion\":{\"type\":\"string\"},\"warnings\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}}")],
  ["/paths/~1v1~1render~1{type}/post/responses/400/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/401/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/403/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/413/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/422/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/500/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/503/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1render~1{type}/post/responses/504/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/200/content/application~1json/schema", JSON.parse("{\"type\":\"object\",\"required\":[\"pdfBase64\",\"documentDigest\",\"signedFileDigest\",\"dataDigest\",\"documentVersion\",\"packageDigest\",\"warnings\",\"seal\"],\"properties\":{\"pdfBase64\":{\"type\":\"string\"},\"documentDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"signedFileDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"dataDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"documentVersion\":{\"type\":\"string\"},\"packageDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"warnings\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"seal\":{\"type\":\"object\",\"required\":[\"id\",\"level\",\"certificateDigest\"],\"properties\":{\"id\":{\"type\":\"string\"},\"level\":{\"type\":\"string\",\"enum\":[\"B-T\",\"B-B\"]},\"certificateDigest\":{\"$ref\":\"/components/schemas/Digest\"},\"timestampedAt\":{\"type\":\"string\"},\"testOnly\":{\"type\":\"boolean\",\"const\":true}}}}}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/400/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/401/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/403/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/413/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/422/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/429/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/500/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/502/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/503/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1seal~1{type}/post/responses/504/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
])
const routes: Record<string, Operation> = Object.create(null)
type Definition = Omit<Operation, "responses"> & { problems?: Record<string, string>; responses: Record<number, Array<ResponseVariant & { rule?: string }>> }
const definitions: Record<string, Definition> = Object.fromEntries([
  ["getHealth", JSON.parse("{\"method\":\"GET\",\"path\":\"/health\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1health/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false}")],
  ["getReady", JSON.parse("{\"method\":\"GET\",\"path\":\"/ready\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1ready/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false}")],
  ["getV1DocumentTypes", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/document-types\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1document-types/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"mutating\":false}")],
  ["postV1RenderByType", JSON.parse("{\"method\":\"POST\",\"path\":\"/v1/render/{type}\",\"responses\":{\"200\":[{\"mediaType\":\"application/pdf\",\"mode\":\"binary\"},{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1render~1{type}/post/responses/200/content/application~1json/schema\"}]},\"keyed\":true,\"mutating\":true,\"requestMediaTypes\":[\"application/json\"],\"requestMediaType\":\"application/json\",\"problems\":{\"400\":\"/paths/~1v1~1render~1{type}/post/responses/400/content/application~1problem+json/schema\",\"401\":\"/paths/~1v1~1render~1{type}/post/responses/401/content/application~1problem+json/schema\",\"403\":\"/paths/~1v1~1render~1{type}/post/responses/403/content/application~1problem+json/schema\",\"413\":\"/paths/~1v1~1render~1{type}/post/responses/413/content/application~1problem+json/schema\",\"422\":\"/paths/~1v1~1render~1{type}/post/responses/422/content/application~1problem+json/schema\",\"500\":\"/paths/~1v1~1render~1{type}/post/responses/500/content/application~1problem+json/schema\",\"503\":\"/paths/~1v1~1render~1{type}/post/responses/503/content/application~1problem+json/schema\",\"504\":\"/paths/~1v1~1render~1{type}/post/responses/504/content/application~1problem+json/schema\"}}")],
  ["postV1SealByType", JSON.parse("{\"method\":\"POST\",\"path\":\"/v1/seal/{type}\",\"responses\":{\"200\":[{\"mediaType\":\"application/pdf\",\"mode\":\"binary\"},{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1seal~1{type}/post/responses/200/content/application~1json/schema\"}]},\"keyed\":true,\"mutating\":true,\"requestMediaTypes\":[\"application/json\"],\"requestMediaType\":\"application/json\",\"problems\":{\"400\":\"/paths/~1v1~1seal~1{type}/post/responses/400/content/application~1problem+json/schema\",\"401\":\"/paths/~1v1~1seal~1{type}/post/responses/401/content/application~1problem+json/schema\",\"403\":\"/paths/~1v1~1seal~1{type}/post/responses/403/content/application~1problem+json/schema\",\"413\":\"/paths/~1v1~1seal~1{type}/post/responses/413/content/application~1problem+json/schema\",\"422\":\"/paths/~1v1~1seal~1{type}/post/responses/422/content/application~1problem+json/schema\",\"429\":\"/paths/~1v1~1seal~1{type}/post/responses/429/content/application~1problem+json/schema\",\"500\":\"/paths/~1v1~1seal~1{type}/post/responses/500/content/application~1problem+json/schema\",\"502\":\"/paths/~1v1~1seal~1{type}/post/responses/502/content/application~1problem+json/schema\",\"503\":\"/paths/~1v1~1seal~1{type}/post/responses/503/content/application~1problem+json/schema\",\"504\":\"/paths/~1v1~1seal~1{type}/post/responses/504/content/application~1problem+json/schema\"}}")],
])
for (const [id, definition] of Object.entries(definitions)) {
  const responses: Operation["responses"] = {}
  for (const [status, variants] of Object.entries(definition.responses)) {
    responses[Number(status)] = variants.map(variant => ({ ...variant, validate: variant.rule === undefined ? undefined : validator(rules, rules[variant.rule]) }))
  }
  routes[id] = { ...definition, product: "render", responses, problemValidators: Object.fromEntries(Object.entries(definition.problems ?? {}).map(([status, rule]) => [status, validator(rules, rules[rule])])) }
}

export class Client {
  readonly #transport: Transport
  constructor(transport: Transport) {
    assertClientVersion("0.49.0")
    this.#transport = transport
  }
  async call<K extends keyof Operations>(operation: K, ...args: Operations[K]["required"] extends true ? [Operations[K]["input"]] : [Operations[K]["input"]?]): Promise<Answer<Operations[K]["output"]>> {
    return this.#call(operation, args[0])
  }
  #call<T>(operation: string, options: RequestValues = {}): Promise<Answer<T>> {
    const route = routes[operation]
    if (!route) throw new TypeError("Unknown operation")
    return this.#transport.call(route, options)
  }
}

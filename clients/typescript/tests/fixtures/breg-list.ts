// Generated for Stack version 0.61.0, client version 0.61.0.
// Source SHA-256 a3a59e434edbc2bafde202e62a4e7a30609fbf978c8437e7636a58b5c64434e1
import { assertClientVersion, type Transport, type Answer, type CallOptions, type JsonValue, type Operation, type Page, type RequestValues, type ResponseVariant, type WireBytes, type WireText } from "../../core.ts"
import { validator } from "../../schema.ts"
import { listPage, listQuery, type FieldValue, type Filter, type ListPage, type ListRequest, type ListRules } from "../../core.ts"

export type Schema_Licence = ({ "domainData": ({ "holderId"?: (string); "holderName"?: (string); "licenceNumber": (string); "region"?: ("north" | "east" | "south" | "west") & (string); "status"?: ("active" | "suspended" | "expired") & (string); "expiresOn"?: (string); "fee"?: (number); "suspendedOn"?: (string | null) }); "recordId": (string); "revisionId": (string) })
export type Schema_LicencePage = ({ "count"?: (number); "items": (Array<Schema_Licence>); "pageInfo": ({ "nextCursor": (string | null) }) })
export type Schema_Site = ({ "domainData": ({ "label"?: (string); "siteCode"?: (string) }); "recordId": (string); "revisionId": (string) })
export type Schema_SitePage = ({ "items": (Array<Schema_Site>); "pageInfo": ({ "nextCursor": (string | null) }) })
export type Schema_Permit = ({ "domainData": ({ "label"?: (string); "permitCode"?: (string) }); "recordId": (string); "revisionId": (string) })
export type Schema_PermitPage = ({ "items": (Array<Schema_Permit>); "pageInfo": ({ "nextCursor": (string | null) }) })

export interface Operations {
  "records.licence.list": { input: CallOptions & { query?: { "accessProfile"?: "licence-holder" | "licence-officer"; "$select"?: (string); "$filter"?: (string); "$orderby"?: (string); "limit"?: (number); "$count"?: (boolean); "cursor"?: (string) } } & { accept?: "application/json" | "*/*" }; required: false; output: Schema_LicencePage }
  "records.licence.get": { input: CallOptions & { path: { "record_id": (string) } } & { accept?: "application/json" | "*/*" }; required: true; output: ({ "data": Schema_Licence }) }
  "records.site.list": { input: CallOptions & { query?: { "$select"?: (string); "$filter"?: (string); "$orderby"?: (string); "limit"?: (number); "cursor"?: (string) } } & { accept?: "application/json" | "*/*" }; required: false; output: Schema_SitePage }
  "records.permit.list": { input: CallOptions & { query?: { "accessProfile"?: "permit-clerk"; "$select"?: (string); "$filter"?: (string); "$orderby"?: (string); "limit"?: (number); "cursor"?: (string) } } & { accept?: "application/json" | "*/*" }; required: false; output: Schema_PermitPage }
}

// The row each list returns, and the list options its query profiles allow.
export interface ListRows {
  "licence": Schema_Licence
  "site": Schema_Site
  "permit": Schema_Permit
}
export interface ListOptions {
  "licence": (CallOptions & { accessProfile?: "licence-holder"; where: ({ "holderId": FieldValue<ListRows["licence"], "holderId"> } | { "licenceNumber": FieldValue<ListRows["licence"], "licenceNumber">; "status": FieldValue<ListRows["licence"], "status"> }) & { "holderId"?: Filter<FieldValue<ListRows["licence"], "holderId">, "equals">; "licenceNumber"?: Filter<FieldValue<ListRows["licence"], "licenceNumber">, "equals" | "in">; "status"?: Filter<FieldValue<ListRows["licence"], "status">, "equals"> }; orderBy?: never; select?: ReadonlyArray<"licenceNumber" | "status">; count?: never; limit?: number; cursor?: never }) | (CallOptions & { accessProfile?: "licence-holder"; cursor: string; where?: never; orderBy?: never; select?: never; count?: never; limit?: never }) | (CallOptions & { accessProfile?: "licence-officer"; where?: { "expiresOn"?: Filter<FieldValue<ListRows["licence"], "expiresOn">, "range">; "fee"?: Filter<FieldValue<ListRows["licence"], "fee">, "equals" | "range">; "holderName"?: Filter<FieldValue<ListRows["licence"], "holderName">, "prefix" | "contains">; "region"?: Filter<FieldValue<ListRows["licence"], "region">, "equals" | "in">; "status"?: Filter<FieldValue<ListRows["licence"], "status">, "equals" | "in">; "suspendedOn"?: Filter<FieldValue<ListRows["licence"], "suspendedOn">, "is-null" | "is-not-null"> }; orderBy?: "expiresOn" | "holderName" | "holderName desc"; select?: ReadonlyArray<"expiresOn" | "fee" | "holderName" | "licenceNumber" | "region" | "status">; count?: boolean; limit?: number; cursor?: never }) | (CallOptions & { accessProfile?: "licence-officer"; cursor: string; where?: never; orderBy?: never; select?: never; count?: never; limit?: never })
  "site": (CallOptions & { accessProfile?: never; where?: { "siteCode"?: Filter<FieldValue<ListRows["site"], "siteCode">, "equals"> }; orderBy?: "label"; select?: ReadonlyArray<"label" | "siteCode">; count?: never; limit?: number; cursor?: never }) | (CallOptions & { accessProfile?: never; cursor: string; where?: never; orderBy?: never; select?: never; count?: never; limit?: never })
  "permit": (CallOptions & { accessProfile?: "permit-clerk"; where?: { "permitCode"?: Filter<FieldValue<ListRows["permit"], "permitCode">, "equals"> }; orderBy?: "label"; select?: ReadonlyArray<"label" | "permitCode">; count?: never; limit?: number; cursor?: never }) | (CallOptions & { accessProfile?: "permit-clerk"; cursor: string; where?: never; orderBy?: never; select?: never; count?: never; limit?: never })
}
const listRules: Record<string, ListRules & { operation: string; acceptJson?: boolean }> = JSON.parse("{\"licence\":{\"operation\":\"records.licence.list\",\"requiresAccessProfile\":false,\"accessProfileParameter\":true,\"paginationParameters\":{\"size\":\"limit\",\"cursor\":\"cursor\"},\"recordProperties\":[\"expiresOn\",\"fee\",\"holderId\",\"holderName\",\"licenceNumber\",\"region\",\"status\",\"suspendedOn\"],\"profiles\":{\"licence-holder\":{\"maximumPageSize\":20,\"allowCount\":false,\"selectable\":[\"licenceNumber\",\"status\"],\"filterable\":{\"holderId\":[\"equals\"],\"licenceNumber\":[\"equals\",\"in\"],\"status\":[\"equals\"]},\"sortable\":{},\"requiredFilters\":[{\"fields\":[\"holderId\"]},{\"fields\":[\"licenceNumber\",\"status\"],\"minimumLength\":3}]},\"licence-officer\":{\"maximumPageSize\":50,\"allowCount\":true,\"selectable\":[\"expiresOn\",\"fee\",\"holderName\",\"licenceNumber\",\"region\",\"status\"],\"filterable\":{\"expiresOn\":[\"range\"],\"fee\":[\"equals\",\"range\"],\"holderName\":[\"prefix\",\"contains\"],\"region\":[\"equals\",\"in\"],\"status\":[\"equals\",\"in\"],\"suspendedOn\":[\"is-null\",\"is-not-null\"]},\"sortable\":{\"expiresOn\":[\"asc\"],\"holderName\":[\"asc\",\"desc\"]}}}},\"site\":{\"operation\":\"records.site.list\",\"requiresAccessProfile\":false,\"accessProfileParameter\":false,\"paginationParameters\":{\"size\":\"limit\",\"cursor\":\"cursor\"},\"recordProperties\":[\"label\",\"siteCode\"],\"profiles\":{\"site-planner\":{\"maximumPageSize\":10,\"allowCount\":false,\"selectable\":[\"label\",\"siteCode\"],\"filterable\":{\"siteCode\":[\"equals\"]},\"sortable\":{\"label\":[\"asc\"]}}}},\"permit\":{\"operation\":\"records.permit.list\",\"requiresAccessProfile\":true,\"accessProfileParameter\":true,\"paginationParameters\":{\"size\":\"limit\",\"cursor\":\"cursor\"},\"recordProperties\":[\"label\",\"permitCode\"],\"profiles\":{\"permit-clerk\":{\"maximumPageSize\":10,\"allowCount\":false,\"selectable\":[\"label\",\"permitCode\"],\"filterable\":{\"permitCode\":[\"equals\"]},\"sortable\":{\"label\":[\"asc\"]}}}}}")

interface ReadRows {
  "licence": Extract<Operations["records.licence.get"]["output"], { data: unknown }>["data"]
}
export interface ReadOptions {
  "licence": CallOptions & { accessProfile?: never }
}
const readRoutes: Record<string, { operation: string; takesProfile: boolean; required: boolean; profiles?: string[]; acceptJson?: boolean }> = JSON.parse("{\"licence\":{\"operation\":\"records.licence.get\",\"takesProfile\":false,\"required\":false}}")

type RecordEnvelope = { recordId: string; revisionId: string; domainData: unknown }
export interface RecordRow<Data> { id: string; revision: string; data: Data }
function recordRow<Data>(record: RecordEnvelope & { domainData: Data }): RecordRow<Data> {
  return { id: record.recordId, revision: record.revisionId, data: record.domainData }
}

const rules: Record<string, unknown> = Object.fromEntries([
  ["/components/schemas/Licence", JSON.parse("{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"domainData\",\"recordId\",\"revisionId\"],\"properties\":{\"domainData\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"licenceNumber\"],\"properties\":{\"holderId\":{\"type\":\"string\"},\"holderName\":{\"type\":\"string\",\"maxLength\":160},\"licenceNumber\":{\"type\":\"string\",\"maxLength\":40},\"region\":{\"type\":\"string\",\"enum\":[\"north\",\"east\",\"south\",\"west\"]},\"status\":{\"type\":\"string\",\"enum\":[\"active\",\"suspended\",\"expired\"]},\"expiresOn\":{\"type\":\"string\"},\"fee\":{\"type\":\"integer\",\"minimum\":0},\"suspendedOn\":{\"type\":[\"string\",\"null\"]}}},\"recordId\":{\"type\":\"string\"},\"revisionId\":{\"type\":\"string\"}}}")],
  ["/components/schemas/LicencePage", JSON.parse("{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"items\",\"pageInfo\"],\"properties\":{\"count\":{\"type\":\"integer\",\"minimum\":0},\"items\":{\"type\":\"array\",\"items\":{\"$ref\":\"/components/schemas/Licence\"}},\"pageInfo\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"nextCursor\"],\"properties\":{\"nextCursor\":{\"type\":[\"string\",\"null\"],\"maxLength\":10978}}}}}")],
  ["/components/schemas/Permit", JSON.parse("{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"domainData\",\"recordId\",\"revisionId\"],\"properties\":{\"domainData\":{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"label\":{\"type\":\"string\"},\"permitCode\":{\"type\":\"string\"}}},\"recordId\":{\"type\":\"string\"},\"revisionId\":{\"type\":\"string\"}}}")],
  ["/components/schemas/PermitPage", JSON.parse("{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"items\",\"pageInfo\"],\"properties\":{\"items\":{\"type\":\"array\",\"items\":{\"$ref\":\"/components/schemas/Permit\"}},\"pageInfo\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"nextCursor\"],\"properties\":{\"nextCursor\":{\"type\":[\"string\",\"null\"],\"maxLength\":10978}}}}}")],
  ["/components/schemas/Site", JSON.parse("{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"domainData\",\"recordId\",\"revisionId\"],\"properties\":{\"domainData\":{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"label\":{\"type\":\"string\"},\"siteCode\":{\"type\":\"string\"}}},\"recordId\":{\"type\":\"string\"},\"revisionId\":{\"type\":\"string\"}}}")],
  ["/components/schemas/SitePage", JSON.parse("{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"items\",\"pageInfo\"],\"properties\":{\"items\":{\"type\":\"array\",\"items\":{\"$ref\":\"/components/schemas/Site\"}},\"pageInfo\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"nextCursor\"],\"properties\":{\"nextCursor\":{\"type\":[\"string\",\"null\"],\"maxLength\":10978}}}}}")],
  ["/paths/~1v1~1records~1licences/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/LicencePage\"}")],
  ["/paths/~1v1~1records~1licences~1{record_id}/get/responses/200/content/application~1json/schema", JSON.parse("{\"type\":\"object\",\"required\":[\"data\"],\"properties\":{\"data\":{\"$ref\":\"/components/schemas/Licence\"}}}")],
  ["/paths/~1v1~1records~1permits/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/PermitPage\"}")],
  ["/paths/~1v1~1records~1sites/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/SitePage\"}")],
])
const routes: Record<string, Operation> = Object.create(null)
type Definition = Omit<Operation, "responses"> & { problems?: Record<string, string>; responses: Record<number, Array<ResponseVariant & { rule?: string }>> }
const definitions: Record<string, Definition> = Object.fromEntries([
  ["records.licence.list", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/records/licences\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1records~1licences/get/responses/200/content/application~1json/schema\"}]},\"accessProfileParameter\":true,\"keyed\":false,\"mutating\":false}")],
  ["records.licence.get", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/records/licences/{record_id}\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1records~1licences~1{record_id}/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"mutating\":false}")],
  ["records.site.list", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/records/sites\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1records~1sites/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"mutating\":false}")],
  ["records.permit.list", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/records/permits\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1records~1permits/get/responses/200/content/application~1json/schema\"}]},\"accessProfileParameter\":true,\"accessProfileRequired\":true,\"keyed\":false,\"mutating\":false}")],
])
for (const [id, definition] of Object.entries(definitions)) {
  const responses: Operation["responses"] = {}
  for (const [status, variants] of Object.entries(definition.responses)) {
    responses[Number(status)] = variants.map(variant => ({ ...variant, validate: variant.rule === undefined ? undefined : validator(rules, rules[variant.rule]) }))
  }
  routes[id] = { ...definition, operationId: id, product: "breg", responses, problemValidators: Object.fromEntries(Object.entries(definition.problems ?? {}).map(([status, rule]) => [status, validator(rules, rules[rule])])) }
}

export class Client {
  static readonly registryMetadataProblems = Object.freeze({ ...routes.getRegistryMetadata?.problemValidators })
  readonly #transport: Pick<Transport, "call" | "profile">
  constructor(transport: Pick<Transport, "call" | "profile">) {
    assertClientVersion("0.61.0")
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
  async records_licence_listPage(options: Operations["records.licence.list"]["input"] = {}, cursor?: string): Promise<Page<Schema_Licence>> {
    const { data } = await this.call("records.licence.list", { ...options, query: cursor === undefined ? options.query : { accessProfile: options.query?.accessProfile, "cursor": cursor } })
    return { items: data.items, nextCursor: data.pageInfo.nextCursor ?? null }
  }
  async records_site_listPage(options: Operations["records.site.list"]["input"] = {}, cursor?: string): Promise<Page<Schema_Site>> {
    const { data } = await this.call("records.site.list", { ...options, query: cursor === undefined ? options.query : { "cursor": cursor } })
    return { items: data.items, nextCursor: data.pageInfo.nextCursor ?? null }
  }
  async records_permit_listPage(options: Operations["records.permit.list"]["input"] = {}, cursor?: string): Promise<Page<Schema_Permit>> {
    const { data } = await this.call("records.permit.list", { ...options, query: cursor === undefined ? options.query : { accessProfile: options.query?.accessProfile, "cursor": cursor } })
    return { items: data.items, nextCursor: data.pageInfo.nextCursor ?? null }
  }
  list<K extends keyof ListOptions>(recordType: K, ...args: {} extends ListOptions[K] ? [options?: ListOptions[K]] : [options: ListOptions[K]]): Promise<ListPage<RecordRow<ListRows[K]["domainData"]>>>
  async list(recordType: string, options: ListRequest & { after?: string; cursor?: string } = {}): Promise<ListPage<RecordRow<unknown>>> {
    const rules = Object.hasOwn(listRules, recordType) ? listRules[recordType] : undefined
    if (!rules) throw new TypeError("Unknown record type for list")
    const { accessProfile, where, orderBy, select, count, top, limit, after, cursor, ...call } = options
    const continuationName = rules.paginationParameters ? "cursor" : "after"
    const continuation = rules.paginationParameters ? cursor : after
    if ((rules.paginationParameters ? after : cursor) !== undefined) throw new TypeError("Use " + continuationName + " for continuation.")
    if (continuation !== undefined && [where, orderBy, select, count, top, limit].some(value => value !== undefined)) {
      throw new TypeError("Use " + continuationName + " without first-page query options.")
    }
    if (continuation !== undefined && (typeof continuation !== "string" || !continuation)) throw new TypeError("Use a nonempty " + continuationName + ".")
    const query = listQuery(rules, options, continuation, this.#transport.profile)
    const { data } = await this.#call<{ items: RecordEnvelope[]; pageInfo: { nextCursor?: string | null }; count?: number }>(rules.operation, { ...call, ...(rules.acceptJson ? { accept: "application/json" } : {}), query })
    const page = listPage(data)
    return { ...page, items: page.items.map(recordRow) }
  }
  read<K extends keyof ReadOptions>(recordType: K, id: string, ...args: {} extends ReadOptions[K] ? [options?: ReadOptions[K]] : [options: ReadOptions[K]]): Promise<RecordRow<ReadRows[K]["domainData"]>>
  async read(recordType: string, id: string, options: CallOptions & { accessProfile?: string } = {}): Promise<RecordRow<unknown>> {
    const route = Object.hasOwn(readRoutes, recordType) ? readRoutes[recordType] : undefined
    if (!route) throw new TypeError("Unknown record type for read")
    const { accessProfile: explicitProfile, ...call } = options
    const accessProfile = route.takesProfile && explicitProfile === undefined ? this.#transport.profile : explicitProfile
    if (route.required && accessProfile === undefined) throw new TypeError("Reading " + recordType + " needs an access profile.")
    if (accessProfile !== undefined) {
      if (!route.takesProfile) throw new TypeError("Reading " + recordType + " takes no access profile.")
      if (typeof accessProfile !== "string" || (route.profiles && !route.profiles.includes(accessProfile))) {
        throw new TypeError(explicitProfile === undefined ? "The client's default access profile is not one this record type publishes, so name one on the call." : "Unknown access profile for reading " + recordType + ".")
      }
    }
    const { data } = await this.#call<{ data: RecordEnvelope }>(route.operation, { ...call, ...(route.acceptJson ? { accept: "application/json" } : {}), path: { record_id: id }, query: { accessProfile } })
    return recordRow(data.data)
  }
}

export const profiles = ["licence-holder","licence-officer","permit-clerk","site-planner"] as const
export type AccessProfile = typeof profiles[number]
export const reasons = {
} as const

// Each Action's display text and inputs exactly as the source document declares them.
export const actionInputs = {} as const

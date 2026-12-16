// Generated for Stack version 0.60.0, client version 0.60.0.
// Source SHA-256 519b6346534c54cd1d231934a859ed8e65acf325243da9eec901e3dcbc9f518b
import { assertClientVersion, type Transport, type Answer, type CallOptions, type JsonValue, type Operation, type Page, type RequestValues, type ResponseVariant, type WireBytes, type WireText } from "../core.ts"
import { validator } from "../schema.ts"

export type Schema_CreateSessionRequest = ({ "policy": (string) })
export type Schema_CreateSessionResponse = ({ "expiresAt": (string); "reference": (string); "requestUri": (string); "walletInvocation": (string) })
export type Schema_DidDocument = ({ "@context": (Array<(string)>); "assertionMethod": (Array<(string)>); "authentication": (Array<(string)>); "id": (string); "verificationMethod": (Array<({ "controller": (string); "id": (string); "publicKeyMultibase": (string); "type": "Ed25519VerificationKey2020" })>) })
export type Schema_Empty = (Record<string, never>)
export type Schema_HealthResponse = ({ "status": "ok" })
export type Schema_Jwks = ({ "keys": (Array<({ "alg": "EdDSA"; "crv": "Ed25519"; "kid": (string); "kty": "OKP"; "use": "sig"; "x": (string) })>) })
export type Schema_OAuthError = ({ "error": ("invalid_request" | "temporarily_unavailable") })
export type Schema_OAuthRateLimit = ({ "error": "temporarily_unavailable"; "failedCheck"?: "rate-limit" })
export type Schema_Principal = ({ "issuer": (string); "subject": (string) })
export type Schema_Problem = ({ "code"?: (string); "detail"?: (string); "failedCheck"?: (string); "status": (number); "title": (string); "type": (string) })
export type Schema_ReadRequest = ({ "principal": Schema_Principal; "reference": (string) })
export type Schema_ReadResponse = ({ "context": ({ "clientId": (string); "createdBy": Schema_Principal; "nonce": (string); "policyId": (string); "receivedAt": (string); "responseKeyThumbprint": (string); "responseUri": (string) }); "presentation": (Record<string, (Array<(string)>)>) })
export type Schema_ReadinessResponse = ({ "developmentSettings"?: (Array<({ "code": (string); "pointer"?: (string) })>); "posture"?: ("development" | "production"); "status": ("ready" | "not_ready") })
export type Schema_SessionStatus = ({ "expiresAt": (string); "failureCategory"?: ("access_denied" | "invalid_request" | "invalid_client" | "vp_formats_not_supported" | "wallet_unavailable" | "other"); "policy": (string); "status": ("pending" | "received" | "failed") })
export type Schema_WalletForm = ({ "error"?: (string); "response"?: (string); "state"?: (string) })

export interface Operations {
  "getDidDocument": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: Schema_DidDocument }
  "health": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: Schema_HealthResponse }
  "readiness": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: Schema_ReadinessResponse }
  "getVerifierKeys": { input: CallOptions & { accept?: "application/json" | "*/*" }; required: false; output: Schema_Jwks }
  "readPresentation": { input: CallOptions & ({ body: Schema_ReadRequest }) & { accept?: "application/json" | "*/*" }; required: true; output: Schema_ReadResponse }
  "fetchRequestObject": { input: CallOptions & { path: { "requestId": (string) } } & { accept?: "application/oauth-authz-req+jwt" | "*/*" }; required: true; output: WireText<"application/oauth-authz-req+jwt"> }
  "receiveWalletResponse": { input: CallOptions & { path: { "requestId": (string) } } & ({ body: string }) & { accept?: "application/json" | "*/*" }; required: true; output: Schema_Empty }
  "createPresentationSession": { input: CallOptions & ({ body: Schema_CreateSessionRequest }) & { accept?: "application/json" | "*/*" }; required: true; output: Schema_CreateSessionResponse }
  "readSessionStatus": { input: CallOptions & { path: { "sessionReference": (string) } } & { accept?: "application/json" | "*/*" }; required: true; output: Schema_SessionStatus }
}

const rules: Record<string, unknown> = Object.fromEntries([
  ["/components/schemas/CreateSessionRequest", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"policy\":{\"type\":\"string\"}},\"required\":[\"policy\"],\"type\":\"object\"}")],
  ["/components/schemas/CreateSessionResponse", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"expiresAt\":{\"type\":\"string\"},\"reference\":{\"type\":\"string\"},\"requestUri\":{\"type\":\"string\"},\"walletInvocation\":{\"type\":\"string\"}},\"required\":[\"reference\",\"requestUri\",\"walletInvocation\",\"expiresAt\"],\"type\":\"object\"}")],
  ["/components/schemas/DidDocument", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"@context\":{\"items\":{\"type\":\"string\"},\"type\":\"array\"},\"assertionMethod\":{\"items\":{\"type\":\"string\"},\"type\":\"array\"},\"authentication\":{\"items\":{\"type\":\"string\"},\"type\":\"array\"},\"id\":{\"pattern\":\"^did:web:\",\"type\":\"string\"},\"verificationMethod\":{\"items\":{\"additionalProperties\":false,\"properties\":{\"controller\":{\"type\":\"string\"},\"id\":{\"type\":\"string\"},\"publicKeyMultibase\":{\"pattern\":\"^z\",\"type\":\"string\"},\"type\":{\"const\":\"Ed25519VerificationKey2020\"}},\"required\":[\"id\",\"type\",\"controller\",\"publicKeyMultibase\"],\"type\":\"object\"},\"maxItems\":1,\"minItems\":1,\"type\":\"array\"}},\"required\":[\"@context\",\"id\",\"verificationMethod\",\"authentication\",\"assertionMethod\"],\"type\":\"object\"}")],
  ["/components/schemas/Empty", JSON.parse("{\"additionalProperties\":false,\"type\":\"object\"}")],
  ["/components/schemas/HealthResponse", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"status\":{\"const\":\"ok\"}},\"required\":[\"status\"],\"type\":\"object\"}")],
  ["/components/schemas/Jwks", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"keys\":{\"items\":{\"additionalProperties\":false,\"properties\":{\"alg\":{\"const\":\"EdDSA\"},\"crv\":{\"const\":\"Ed25519\"},\"kid\":{\"type\":\"string\"},\"kty\":{\"const\":\"OKP\"},\"use\":{\"const\":\"sig\"},\"x\":{\"type\":\"string\"}},\"required\":[\"kty\",\"crv\",\"x\",\"kid\",\"use\",\"alg\"],\"type\":\"object\"},\"minItems\":1,\"type\":\"array\"}},\"required\":[\"keys\"],\"type\":\"object\"}")],
  ["/components/schemas/OAuthError", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"error\":{\"enum\":[\"invalid_request\",\"temporarily_unavailable\"]}},\"required\":[\"error\"],\"type\":\"object\"}")],
  ["/components/schemas/OAuthRateLimit", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"error\":{\"const\":\"temporarily_unavailable\"},\"failedCheck\":{\"const\":\"rate-limit\"}},\"required\":[\"error\"],\"type\":\"object\"}")],
  ["/components/schemas/Principal", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"issuer\":{\"type\":\"string\"},\"subject\":{\"type\":\"string\"}},\"required\":[\"issuer\",\"subject\"],\"type\":\"object\"}")],
  ["/components/schemas/Problem", JSON.parse("{\"properties\":{\"code\":{\"type\":\"string\"},\"detail\":{\"type\":\"string\"},\"failedCheck\":{\"type\":\"string\"},\"status\":{\"type\":\"integer\"},\"title\":{\"type\":\"string\"},\"type\":{\"type\":\"string\"}},\"required\":[\"type\",\"title\",\"status\"],\"type\":\"object\"}")],
  ["/components/schemas/ReadRequest", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"principal\":{\"$ref\":\"/components/schemas/Principal\"},\"reference\":{\"type\":\"string\"}},\"required\":[\"reference\",\"principal\"],\"type\":\"object\"}")],
  ["/components/schemas/ReadResponse", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"context\":{\"additionalProperties\":false,\"properties\":{\"clientId\":{\"type\":\"string\"},\"createdBy\":{\"$ref\":\"/components/schemas/Principal\"},\"nonce\":{\"type\":\"string\"},\"policyId\":{\"type\":\"string\"},\"receivedAt\":{\"type\":\"string\"},\"responseKeyThumbprint\":{\"type\":\"string\"},\"responseUri\":{\"type\":\"string\"}},\"required\":[\"nonce\",\"clientId\",\"responseUri\",\"responseKeyThumbprint\",\"policyId\",\"createdBy\",\"receivedAt\"],\"type\":\"object\"},\"presentation\":{\"additionalProperties\":{\"items\":{\"type\":\"string\"},\"type\":\"array\"},\"type\":\"object\"}},\"required\":[\"presentation\",\"context\"],\"type\":\"object\"}")],
  ["/components/schemas/ReadinessResponse", JSON.parse("{\"additionalProperties\":false,\"else\":{\"maxProperties\":1},\"if\":{\"properties\":{\"status\":{\"const\":\"ready\"}}},\"properties\":{\"developmentSettings\":{\"items\":{\"additionalProperties\":false,\"properties\":{\"code\":{\"type\":\"string\"},\"pointer\":{\"type\":\"string\"}},\"required\":[\"code\"],\"type\":\"object\"},\"type\":\"array\"},\"posture\":{\"enum\":[\"development\",\"production\"]},\"status\":{\"enum\":[\"ready\",\"not_ready\"]}},\"required\":[\"status\"],\"then\":{\"required\":[\"posture\",\"developmentSettings\"]},\"type\":\"object\"}")],
  ["/components/schemas/SessionStatus", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"expiresAt\":{\"type\":\"string\"},\"failureCategory\":{\"enum\":[\"access_denied\",\"invalid_request\",\"invalid_client\",\"vp_formats_not_supported\",\"wallet_unavailable\",\"other\"]},\"policy\":{\"type\":\"string\"},\"status\":{\"enum\":[\"pending\",\"received\",\"failed\"]}},\"required\":[\"status\",\"policy\",\"expiresAt\"],\"type\":\"object\"}")],
  ["/components/schemas/WalletForm", JSON.parse("{\"additionalProperties\":false,\"properties\":{\"error\":{\"type\":\"string\"},\"response\":{\"type\":\"string\"},\"state\":{\"type\":\"string\"}},\"type\":\"object\"}")],
  ["/paths/~1.well-known~1did.json/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/DidDocument\"}")],
  ["/paths/~1.well-known~1did.json/get/responses/404/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1.well-known~1did.json/get/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1health/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/HealthResponse\"}")],
  ["/paths/~1health/get/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1ready/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/ReadinessResponse\"}")],
  ["/paths/~1ready/get/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1jwks/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Jwks\"}")],
  ["/paths/~1v1~1jwks/get/responses/404/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1jwks/get/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/ReadResponse\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/400/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/401/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/403/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/404/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/409/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/413/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/415/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/422/content/application~1problem+json/schema", JSON.parse("{\"allOf\":[{\"$ref\":\"/components/schemas/Problem\"},{\"properties\":{\"category\":{\"enum\":[\"access_denied\",\"invalid_request\",\"invalid_client\",\"vp_formats_not_supported\",\"wallet_unavailable\",\"other\"]}},\"required\":[\"category\"],\"type\":\"object\"}]}")],
  ["/paths/~1v1~1presentations~1read/post/responses/429/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1presentations~1read/post/responses/503/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1requests~1{requestId}/get/responses/404/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1requests~1{requestId}/get/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1requests~1{requestId}/get/responses/429/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1requests~1{requestId}/get/responses/500/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1requests~1{requestId}/get/responses/503/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1responses~1{requestId}/post/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Empty\"}")],
  ["/paths/~1v1~1responses~1{requestId}/post/responses/400/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/OAuthError\"}")],
  ["/paths/~1v1~1responses~1{requestId}/post/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1responses~1{requestId}/post/responses/413/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1responses~1{requestId}/post/responses/429/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/OAuthRateLimit\"}")],
  ["/paths/~1v1~1responses~1{requestId}/post/responses/503/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/OAuthError\"}")],
  ["/paths/~1v1~1sessions/post/responses/201/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/CreateSessionResponse\"}")],
  ["/paths/~1v1~1sessions/post/responses/400/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/401/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/403/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/413/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/415/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/422/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/429/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/500/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions/post/responses/503/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions~1{sessionReference}/get/responses/200/content/application~1json/schema", JSON.parse("{\"$ref\":\"/components/schemas/SessionStatus\"}")],
  ["/paths/~1v1~1sessions~1{sessionReference}/get/responses/401/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions~1{sessionReference}/get/responses/403/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions~1{sessionReference}/get/responses/404/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions~1{sessionReference}/get/responses/408/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
  ["/paths/~1v1~1sessions~1{sessionReference}/get/responses/503/content/application~1problem+json/schema", JSON.parse("{\"$ref\":\"/components/schemas/Problem\"}")],
])
const routes: Record<string, Operation> = Object.create(null)
type Definition = Omit<Operation, "responses"> & { problems?: Record<string, string>; oauthErrors?: Record<string, string>; responses: Record<number, Array<ResponseVariant & { rule?: string }>> }
const definitions: Record<string, Definition> = Object.fromEntries([
  ["getDidDocument", JSON.parse("{\"method\":\"GET\",\"path\":\"/.well-known/did.json\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1.well-known~1did.json/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false,\"problems\":{\"404\":\"/paths/~1.well-known~1did.json/get/responses/404/content/application~1problem+json/schema\",\"408\":\"/paths/~1.well-known~1did.json/get/responses/408/content/application~1problem+json/schema\"}}")],
  ["health", JSON.parse("{\"method\":\"GET\",\"path\":\"/health\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1health/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false,\"problems\":{\"408\":\"/paths/~1health/get/responses/408/content/application~1problem+json/schema\"}}")],
  ["readiness", JSON.parse("{\"method\":\"GET\",\"path\":\"/ready\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1ready/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false,\"problems\":{\"408\":\"/paths/~1ready/get/responses/408/content/application~1problem+json/schema\"}}")],
  ["getVerifierKeys", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/jwks\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1jwks/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false,\"problems\":{\"404\":\"/paths/~1v1~1jwks/get/responses/404/content/application~1problem+json/schema\",\"408\":\"/paths/~1v1~1jwks/get/responses/408/content/application~1problem+json/schema\"}}")],
  ["readPresentation", JSON.parse("{\"method\":\"POST\",\"path\":\"/v1/presentations/read\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1presentations~1read/post/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"mutating\":true,\"requestMediaTypes\":[\"application/json\"],\"requestMediaType\":\"application/json\",\"problems\":{\"400\":\"/paths/~1v1~1presentations~1read/post/responses/400/content/application~1problem+json/schema\",\"401\":\"/paths/~1v1~1presentations~1read/post/responses/401/content/application~1problem+json/schema\",\"403\":\"/paths/~1v1~1presentations~1read/post/responses/403/content/application~1problem+json/schema\",\"404\":\"/paths/~1v1~1presentations~1read/post/responses/404/content/application~1problem+json/schema\",\"408\":\"/paths/~1v1~1presentations~1read/post/responses/408/content/application~1problem+json/schema\",\"409\":\"/paths/~1v1~1presentations~1read/post/responses/409/content/application~1problem+json/schema\",\"413\":\"/paths/~1v1~1presentations~1read/post/responses/413/content/application~1problem+json/schema\",\"415\":\"/paths/~1v1~1presentations~1read/post/responses/415/content/application~1problem+json/schema\",\"422\":\"/paths/~1v1~1presentations~1read/post/responses/422/content/application~1problem+json/schema\",\"429\":\"/paths/~1v1~1presentations~1read/post/responses/429/content/application~1problem+json/schema\",\"503\":\"/paths/~1v1~1presentations~1read/post/responses/503/content/application~1problem+json/schema\"}}")],
  ["fetchRequestObject", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/requests/{requestId}\",\"responses\":{\"200\":[{\"mediaType\":\"application/oauth-authz-req+jwt\",\"mode\":\"text\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":false,\"problems\":{\"404\":\"/paths/~1v1~1requests~1{requestId}/get/responses/404/content/application~1problem+json/schema\",\"408\":\"/paths/~1v1~1requests~1{requestId}/get/responses/408/content/application~1problem+json/schema\",\"429\":\"/paths/~1v1~1requests~1{requestId}/get/responses/429/content/application~1problem+json/schema\",\"500\":\"/paths/~1v1~1requests~1{requestId}/get/responses/500/content/application~1problem+json/schema\",\"503\":\"/paths/~1v1~1requests~1{requestId}/get/responses/503/content/application~1problem+json/schema\"}}")],
  ["receiveWalletResponse", JSON.parse("{\"method\":\"POST\",\"path\":\"/v1/responses/{requestId}\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1responses~1{requestId}/post/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"anonymous\":true,\"mutating\":true,\"requestMediaTypes\":[\"application/x-www-form-urlencoded\"],\"requestMediaType\":\"application/x-www-form-urlencoded\",\"oauthErrors\":{\"400\":\"/paths/~1v1~1responses~1{requestId}/post/responses/400/content/application~1json/schema\",\"429\":\"/paths/~1v1~1responses~1{requestId}/post/responses/429/content/application~1json/schema\",\"503\":\"/paths/~1v1~1responses~1{requestId}/post/responses/503/content/application~1json/schema\"},\"problems\":{\"408\":\"/paths/~1v1~1responses~1{requestId}/post/responses/408/content/application~1problem+json/schema\",\"413\":\"/paths/~1v1~1responses~1{requestId}/post/responses/413/content/application~1problem+json/schema\"}}")],
  ["createPresentationSession", JSON.parse("{\"method\":\"POST\",\"path\":\"/v1/sessions\",\"responses\":{\"201\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1sessions/post/responses/201/content/application~1json/schema\"}]},\"keyed\":false,\"mutating\":true,\"requestMediaTypes\":[\"application/json\"],\"requestMediaType\":\"application/json\",\"problems\":{\"400\":\"/paths/~1v1~1sessions/post/responses/400/content/application~1problem+json/schema\",\"401\":\"/paths/~1v1~1sessions/post/responses/401/content/application~1problem+json/schema\",\"403\":\"/paths/~1v1~1sessions/post/responses/403/content/application~1problem+json/schema\",\"408\":\"/paths/~1v1~1sessions/post/responses/408/content/application~1problem+json/schema\",\"413\":\"/paths/~1v1~1sessions/post/responses/413/content/application~1problem+json/schema\",\"415\":\"/paths/~1v1~1sessions/post/responses/415/content/application~1problem+json/schema\",\"422\":\"/paths/~1v1~1sessions/post/responses/422/content/application~1problem+json/schema\",\"429\":\"/paths/~1v1~1sessions/post/responses/429/content/application~1problem+json/schema\",\"500\":\"/paths/~1v1~1sessions/post/responses/500/content/application~1problem+json/schema\",\"503\":\"/paths/~1v1~1sessions/post/responses/503/content/application~1problem+json/schema\"}}")],
  ["readSessionStatus", JSON.parse("{\"method\":\"GET\",\"path\":\"/v1/sessions/{sessionReference}\",\"responses\":{\"200\":[{\"mediaType\":\"application/json\",\"mode\":\"json\",\"rule\":\"/paths/~1v1~1sessions~1{sessionReference}/get/responses/200/content/application~1json/schema\"}]},\"keyed\":false,\"mutating\":false,\"problems\":{\"401\":\"/paths/~1v1~1sessions~1{sessionReference}/get/responses/401/content/application~1problem+json/schema\",\"403\":\"/paths/~1v1~1sessions~1{sessionReference}/get/responses/403/content/application~1problem+json/schema\",\"404\":\"/paths/~1v1~1sessions~1{sessionReference}/get/responses/404/content/application~1problem+json/schema\",\"408\":\"/paths/~1v1~1sessions~1{sessionReference}/get/responses/408/content/application~1problem+json/schema\",\"503\":\"/paths/~1v1~1sessions~1{sessionReference}/get/responses/503/content/application~1problem+json/schema\"}}")],
])
for (const [id, definition] of Object.entries(definitions)) {
  const responses: Operation["responses"] = {}
  for (const [status, variants] of Object.entries(definition.responses)) {
    responses[Number(status)] = variants.map(variant => ({ ...variant, validate: variant.rule === undefined ? undefined : validator(rules, rules[variant.rule]) }))
  }
  routes[id] = { ...definition, operationId: id, product: "evidence-oid4vp", responses, problemValidators: Object.fromEntries(Object.entries(definition.problems ?? {}).map(([status, rule]) => [status, validator(rules, rules[rule])])), oauthErrorValidators: Object.fromEntries(Object.entries(definition.oauthErrors ?? {}).map(([status, rule]) => [status, validator(rules, rules[rule], true)])) }
}

export class Client {
  readonly #transport: Transport
  constructor(transport: Transport) {
    assertClientVersion("0.60.0")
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

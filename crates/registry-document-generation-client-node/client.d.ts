export interface DocumentGenerationClientConfig {
  baseUrl: string;
  refuseDevelopmentPeer?: boolean;
  attemptTimeoutMilliseconds?: number;
  connectTimeoutMilliseconds?: number;
  maximumResponseBytes?: number;
  trustedRootCertificates?: string;
}
export interface RenderedDocument { pdfBase64: string; pdfDigest: string; dataDigest: string; documentVersion: string; warnings: string[]; }
export interface SealFacts { id: string; level: "B-B" | "B-T"; certificateDigest: string; timestampedAt?: string; testOnly?: true; }
export interface SealedDocument { pdfBase64: string; documentDigest: string; signedFileDigest: string; dataDigest: string; documentVersion: string; packageDigest: string; warnings: string[]; seal: SealFacts; }
export interface RenderRequest { issuedAt: string; data: unknown; locale?: string; assets?: Record<string,string>; }
export interface TokenProvider { bearerToken(): Promise<string>; }
export class DocumentGenerationClientError extends Error { kind: string; outcomeUnknown: boolean; transportKind?: "connect" | "timeout" | "exchange" | "response-too-large"; status?: number; code?: string; traceId?: string; }
export class DocumentGenerationClient { constructor(config: DocumentGenerationClientConfig); render(token: string | TokenProvider, documentType: string, request: RenderRequest): Promise<RenderedDocument>; seal(token: string | TokenProvider, documentType: string, request: RenderRequest): Promise<SealedDocument>; }

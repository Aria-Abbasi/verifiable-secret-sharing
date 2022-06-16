/**
 * Typed client for the optional ceremony ledger API.
 *
 * The playground works fully offline; the ledger is an optional audit surface
 * that only stores public metadata (commitments and sizes), never secrets.
 */

export interface CeremonyRecord {
  readonly id: string;
  readonly group: string;
  readonly threshold: number;
  readonly total: number;
  readonly secretLength: number;
  readonly commitments: readonly string[];
  readonly digest: string;
  readonly createdAt: string;
}

export interface CeremonyPage {
  readonly items: readonly CeremonyRecord[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

export interface AuditVerifyResult {
  readonly ok: boolean;
  readonly entries: number;
  readonly head: string;
  readonly firstBadSeq: number | null;
  readonly reason: string | null;
}

export interface HealthResult {
  readonly status: string;
  readonly service: string;
  readonly version: string;
  readonly groups: readonly string[];
  readonly database: string;
}

export interface RegisterInput {
  readonly group: string;
  readonly threshold: number;
  readonly total: number;
  readonly secretLength: number;
  readonly commitments: readonly string[];
}

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status = 0) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    Object.setPrototypeOf(this, ApiError.prototype);
  }
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface LedgerClientOptions {
  readonly baseUrl?: string;
  readonly fetchImpl?: FetchLike;
  readonly timeoutMs?: number;
}

export interface LedgerClient {
  readonly baseUrl: string;
  health(): Promise<HealthResult>;
  listCeremonies(limit?: number, offset?: number): Promise<CeremonyPage>;
  registerCeremony(input: RegisterInput): Promise<CeremonyRecord>;
  verifyAudit(): Promise<AuditVerifyResult>;
}

const DEFAULT_TIMEOUT_MS = 8000;

export function defaultApiBase(): string {
  const configured = import.meta.env.VITE_VSS_API_BASE;
  const base =
    typeof configured === "string" && configured.trim().length > 0
      ? configured.trim()
      : "http://127.0.0.1:8000";
  return base.replace(/\/+$/, "");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

async function request<T>(
  fetchImpl: FetchLike,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response: Response;
  try {
    response = await fetchImpl(url, { ...init, signal: controller.signal });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new ApiError("timeout", "the ledger API did not respond in time");
    }
    throw new ApiError("network_error", "cannot reach the ledger API");
  } finally {
    clearTimeout(timer);
  }
  const text = await response.text();
  let body: unknown = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new ApiError("invalid_response", "the ledger returned a non-JSON response", response.status);
    }
  }
  if (!response.ok) {
    const envelope = isRecord(body) && isRecord(body.error) ? body.error : null;
    const code =
      envelope !== null && typeof envelope.code === "string"
        ? envelope.code
        : "http_" + String(response.status);
    const message =
      envelope !== null && typeof envelope.message === "string"
        ? envelope.message
        : "the ledger request failed";
    throw new ApiError(code, message, response.status);
  }
  return body as T;
}

export function createLedgerClient(options: LedgerClientOptions = {}): LedgerClient {
  const baseUrl = (options.baseUrl ?? defaultApiBase()).replace(/\/+$/, "");
  const fetchImpl = options.fetchImpl ?? ((url, init) => globalThis.fetch(url, init));
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  function get<T>(path: string): Promise<T> {
    return request<T>(fetchImpl, baseUrl + path, { method: "GET", headers: { Accept: "application/json" } }, timeoutMs);
  }

  function post<T>(path: string, payload: unknown): Promise<T> {
    return request<T>(
      fetchImpl,
      baseUrl + path,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
      },
      timeoutMs,
    );
  }

  return {
    baseUrl,
    health: () => get<HealthResult>("/healthz"),
    listCeremonies: (limit = 10, offset = 0) =>
      get<CeremonyPage>("/api/ceremonies?limit=" + String(limit) + "&offset=" + String(offset)),
    registerCeremony: (input: RegisterInput) => post<CeremonyRecord>("/api/ceremonies", input),
    verifyAudit: () => get<AuditVerifyResult>("/api/audit/verify"),
  };
}

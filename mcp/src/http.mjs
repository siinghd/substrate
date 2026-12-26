// HTTP layer: one place for auth, idempotency keys, retries and timeouts.
//
// mcp/src/http.mjs is a byte-for-byte copy (its tests check this), so the MCP
// server needs no unpublished dependency. Edit both.

import { randomUUID } from "node:crypto";

const RETRY_STATUSES = new Set([429, 502, 503, 504]);
// The server refused before doing any work, so even a call it cannot
// deduplicate may be sent again.
const REJECTED_STATUSES = new Set([429, 503]);
const MAX_RETRY_AFTER_MS = 60_000;
const MAX_BACKOFF_MS = 8_000;

/** Base class of everything this package throws on purpose. */
export class SubstrateError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = new.target.name;
    // Set when the failure happened while following an exec, so the caller can
    // still inspect or kill a process that is running remotely.
    this.execId = "";
  }
}

export class APIError extends SubstrateError {
  constructor(status, code, serverMessage, fix = "", { requestId = "", retryAfterMs } = {}) {
    super(`[${status}] ${code}: ${serverMessage}` + (fix ? ` (fix: ${fix})` : ""));
    this.status = status;
    this.code = code;
    this.serverMessage = serverMessage;
    this.fix = fix;
    this.requestId = requestId;
    this.retryAfterMs = retryAfterMs;
  }
}
export class AuthenticationError extends APIError {}
export class PermissionDeniedError extends APIError {}
export class NotFoundError extends APIError {}
export class ConflictError extends APIError {}
export class QuotaExceededError extends APIError {}
export class RateLimitError extends APIError {}

/** No usable answer from the server. */
export class SubstrateConnectionError extends SubstrateError {}
/** No answer in time. */
export class SubstrateTimeoutError extends SubstrateError {}

const BY_STATUS = {
  401: AuthenticationError, 402: QuotaExceededError, 403: PermissionDeniedError,
  404: NotFoundError, 409: ConflictError, 429: RateLimitError,
};

/** Build the most specific APIError, whatever shape the body has. */
function errorFromResponse(status, text, headers) {
  let body;
  try { body = JSON.parse(text); } catch { /* not JSON: report the text */ }
  if (typeof body !== "object" || body === null || Array.isArray(body)) body = {};
  const code = String(body.code || "http_error");
  const message = String(body.message || text.trim().slice(0, 500) || "the server sent no error message");
  const Type = code === "quota_exceeded" ? QuotaExceededError : BY_STATUS[status] ?? APIError;
  return new Type(status, code, message, String(body.fix || ""), {
    requestId: String(body.request_id || headers.get("x-request-id") || ""),
    retryAfterMs: parseRetryAfter(headers.get("retry-after")),
  });
}

function parseRetryAfter(value) {
  if (!value) return undefined;
  const ms = /^\d+(\.\d+)?$/.test(value) ? Number(value) * 1000 : Date.parse(value) - Date.now();
  return Number.isNaN(ms) ? undefined : Math.max(0, ms);
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class HTTP {
  constructor(baseUrl, apiKey, { timeoutMs = 60_000, maxRetries = 2, retryBaseDelayMs = 250, userAgent } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
    this.maxRetries = maxRetries;
    this.retryBaseDelayMs = retryBaseDelayMs;
    this.userAgent = userAgent;
  }

  /** Full-jitter exponential backoff. */
  backoff(attempt) {
    return Math.random() * Math.min(MAX_BACKOFF_MS, this.retryBaseDelayMs * 2 ** attempt);
  }

  /** How long to wait before retrying `err`, or undefined if it is final. */
  retryDelay(err, attempt, replaySafe = true) {
    if (err instanceof APIError) {
      if (!(replaySafe ? RETRY_STATUSES : REJECTED_STATUSES).has(err.status)) return undefined;
      if (err.retryAfterMs !== undefined) {
        return err.retryAfterMs > MAX_RETRY_AFTER_MS ? undefined : err.retryAfterMs;
      }
      return this.backoff(attempt);
    }
    const transient = err instanceof SubstrateConnectionError || err instanceof SubstrateTimeoutError;
    return transient && replaySafe ? this.backoff(attempt) : undefined;
  }

  /** Send one request, once. Resolves with a successful response, or throws. */
  async open(method, path, { headers = {}, body, signal } = {}) {
    const all = { ...headers };
    if (this.userAgent) all["User-Agent"] = this.userAgent;
    if (this.apiKey) all.Authorization = `Bearer ${this.apiKey}`;
    // The API never redirects. Following one could turn a POST into a GET.
    const resp = await fetch(this.baseUrl + path, { method, headers: all, body, signal, redirect: "manual" });
    if (!resp.ok) throw errorFromResponse(resp.status, await resp.text().catch(() => ""), resp.headers);
    return resp;
  }

  /**
   * Send a request and read the whole body, retrying transient failures.
   *
   * Every attempt of one call carries the same Idempotency-Key, so the server
   * can recognise a retry. Pass replaySafe: false for a call the server might
   * not deduplicate. `deadline` (epoch ms) bounds all attempts together;
   * `timeoutMs` bounds each one, body included.
   */
  async bytes(method, path, { body, rawBody, idempotencyKey, replaySafe = true, deadline, timeoutMs } = {}) {
    const headers = {};
    let payload = rawBody;
    if (body !== undefined) {
      payload = JSON.stringify(body);
      headers["Content-Type"] = "application/json";
    } else if (rawBody !== undefined) {
      headers["Content-Type"] = "application/octet-stream";
    }
    if (method !== "GET") headers["Idempotency-Key"] = idempotencyKey || `ts-${randomUUID()}`;

    const perAttempt = timeoutMs ?? this.timeoutMs;
    const started = Date.now();
    for (let attempt = 0; ;) {
      const budget = Math.min(perAttempt, deadline === undefined ? Infinity : deadline - Date.now());
      if (budget <= 0) throw new SubstrateTimeoutError(`${method} ${path}: deadline exceeded`);
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), budget);
      let error;
      try {
        const resp = await this.open(method, path, { headers, body: payload, signal: ctrl.signal });
        return Buffer.from(await resp.arrayBuffer());
      } catch (err) {
        error = asSubstrateError(err, ctrl.signal.aborted, `${method} ${path}`);
      } finally {
        clearTimeout(timer);
      }
      let delay;
      if (error.code === "idempotency_in_progress") {
        // Our own earlier attempt is still running. Waiting for it is
        // progress, not failure, so it costs no retry.
        if (Date.now() - started > perAttempt) throw error;
        delay = error.retryAfterMs ?? 500;
      } else {
        if (attempt >= this.maxRetries) throw error;
        delay = this.retryDelay(error, attempt, replaySafe);
        attempt++;
      }
      if (delay === undefined || delay > MAX_RETRY_AFTER_MS) throw error;
      if (deadline !== undefined && Date.now() + delay >= deadline) throw error;
      await sleep(delay);
    }
  }

  async request(method, path, options) {
    const out = await this.bytes(method, path, options);
    if (out.length === 0) return {};
    let parsed;
    try { parsed = JSON.parse(out.toString("utf8")); } catch { /* reported below */ }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new SubstrateConnectionError(
        `${method} ${path}: expected a JSON object, got ${JSON.stringify(out.toString("utf8", 0, 80))}; check the base URL`);
    }
    return parsed;
  }
}

/** Turn whatever fetch throws into one of our own errors. */
export function asSubstrateError(err, timedOut, what) {
  if (err instanceof SubstrateError) return err;
  if (timedOut) return new SubstrateTimeoutError(`${what}: timed out`, { cause: err });
  const reason = err?.cause?.message || err?.cause?.code || err?.message || String(err);
  return new SubstrateConnectionError(`${what}: ${reason}`, { cause: err });
}

/** Encode query parameters, leaving out the unset ones. */
export function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "" && v !== false) q.set(k, String(v));
  }
  const text = q.toString();
  return text ? `?${text}` : "";
}

/** Escape one path segment. An id must never select a different route. */
export function segment(value) {
  if (typeof value !== "string" || ["", ".", ".."].includes(value)) {
    throw new TypeError(`invalid id ${JSON.stringify(value)}`);
  }
  return encodeURIComponent(value);
}

/** Escape a sandbox path for the /fs/ routes, keeping "/" separators. */
export function fsPath(path, { directory = false } = {}) {
  if (typeof path !== "string" || !path.startsWith("/")) {
    throw new TypeError(`sandbox paths must be absolute, got ${JSON.stringify(path)}`);
  }
  const parts = path.split("/").filter(Boolean);
  if (parts.includes(".") || parts.includes("..")) {
    // URL parsers resolve dot segments, which would address another route:
    // removing "/.." would destroy the sandbox.
    throw new TypeError(`sandbox paths must not contain "." or ".." segments, got ${JSON.stringify(path)}`);
  }
  if (!directory && path.endsWith("/")) {
    throw new TypeError(`${JSON.stringify(path)} names a directory, not a file`);
  }
  return "/" + parts.map(encodeURIComponent).join("/");
}

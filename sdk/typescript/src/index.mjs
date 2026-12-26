// TypeScript SDK for the Substrate sandbox platform (Node 18+, no
// dependencies). Types live in index.d.ts. Mirrors the Python SDK.

import {
  APIError, AuthenticationError, ConflictError, HTTP, NotFoundError, PermissionDeniedError, QuotaExceededError,
  RateLimitError, SubstrateConnectionError, SubstrateError, SubstrateTimeoutError, fsPath, query, segment, sleep,
} from "./http.mjs";
import { DeadlineExceeded, ExecStream, StreamProtocolError } from "./sse.mjs";

export {
  APIError, AuthenticationError, ConflictError, NotFoundError, PermissionDeniedError, QuotaExceededError,
  RateLimitError, StreamProtocolError, SubstrateConnectionError, SubstrateError, SubstrateTimeoutError,
};

export const VERSION = "1.0.0";

// The server's own ceiling on page size.
const PAGE_SIZE = 500;
// The server reads at most 1 MiB of stdin per request and ignores the rest.
const STDIN_CHUNK = 1 << 20;
// Whole files take longer than a JSON call.
const TRANSFER_TIMEOUT_MS = 600_000;
// States from which a sandbox can no longer reach a live state by itself.
const DEAD_STATES = ["error", "destroying", "destroyed"];

export class SandboxError extends SubstrateError {}

export class SandboxStartError extends SandboxError {
  constructor(sandbox) {
    super(`sandbox ${sandbox.id} is ${sandbox.state}: ${sandbox.error || "no reason given by the server"}`);
    this.sandbox = sandbox;
    this.state = sandbox.state;
    this.serverError = sandbox.error;
  }
}

export class WaitTimeoutError extends SandboxError {}

/** The exec outlived its timeout. `offset` is where a stream would resume. */
export class ExecTimeoutError extends SandboxError {
  constructor(execId, timeoutMs, outputBytes, offset, killed) {
    super(`exec ${execId} did not finish within ${timeoutMs}ms` +
      (killed ? " and was killed" : " and may still be running"));
    this.execId = execId;
    this.outputBytes = outputBytes;
    this.output = outputBytes.toString("utf8");
    this.offset = offset;
    this.killed = killed;
  }
}

/** A misspelt option must not be dropped: it may have been "isolation". */
function checkOptions(method, options, allowed) {
  const unknown = Object.keys(options).filter((k) => !allowed.includes(k));
  if (unknown.length > 0) {
    throw new TypeError(`${method}: unknown option ${unknown.join(", ")}; expected one of ${allowed.join(", ")}`);
  }
}

const toBytes = (data) => (typeof data === "string" ? Buffer.from(data) : data);

/** Outcome of a finished exec. stdout and stderr arrive as one stream. */
export class ExecResult {
  constructor(execId, exitCode, output, state = "exited") {
    this.execId = execId;
    this.exitCode = exitCode;
    this.outputBytes = toBytes(output);
    this.state = state;
  }
  /** The output as text; bytes that are not UTF-8 become U+FFFD. */
  get output() { return Buffer.from(this.outputBytes).toString("utf8"); }
  get killed() { return this.state === "killed"; }
  get ok() { return this.exitCode === 0 && this.state === "exited"; }
}

const WAIT_OPTIONS = ["timeoutMs", "onOutput", "onOutputBytes", "killOnTimeout"];
const START_OPTIONS = ["cwd", "env", "tty", "idempotencyKey"];

/** A process started in a sandbox. It keeps running if you stop reading. */
export class Exec {
  constructor(http, id) {
    this._http = http;
    this.id = id;
  }

  _path(suffix = "") { return `/v1/execs/${segment(this.id)}${suffix}`; }

  async status() { return this._http.request("GET", this._path()); }

  /** Raw output from a byte offset until the process ends. */
  async *stream(offset = 0) { yield* new ExecStream(this._http, this.id, { offset }); }

  /** Collect output until the process ends. */
  async wait(options = {}) {
    checkOptions("wait", options, WAIT_OPTIONS);
    return this._collect({ timeoutMs: Infinity, killOnTimeout: false, ...options });
  }

  async _collect({ timeoutMs, onOutput, onOutputBytes, killOnTimeout, stdin }) {
    const deadline = Number.isFinite(timeoutMs) ? Date.now() + timeoutMs : undefined;
    const chunks = [];
    // A character may be split across two chunks, so one decoder has to see
    // the whole stream.
    const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
    const emit = (text) => { if (text) onOutput?.(text); };
    const stream = new ExecStream(this._http, this.id, { deadline });
    try {
      if (stdin !== undefined) await this._feedStdin(stdin, deadline);
      for await (const chunk of stream) {
        chunks.push(chunk);
        onOutputBytes?.(chunk);
        emit(decoder.decode(chunk, { stream: true }));
      }
      emit(decoder.decode());
      let { exitCode, state } = stream.exit;
      if (exitCode === undefined) {
        const info = await this.status();
        exitCode = info.exit_code ?? -1;
        state ||= info.state;
      }
      return new ExecResult(this.id, exitCode, Buffer.concat(chunks), state || "exited");
    } catch (err) {
      if (err instanceof DeadlineExceeded) {
        const killed = killOnTimeout && await this.kill().then(() => true, () => false);
        throw new ExecTimeoutError(this.id, timeoutMs, Buffer.concat(chunks), stream.offset, killed);
      }
      // The process may still be running; the caller needs its id.
      if (err instanceof SubstrateError) err.execId = this.id;
      throw err;
    }
  }

  async _feedStdin(data, deadline) {
    try {
      await this._writeStdin(data, true, deadline);
    } catch (err) {
      // The process ended, or closed its stdin, without reading it all. That
      // is its choice (think `head -1`), not a failure.
      if (err instanceof ConflictError && ["exec_finished", "stdin_closed"].includes(err.code)) return;
      if (err instanceof SubstrateTimeoutError && deadline !== undefined && Date.now() >= deadline - 50) {
        throw new DeadlineExceeded("deadline exceeded");
      }
      throw err;
    }
  }

  /** Send SIGKILL. Killing an exec that already finished is not an error. */
  async kill() {
    try {
      await this._http.request("DELETE", this._path());
    } catch (err) {
      if (!(err instanceof ConflictError && err.code === "exec_finished")) throw err;
    }
  }

  /** Write to stdin; { close: true } then signals end of input. */
  async writeStdin(data, options = {}) {
    checkOptions("writeStdin", options, ["close"]);
    await this._writeStdin(data, options.close ?? false);
  }

  async _writeStdin(data, close, deadline) {
    const bytes = toBytes(data);
    if (bytes.length === 0 && !close) return;
    let start = 0;
    do {
      const end = Math.min(start + STDIN_CHUNK, bytes.length);
      const last = end === bytes.length;
      await this._http.request("POST", this._path("/stdin") + (close && last ? "?close=1" : ""),
        { rawBody: bytes.subarray(start, end), deadline });
      start = end;
    } while (start < bytes.length);
  }

  /** Signal end of input without writing anything. */
  async closeStdin() { await this._writeStdin("", true); }
}

export class Sandbox {
  constructor(http, data) {
    this._http = http;
    this.id = data.id;
    this._update(data);
  }

  _update(data) {
    this.data = data;
    this.state = data.state ?? "";
    this.templateId = data.template_id ?? "";
    this.externalUserId = data.external_user_id ?? "";
    this.isolation = data.isolation ?? "";
    this.memMib = data.mem_mib ?? 0;
    this.vcpus = data.vcpus ?? 0;
    this.createdAt = data.created_at ?? "";
    this.error = data.error ?? "";
  }

  _path(suffix = "") { return `/v1/sandboxes/${segment(this.id)}${suffix}`; }

  async reload() { return this._reload(); }

  async _reload(deadline) {
    const d = await this._http.request("GET", this._path(), { deadline });
    this._update(d);
    return d;
  }

  /**
   * Poll until the sandbox reaches one of `states`. Throws SandboxStartError
   * as soon as that has become impossible.
   */
  async wait(states = ["running"], timeoutMs = 30_000, pollMs = 100) {
    const wanted = [states].flat();
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        await this._reload(deadline);
      } catch (err) {
        if (err instanceof SubstrateTimeoutError && Date.now() >= deadline) break;
        throw err;
      }
      if (this._reached(wanted)) return this;
      await sleep(Math.max(0, Math.min(pollMs, deadline - Date.now())));
    }
    throw new WaitTimeoutError(
      `sandbox ${this.id} did not reach ${wanted.join("/")} within ${timeoutMs}ms (state: ${this.state || "unknown"})`);
  }

  _reached(states) {
    if (states.includes(this.state)) return true;
    const onTheWay = this.state === "destroying" && states.includes("destroyed");
    if (DEAD_STATES.includes(this.state) && !onTheWay) throw new SandboxStartError(this);
    return false;
  }

  /** Start a process and return at once with a handle to it. */
  async execStart(argv, options = {}) {
    checkOptions("execStart", options, START_OPTIONS);
    if (!Array.isArray(argv)) {
      throw new TypeError('argv must be an array of strings, e.g. ["bash", "-lc", "make test"]');
    }
    const { cwd = "", env = {}, tty = false, idempotencyKey } = options;
    const d = await this._http.request("POST", this._path("/exec"), { body: { argv, cwd, env, tty }, idempotencyKey });
    return new Exec(this._http, d.exec_id);
  }

  /**
   * Run a command to completion. Pass `stdin` to send input and close it;
   * without it stdin stays open and a command that reads to end of input will
   * not finish.
   */
  async exec(argv, options = {}) {
    checkOptions("exec", options, [...START_OPTIONS, ...WAIT_OPTIONS, "stdin"]);
    const { cwd, env, tty, idempotencyKey, ...wait } = options;
    const process = await this.execStart(argv, { cwd, env, tty, idempotencyKey });
    return process._collect({ ...wait, timeoutMs: wait.timeoutMs ?? 120_000, killOnTimeout: wait.killOnTimeout ?? true });
  }

  /** Read a file, or `length` bytes of it from `offset`. */
  async read(path, options = {}) {
    checkOptions("read", options, ["offset", "length"]);
    return this._http.bytes("GET", this._path("/fs" + fsPath(path)
      + query({ offset: options.offset || undefined, length: options.length || undefined })),
    { timeoutMs: TRANSFER_TIMEOUT_MS });
  }

  async readText(path) { return (await this.read(path)).toString("utf8"); }

  /** Write a file, creating parent directories. */
  async write(path, data, append = false) {
    await this._http.request("PUT", this._path("/fs" + fsPath(path) + query({ append })), {
      rawBody: toBytes(data),
      // Overwriting twice gives the same file; appending twice does not, and
      // servers do not all deduplicate PUT.
      replaySafe: !append,
      timeoutMs: TRANSFER_TIMEOUT_MS,
    });
  }

  /**
   * List a directory completely, fetching as many pages as it takes. The
   * result is an array of entries with two extra properties: `total`, and
   * `truncated` when the server would not hand out the rest.
   */
  async list(path = "/") {
    const base = this._path("/fs" + fsPath(path, { directory: true }));
    const entries = [];
    const seen = new Set();
    for (let cursor, after; ;) {
      const d = await this._http.request("GET", base + query({ list: true, limit: PAGE_SIZE, cursor, after }));
      const page = d.entries ?? [];
      // A server without paging sends the first page again.
      const advanced = page.length === 0 || !seen.has(page[0].name);
      if (advanced) {
        for (const e of page) {
          entries.push(e);
          seen.add(e.name);
        }
      }
      const more = Boolean(d.truncated || d.next_cursor);
      if (!more || page.length === 0 || !advanced) {
        return Object.assign(entries, {
          truncated: more || !advanced,
          total: Math.max(entries.length, d.count ?? 0),
        });
      }
      cursor = d.next_cursor;
      after = page.at(-1).name;
    }
  }

  /** Delete a file or a directory tree. */
  async remove(path) { await this._http.request("DELETE", this._path("/fs" + fsPath(path))); }

  async exposePort(port, isPublic = false, { idempotencyKey } = {}) {
    return this._http.request("POST", this._path("/ports"), { body: { port, public: isPublic }, idempotencyKey });
  }

  async closePort(port) {
    if (!Number.isInteger(port)) throw new TypeError(`port must be an integer, got ${port}`);
    await this._http.request("DELETE", this._path(`/ports/${port}`));
  }

  async pause({ idempotencyKey } = {}) { return this._lifecycle("/pause", idempotencyKey); }
  async resume({ idempotencyKey } = {}) { return this._lifecycle("/resume", idempotencyKey); }

  async _lifecycle(action, idempotencyKey) {
    const d = await this._http.request("POST", this._path(action), { body: {}, idempotencyKey });
    if (d.state) this._update(d);
    return d;
  }

  async snapshot({ idempotencyKey } = {}) {
    return this._http.request("POST", this._path("/snapshots"), { body: {}, idempotencyKey });
  }

  /** Mint a token that is valid for this sandbox only. */
  async mintToken(scopes = ["exec", "fs", "ports"], ttlSecs = 86_400, { idempotencyKey } = {}) {
    const d = await this._http.request("POST", this._path("/tokens"), { body: { scopes, ttl_secs: ttlSecs }, idempotencyKey });
    return d.token;
  }

  /**
   * Revoke every token of this sandbox at once. It needs an API key. Tokens
   * minted afterwards work; those of exposed ports are not affected.
   */
  async revokeTokens({ idempotencyKey } = {}) {
    await this._http.request("DELETE", this._path("/tokens"), { idempotencyKey });
  }

  async destroy({ idempotencyKey } = {}) { await this._http.request("DELETE", this._path(), { idempotencyKey }); }
}

/** Rows from every page, up to `limit` rows in all. */
async function* pages(http, path, field, params, { limit = Infinity, pageSize = PAGE_SIZE, cursorParams = ["cursor"] } = {}) {
  let cursor = "";
  for (let remaining = limit; remaining > 0;) {
    const size = Math.min(pageSize, remaining);
    const cursors = Object.fromEntries(cursorParams.map((name) => [name, cursor]));
    const d = await http.request("GET", path + query({ ...params, limit: size, ...cursors }));
    const rows = (d[field] ?? []).slice(0, size);
    yield* rows;
    remaining -= rows.length;
    if (!d.next_cursor) return;
    if (d.next_cursor === cursor) throw new SandboxError(`GET ${path}: the server returned the same page twice`);
    cursor = d.next_cursor;
  }
}

async function collect(iterable) {
  const out = [];
  for await (const item of iterable) out.push(item);
  return out;
}

// Option name -> request field.
const CREATE_FIELDS = {
  templateName: "template_name", templateId: "template_id", externalUserId: "external_user_id", env: "env",
  memMib: "mem_mib", vcpus: "vcpus", ttlIdleSecs: "ttl_idle_secs", ttlAbsoluteSecs: "ttl_absolute_secs",
  isolation: "isolation", projectId: "project_id", region: "region",
};
const TEMPLATE_FIELDS = {
  image: "image", rootfsPath: "rootfs_path", kernelPath: "kernel_path", memMib: "mem_mib", vcpus: "vcpus",
  warmCmd: "warm_cmd", projectId: "project_id",
};

function toFields(options, fields) {
  return Object.fromEntries(Object.entries(fields)
    .filter(([name]) => options[name] !== undefined && options[name] !== "")
    .map(([name, field]) => [field, options[name]]));
}

class SandboxesAPI {
  constructor(http) { this._http = http; }

  /**
   * Create a sandbox and, unless wait is false, wait until it runs.
   *
   * `isolation` is a requirement: a sandbox that comes back with another tier
   * is destroyed and SandboxError thrown.
   */
  async create(options = {}) {
    checkOptions("sandboxes.create", options, [...Object.keys(CREATE_FIELDS), "wait", "waitTimeoutMs", "idempotencyKey"]);
    const d = await this._http.request("POST", "/v1/sandboxes",
      { body: toFields(options, CREATE_FIELDS), idempotencyKey: options.idempotencyKey });
    const sb = new Sandbox(this._http, d);
    if (options.isolation && sb.isolation !== options.isolation) {
      const cleanup = await sb.destroy().then(() => "it was destroyed",
        (err) => `destroying it failed (${err.message}), so remove it yourself`);
      throw new SandboxError(`asked for isolation "${options.isolation}" but sandbox ${sb.id} has ` +
        `"${sb.isolation || "none reported"}"; ${cleanup}`);
    }
    if (options.wait === false || sb._reached(["running"])) return sb;
    return sb.wait(["running"], options.waitTimeoutMs);
  }

  async get(id) { return new Sandbox(this._http, await this._http.request("GET", `/v1/sandboxes/${segment(id)}`)); }

  /** Iterate over all matching sandboxes, one page at a time. */
  async *iterate(options = {}) {
    checkOptions("sandboxes.iterate", options, ["externalUserId", "state", "projectId", "pageSize"]);
    const params = { external_user_id: options.externalUserId, state: options.state, project_id: options.projectId };
    for await (const s of pages(this._http, "/v1/sandboxes", "sandboxes", params, { pageSize: options.pageSize })) {
      yield new Sandbox(this._http, s);
    }
  }

  /** All matching sandboxes, however many pages that takes. */
  async list(options = {}) { return collect(this.iterate(options)); }
}

class TemplatesAPI {
  constructor(http) { this._http = http; }

  async list({ projectId } = {}) {
    return collect(pages(this._http, "/v1/templates", "templates", { project_id: projectId }));
  }

  /**
   * Register a template built on an image your operator published. rootfsPath
   * and kernelPath name files on the host; servers that manage images refuse
   * them with 403 host_path_forbidden.
   */
  async create(name, options = {}) {
    checkOptions("templates.create", options, [...Object.keys(TEMPLATE_FIELDS), "idempotencyKey"]);
    const body = { name, ...toFields({ memMib: 512, vcpus: 1, ...options }, TEMPLATE_FIELDS) };
    return this._http.request("POST", "/v1/templates", { body, idempotencyKey: options.idempotencyKey });
  }

  /** Refused with 409 template_in_use while a sandbox made from it is not destroyed. */
  async delete(id) { await this._http.request("DELETE", `/v1/templates/${segment(id)}`); }
}

class KeysAPI {
  constructor(http) { this._http = http; }

  async list() { return collect(pages(this._http, "/v1/keys", "keys", {})); }

  /** Create a project key. Its secret, `key`, cannot be read again. */
  async create(projectId, options = {}) {
    checkOptions("keys.create", options, ["label", "expiresAt", "idempotencyKey"]);
    const body = { project_id: projectId, label: options.label, expires_at: rfc3339(options.expiresAt) };
    return this._http.request("POST", "/v1/keys", { body, idempotencyKey: options.idempotencyKey });
  }

  async revoke(id) { await this._http.request("DELETE", `/v1/keys/${segment(id)}`); }
}

export class Substrate {
  constructor(baseUrl = "http://localhost:8080", apiKey = "", options = {}) {
    checkOptions("Substrate", options, ["timeoutMs", "maxRetries"]);
    this._http = new HTTP(baseUrl, apiKey, { ...options, userAgent: `substrate-typescript/${VERSION}` });
    this.sandboxes = new SandboxesAPI(this._http);
    this.templates = new TemplatesAPI(this._http);
    this.keys = new KeysAPI(this._http);
  }

  /** A client that can reach exactly one sandbox, using its token. */
  static forSandbox(baseUrl, token, options) { return new Substrate(baseUrl, token, options); }

  /** A handle to a known sandbox, without asking the server about it. */
  sandbox(id) { return new Sandbox(this._http, { id }); }

  /** A handle to an exec that was started earlier. */
  exec(id) { return new Exec(this._http, id); }

  /** Lifecycle events, at most `limit` of them (Infinity for all). */
  async events(sandboxId = "", limit = 100, options = {}) {
    checkOptions("events", options, ["type", "after"]);
    return collect(pages(this._http, "/v1/events", "events",
      { sandbox_id: sandboxId, type: options.type, after: millis(options.after) }, { limit }));
  }

  /** Usage per group. The server defaults to the last 30 days. */
  async usage(groupBy = "external_user_id", options = {}) {
    checkOptions("usage", options, ["from", "to", "projectId"]);
    const params = { group_by: groupBy, from: millis(options.from), to: millis(options.to), project_id: options.projectId };
    // /v1/usage took its cursor as "after" before cursors were unified.
    return collect(pages(this._http, "/v1/usage", "rows", params, { cursorParams: ["cursor", "after"] }));
  }

  /** Price your own usage. Strings must be RFC 3339. */
  async invoice(options = {}) {
    checkOptions("invoice", options, ["from", "to"]);
    return this._http.request("GET", "/v1/usage/invoice"
      + query({ from: rfc3339(options.from), to: rfc3339(options.to) }));
  }

  /** The plan your organisation is on now. */
  async plan() { return this._http.request("GET", "/v1/plan"); }

  /** Outbound traffic this calendar month (UTC) and its quota. */
  async egress() { return this._http.request("GET", "/v1/usage/egress"); }
}

const millis = (t) => (t instanceof Date ? t.getTime() : t);
const rfc3339 = (t) => (t instanceof Date ? t.toISOString() : t);

export default Substrate;

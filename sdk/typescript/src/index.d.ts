export declare const VERSION: string;

export type SandboxState = "creating" | "running" | "paused" | "archived" | "destroying" | "destroyed" | "error";
export type Isolation = "hv" | "kernel" | "process";
export type TokenScope = "exec" | "fs" | "ports";
export type ExecState = "running" | "exited" | "killed" | "failed" | "error";

/** The sandbox as the API returns it. */
export interface SandboxData {
  id: string;
  state: SandboxState;
  template_id?: string;
  external_user_id?: string;
  isolation?: Isolation;
  mem_mib?: number;
  vcpus?: number;
  ttl_idle_secs?: number;
  /** Destroyed this long after creation. Absent when there is no deadline. */
  ttl_absolute_secs?: number;
  created_at?: string;
  started_at?: string;
  error?: string;
  env?: Record<string, string>;
}

export interface ExecInfo {
  id: string;
  sandbox_id: string;
  argv: string[];
  state: ExecState;
  exit_code: number;
  created_at: string;
  finished_at?: string;
}

export interface Template {
  id: string;
  name: string;
  image?: string;
  mem_mib: number;
  vcpus: number;
  warm_cmd?: string;
  created_at: string;
}

export interface LifecycleEvent {
  id: string;
  ts: string;
  type: string;
  sandbox_id: string;
  data: unknown;
}

export interface UsageRow {
  group: string;
  running_seconds: number;
  cpu_seconds: number;
  mem_peak_kb: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface InvoiceLine {
  unit: string;
  quantity: number;
  unit_nano_cents: number;
  amount_nano_cents: number;
  amount_cents: number;
}

export interface Invoice {
  org_id: string;
  plan_id: string;
  currency: string;
  period_start: string;
  period_end: string;
  lines: InvoiceLine[];
  subtotal_cents: number;
  credit_cents: number;
  total_cents: number;
}

export interface Port {
  port: number;
  url: string;
  public: boolean;
  /** Absent for public ports. */
  token?: string;
}

export interface Snapshot {
  id: string;
  kind: string;
  lineage: string;
}

export interface DirEntry {
  name: string;
  size: number;
  dir: boolean;
}

/** Directory entries. `truncated` means the server would not hand out all `total`. */
export type Listing = DirEntry[] & { truncated: boolean; total: number };

export interface Idempotent {
  /** Reuse one key to make a call repeatable across processes. */
  idempotencyKey?: string;
}

export interface CreateOptions extends Idempotent {
  templateName?: string;
  templateId?: string;
  externalUserId?: string;
  env?: Record<string, string>;
  memMib?: number;
  vcpus?: number;
  ttlIdleSecs?: number;
  ttlAbsoluteSecs?: number;
  /** A requirement: another tier throws SandboxError. */
  isolation?: Isolation;
  /** Needed with an org key that has more than one project. */
  projectId?: string;
  region?: string;
  /** Default true. */
  wait?: boolean;
  /** Default 30000. */
  waitTimeoutMs?: number;
}

export interface TemplateOptions extends Idempotent {
  /** Name of an image your operator published. */
  image?: string;
  /** Host path; refused by servers that manage images. */
  rootfsPath?: string;
  /** Host path; refused by servers that manage images. */
  kernelPath?: string;
  memMib?: number;
  vcpus?: number;
  warmCmd?: string;
  projectId?: string;
}

export interface ListOptions {
  externalUserId?: string;
  state?: SandboxState;
  projectId?: string;
}

export interface ExecStartOptions extends Idempotent {
  cwd?: string;
  env?: Record<string, string>;
  tty?: boolean;
}

export interface ExecWaitOptions {
  /** Default 120000 for exec() and Infinity for wait(). */
  timeoutMs?: number;
  /** Receives text, never half a character. */
  onOutput?: (text: string) => void;
  onOutputBytes?: (chunk: Uint8Array) => void;
  /** Default true for exec() and false for wait(). */
  killOnTimeout?: boolean;
}

export interface ExecOptions extends ExecStartOptions, ExecWaitOptions {
  /** Sent, then closed. Without it stdin stays open. */
  stdin?: string | Uint8Array;
}

export declare class ExecResult {
  constructor(execId: string, exitCode: number, output: string | Uint8Array, state?: string);
  readonly execId: string;
  readonly exitCode: number;
  /** "exited", "killed" or "failed". */
  readonly state: string;
  /** Exactly what the command wrote, stdout and stderr together. */
  readonly outputBytes: Uint8Array;
  readonly output: string;
  readonly killed: boolean;
  readonly ok: boolean;
}

export declare class Exec {
  private constructor();
  readonly id: string;
  status(): Promise<ExecInfo>;
  stream(offset?: number): AsyncGenerator<Uint8Array, void, void>;
  wait(options?: ExecWaitOptions): Promise<ExecResult>;
  kill(): Promise<void>;
  writeStdin(data: string | Uint8Array, options?: { close?: boolean }): Promise<void>;
  closeStdin(): Promise<void>;
}

export declare class Sandbox {
  private constructor();
  readonly id: string;
  readonly data: SandboxData;
  readonly state: SandboxState | "";
  readonly templateId: string;
  readonly externalUserId: string;
  readonly isolation: Isolation | "";
  readonly memMib: number;
  readonly vcpus: number;
  readonly createdAt: string;
  readonly error: string;
  reload(): Promise<SandboxData>;
  wait(states?: SandboxState | SandboxState[], timeoutMs?: number, pollMs?: number): Promise<this>;
  execStart(argv: string[], options?: ExecStartOptions): Promise<Exec>;
  exec(argv: string[], options?: ExecOptions): Promise<ExecResult>;
  read(path: string, options?: { offset?: number; length?: number }): Promise<Uint8Array>;
  readText(path: string): Promise<string>;
  write(path: string, data: string | Uint8Array, append?: boolean): Promise<void>;
  list(path?: string): Promise<Listing>;
  remove(path: string): Promise<void>;
  exposePort(port: number, isPublic?: boolean, options?: Idempotent): Promise<Port>;
  closePort(port: number): Promise<void>;
  pause(options?: Idempotent): Promise<SandboxData>;
  resume(options?: Idempotent): Promise<SandboxData>;
  snapshot(options?: Idempotent): Promise<Snapshot>;
  mintToken(scopes?: TokenScope[], ttlSecs?: number, options?: Idempotent): Promise<string>;
  revokeTokens(options?: Idempotent): Promise<void>;
  destroy(options?: Idempotent): Promise<void>;
}

export interface SandboxesAPI {
  create(options?: CreateOptions): Promise<Sandbox>;
  get(id: string): Promise<Sandbox>;
  iterate(options?: ListOptions & { pageSize?: number }): AsyncGenerator<Sandbox, void, void>;
  list(options?: ListOptions): Promise<Sandbox[]>;
}

export interface TemplatesAPI {
  create(name: string, options?: TemplateOptions): Promise<Template>;
  list(options?: { projectId?: string }): Promise<Template[]>;
  /** Refused with 409 template_in_use while a sandbox made from it is not destroyed. */
  delete(id: string): Promise<void>;
}

export interface APIKey {
  id: string;
  org_id: string;
  project_id?: string;
  kind: "org" | "project";
  label?: string;
  created_at: string;
  expires_at?: string;
  last_used_at?: string;
  revoked_at?: string;
}

export interface KeysAPI {
  list(): Promise<APIKey[]>;
  /** `key` is the secret. It cannot be read again. */
  create(projectId: string, options?: Idempotent & { label?: string; expiresAt?: Date | string }): Promise<APIKey & { key: string }>;
  revoke(id: string): Promise<void>;
}

export interface Plan {
  id: string;
  version: number;
  name: string;
  currency: string;
  prices: { unit: string; nano_cents: number }[];
  /** Absent with a project key, like minimum_cents. */
  included_cents?: number;
  minimum_cents?: number;
}

export interface Egress {
  period: string;
  status: "ok" | "warning" | "exceeded";
  /** Absent with a project key, like quota_bytes. */
  tx_bytes?: number;
  /** -1 means unlimited. */
  quota_bytes?: number;
}

export interface ClientOptions {
  /** Per attempt, body included. Default 60000. File transfers get longer. */
  timeoutMs?: number;
  /** Retries after connection errors, 429 and 502-504. Default 2. */
  maxRetries?: number;
}

export declare class Substrate {
  constructor(baseUrl?: string, apiKey?: string, options?: ClientOptions);
  static forSandbox(baseUrl: string, token: string, options?: ClientOptions): Substrate;
  readonly sandboxes: SandboxesAPI;
  readonly templates: TemplatesAPI;
  readonly keys: KeysAPI;
  sandbox(id: string): Sandbox;
  exec(id: string): Exec;
  events(sandboxId?: string, limit?: number, options?: { type?: string; after?: Date | number }): Promise<LifecycleEvent[]>;
  usage(
    groupBy?: "external_user_id" | "project_id" | "sandbox_id",
    options?: { from?: Date | number; to?: Date | number; projectId?: string },
  ): Promise<UsageRow[]>;
  invoice(options?: { from?: Date | string; to?: Date | string }): Promise<Invoice>;
  plan(): Promise<Plan>;
  egress(): Promise<Egress>;
}

export default Substrate;

export declare class SubstrateError extends Error {
  /** Set when the failure happened while following an exec. */
  execId: string;
}
export declare class APIError extends SubstrateError {
  constructor(status: number, code: string, serverMessage: string, fix?: string,
    options?: { requestId?: string; retryAfterMs?: number });
  readonly status: number;
  readonly code: string;
  /** The server's message alone; `message` also has the status, code and fix. */
  readonly serverMessage: string;
  readonly fix: string;
  readonly requestId: string;
  readonly retryAfterMs?: number;
}
export declare class AuthenticationError extends APIError {}
export declare class PermissionDeniedError extends APIError {}
export declare class NotFoundError extends APIError {}
export declare class ConflictError extends APIError {}
export declare class QuotaExceededError extends APIError {}
export declare class RateLimitError extends APIError {}
export declare class SubstrateConnectionError extends SubstrateError {}
export declare class SubstrateTimeoutError extends SubstrateError {}
export declare class StreamProtocolError extends SubstrateError {}
export declare class SandboxError extends SubstrateError {}
export declare class SandboxStartError extends SandboxError {
  private constructor();
  readonly sandbox: Sandbox;
  readonly state: SandboxState;
  readonly serverError: string;
}
export declare class WaitTimeoutError extends SandboxError {}
export declare class ExecTimeoutError extends SandboxError {
  private constructor();
  readonly outputBytes: Uint8Array;
  readonly output: string;
  readonly offset: number;
  readonly killed: boolean;
}

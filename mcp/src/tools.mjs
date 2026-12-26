// The tools: what the model sees, and the API calls behind each one.
//
// Answers are short plain text. Every limit is in bytes, because that is what
// the API's offsets count, and every cut says how to get the rest.

import { z } from "zod";
import { APIError, HTTP, fsPath, segment, sleep } from "./http.mjs";
import { DeadlineExceeded, ExecStream } from "./sse.mjs";

const DEFAULT_LIMIT = 4096;
const MAX_LIMIT = 65536;
const LIST_LIMIT = 200;
// How long a tool call may follow a command before it hands back an exec_id.
const EXEC_WAIT_MS = 10_000;
// Reading recorded output does not wait for more. This bounds servers that
// ignore follow=false and keep the stream open.
const STATUS_WAIT_MS = 5_000;
const CREATE_WAIT_MS = 30_000;
const TRANSFER_TIMEOUT_MS = 120_000;

const sandboxId = z.string().min(1).describe("From sandbox_create");
const execId = z.string().min(1).describe("From sandbox_exec");
const path = z.string().startsWith("/", "must be an absolute path").describe("Absolute path inside the sandbox");
const offset = z.number().int().min(0).default(0);
const limit = z.number().int().min(1).max(MAX_LIMIT).default(DEFAULT_LIMIT).describe("Most bytes to return");

// `scope` is the token scope the API asks for. The order is fixed: a stable
// tool list keeps the client's prompt cache valid.
export const TOOLS = [
  {
    name: "sandbox_create",
    scope: "create",
    description:
      "Create a sandbox from a template and wait until it runs. Returns sandbox_id. Needs an API key; " +
      "a sandbox token cannot create. Repeating a call with the same request_id returns the same sandbox.",
    input: {
      template_name: z.string().min(1).describe("Template to boot"),
      external_user_id: z.string().optional().describe("Your end-user identifier"),
      env: z.record(z.string(), z.string()).optional(),
      isolation: z.enum(["hv", "kernel", "process"]).optional().describe("Required isolation tier; fails if unavailable"),
      request_id: z.string().min(1).max(200).optional().describe("Makes retries of this call safe"),
    },
    run: create,
  },
  {
    name: "sandbox_exec",
    scope: "exec",
    description:
      "Run a command in a sandbox. Returns within about 10s with its output and exit_code, or with state running " +
      "while it goes on: then poll sandbox_exec_status with the returned exec_id and next_offset. mode 'concise' " +
      "returns the last 4KB, 'full' the first 64KB. Commands run without a shell; use [\"sh\",\"-c\",\"...\"] for one.",
    input: {
      sandbox_id: sandboxId,
      argv: z.array(z.string()).min(1),
      cwd: z.string().optional(),
      env: z.record(z.string(), z.string()).optional(),
      stdin: z.string().optional().describe("Sent to the command and closed. Without it stdin stays open"),
      mode: z.enum(["concise", "full"]).default("concise"),
      request_id: z.string().min(1).max(200).optional().describe("Makes retries of this call safe"),
    },
    run: exec,
  },
  {
    name: "sandbox_exec_status",
    scope: "exec",
    description:
      "State, exit_code once finished, and output from a byte offset. Pass the last next_offset to get only what is new.",
    input: { sandbox_id: sandboxId, exec_id: execId, offset, limit },
    run: execStatus,
  },
  {
    name: "sandbox_exec_stdin",
    scope: "exec",
    description: "Write text to a running command's stdin. close: true then signals end of input.",
    input: { sandbox_id: sandboxId, exec_id: execId, data: z.string().default(""), close: z.boolean().default(false) },
    run: execStdin,
  },
  {
    name: "sandbox_exec_kill",
    scope: "exec",
    description: "Terminate a running exec by exec_id.",
    input: { sandbox_id: sandboxId, exec_id: execId },
    run: execKill,
  },
  {
    name: "sandbox_fs_read",
    scope: "fs",
    description:
      "Read a text file, or with list: true a directory (one line each: type, size, name). Long answers are cut; " +
      "continue a file with offset, a listing with cursor.",
    input: {
      sandbox_id: sandboxId,
      path,
      list: z.boolean().default(false),
      offset,
      limit,
      cursor: z.string().optional().describe("Listings only: next_cursor of the previous answer"),
    },
    run: fsRead,
  },
  {
    name: "sandbox_fs_write",
    scope: "fs",
    description: "Write/append a file, creating parents.",
    input: { sandbox_id: sandboxId, path, content: z.string(), append: z.boolean().default(false) },
    run: fsWrite,
  },
  {
    name: "sandbox_port_expose",
    scope: "ports",
    description: "Expose a port; returns the preview URL and its access token.",
    input: { sandbox_id: sandboxId, port: z.number().int().min(1).max(65535) },
    run: portExpose,
  },
  {
    name: "sandbox_port_close",
    scope: "ports",
    description: "Withdraw a preview URL.",
    input: { sandbox_id: sandboxId, port: z.number().int().min(1).max(65535) },
    run: portClose,
  },
  {
    name: "sandbox_pause",
    scope: "lifecycle",
    description:
      "Suspend the sandbox to storage. Resume is implicit on most other calls. Needs an API key; not every isolation tier can pause.",
    input: { sandbox_id: sandboxId },
    run: (api, args) => lifecycle(api, args, "pause", "paused"),
  },
  {
    name: "sandbox_resume",
    scope: "lifecycle",
    description: "Resume a paused sandbox (rarely needed; other calls resume implicitly). Needs an API key.",
    input: { sandbox_id: sandboxId },
    run: (api, args) => lifecycle(api, args, "resume", "resumed"),
  },
  {
    name: "sandbox_destroy",
    scope: "destroy",
    description:
      "Destroy the sandbox and its state. Requires the sandbox_id twice (confirm param), as mistake-proofing for loops. Needs an API key.",
    input: { sandbox_id: sandboxId, confirm: z.string().describe("Repeat sandbox_id exactly") },
    run: destroy,
  },
].map((tool) => ({ ...tool, schema: z.strictObject(tool.input) }));

/** Tool definitions as the protocol lists them. */
export function describeTools(token) {
  const scopes = tokenScopes(token);
  return TOOLS
    .filter((tool) => !scopes || scopes.includes("*") || scopes.includes(tool.scope))
    .map(({ name, description, schema }) => {
      const { $schema, ...inputSchema } = z.toJSONSchema(schema, { io: "input" });
      return { name, description, inputSchema };
    });
}

/**
 * Scopes of a sandbox token, or undefined for an API key or anything else. The
 * signature is not checked, so this may only decide what to show: the API
 * decides what is allowed.
 */
function tokenScopes(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const { scp } = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return Array.isArray(scp) ? scp : undefined;
  } catch {
    return undefined;
  }
}

/** Validate the arguments and run a tool. Resolves with the answer's text. */
export async function callTool(api, name, args, options = {}) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`unknown tool ${name}`);
  const parsed = tool.schema.safeParse(args ?? {});
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => (i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message));
    throw new Error(`invalid arguments for ${name}: ${issues.join("; ")}`);
  }
  return tool.run(api, parsed.data, options);
}

const sandboxPath = (id, suffix = "") => `/v1/sandboxes/${segment(id)}${suffix}`;
const execPath = (id, suffix = "") => `/v1/execs/${segment(id)}${suffix}`;

// ---- sandboxes ----

async function create(api, args, { createWaitMs = CREATE_WAIT_MS }) {
  const { request_id: idempotencyKey, ...body } = args;
  let sb = await api.request("POST", "/v1/sandboxes", { body, idempotencyKey });
  if (args.isolation && sb.isolation !== args.isolation) {
    const cleanup = await api.request("DELETE", sandboxPath(sb.id))
      .then(() => "it was destroyed", (err) => `destroying it failed: ${err.message}`);
    throw new Error(`asked for isolation ${args.isolation} but ${sb.id} has ${sb.isolation || "none reported"}; ${cleanup}`);
  }
  const deadline = Date.now() + createWaitMs;
  while (sb.state === "creating" && Date.now() < deadline) {
    await sleep(200);
    sb = await api.request("GET", sandboxPath(sb.id));
  }
  if (["error", "destroying", "destroyed"].includes(sb.state)) {
    throw new Error(`sandbox ${sb.id} is ${sb.state}: ${sb.error || "no reason given by the server"}`);
  }
  const note = sb.state === "running" ? "" : "\n(still starting; commands fail with not_running until it runs)";
  return `sandbox_id: ${sb.id}\nstate: ${sb.state}${note}`;
}

async function lifecycle(api, { sandbox_id: id }, action, done) {
  await api.request("POST", sandboxPath(id, `/${action}`), { body: {} });
  return done;
}

async function destroy(api, { sandbox_id: id, confirm }) {
  if (confirm !== id) {
    throw new Error(`confirm must equal sandbox_id ("${id}"); pass confirm="${id}" to really destroy`);
  }
  await api.request("DELETE", sandboxPath(id));
  return "destroyed";
}

// ---- exec ----

async function exec(api, args, { execWaitMs = EXEC_WAIT_MS }) {
  const deadline = Date.now() + execWaitMs;
  const { exec_id: id } = await api.request("POST", sandboxPath(args.sandbox_id, "/exec"),
    { body: { argv: args.argv, cwd: args.cwd, env: args.env }, idempotencyKey: args.request_id });
  try {
    if (args.stdin !== undefined) await sendStdin(api, id, args.stdin, true);
    const stream = new ExecStream(api, id, { deadline });
    const concise = args.mode === "concise";
    const got = concise ? await readTail(stream, DEFAULT_LIMIT) : await readHead(stream, 0, MAX_LIMIT);
    const notes = [];
    if (concise && got.start > 0) {
      notes.push(`last ${got.bytes.length} of ${got.next} bytes; the start is at sandbox_exec_status offset=0`);
    }
    return await describe(api, id, stream, got, notes);
  } catch (err) {
    // The command may be running. Without its id the model cannot poll or
    // kill it, and would start another.
    err.message += ` (exec_id: ${id}, which may still be running)`;
    throw err;
  }
}

async function execStatus(api, args, { statusWaitMs = STATUS_WAIT_MS }) {
  await checkExec(api, args);
  const stream = new ExecStream(api, args.exec_id,
    { offset: args.offset, follow: false, deadline: Date.now() + statusWaitMs });
  return describe(api, args.exec_id, stream, await readHead(stream, args.offset, args.limit));
}

async function describe(api, id, stream, got, notes = []) {
  let { exit } = stream;
  if (!exit || exit.exitCode === undefined) {
    const status = await api.request("GET", execPath(id));
    exit = { state: status.state, exitCode: status.exit_code };
  }
  const lines = [`exec_id: ${id}`, `state: ${exit.state || "exited"}`];
  // While it runs the API reports exit_code 0, which reads as success.
  if (exit.state !== "running") lines.push(`exit_code: ${exit.exitCode}`);
  lines.push(`next_offset: ${got.next}`);
  if (got.cut) notes.push(`more output: call sandbox_exec_status with offset=${got.next}`);
  if (got.bytes.length > 0) lines.push("output:", got.bytes.toString("utf8"));
  return lines.concat(notes.map((n) => `(${n})`)).join("\n");
}

/** Read up to `limit` bytes. `next` is the offset to go on from. */
async function readHead(stream, start, limit) {
  const chunks = [];
  let size = 0;
  await untilDeadline(async () => {
    for await (const chunk of stream) {
      chunks.push(chunk);
      size += chunk.length;
      if (size > limit) return;
    }
  });
  const all = Buffer.concat(chunks);
  const cut = size > limit;
  // More will follow, so leave half a character for the next read.
  const bytes = cut || !stream.exit ? wholeCharacters(all.subarray(0, limit)) : all;
  return { bytes, start, next: start + bytes.length, cut };
}

/** Read everything and keep the last `limit` bytes. */
async function readTail(stream, limit) {
  let tail = Buffer.alloc(0);
  let end = 0;
  await untilDeadline(async () => {
    for await (const chunk of stream) {
      end += chunk.length;
      tail = Buffer.concat([tail, chunk]).subarray(-limit);
    }
  });
  if (end > tail.length) {
    let i = 0;
    while (i < 3 && (tail[i] & 0xc0) === 0x80) i++; // not the middle of a character
    tail = tail.subarray(i);
  }
  const start = end - tail.length;
  const bytes = stream.exit ? tail : wholeCharacters(tail);
  return { bytes, start, next: start + bytes.length, cut: false };
}

async function untilDeadline(read) {
  try {
    await read();
  } catch (err) {
    if (!(err instanceof DeadlineExceeded)) throw err;
  }
}

/** Drop an unfinished UTF-8 character at the end, if there is one. */
function wholeCharacters(buf) {
  for (let back = 1; back <= Math.min(3, buf.length - 1); back++) {
    const byte = buf[buf.length - back];
    if ((byte & 0xc0) === 0x80) continue;
    const length = byte >= 0xf0 ? 4 : byte >= 0xe0 ? 3 : byte >= 0xc0 ? 2 : 1;
    return length > back ? buf.subarray(0, -back) : buf;
  }
  return buf;
}

/** A mistaken sandbox_id must not pass unnoticed when the exec_id is valid. */
async function checkExec(api, { sandbox_id: sandbox, exec_id: id }) {
  const status = await api.request("GET", execPath(id));
  if (status.sandbox_id && status.sandbox_id !== sandbox) {
    throw new Error(`exec ${id} belongs to another sandbox, not ${sandbox}`);
  }
}

const isFinished = (err) => err instanceof APIError && ["exec_finished", "stdin_closed"].includes(err.code);

async function sendStdin(api, id, text, close) {
  // The server reads at most 1 MiB per request.
  const data = Buffer.from(text);
  let start = 0;
  try {
    do {
      const end = Math.min(start + (1 << 20), data.length);
      await api.request("POST", execPath(id, "/stdin") + (close && end === data.length ? "?close=1" : ""),
        { rawBody: data.subarray(start, end) });
      start = end;
    } while (start < data.length);
  } catch (err) {
    // A command may end without reading its input; its output says the rest.
    if (!(close && isFinished(err))) throw err;
  }
}

async function execStdin(api, args) {
  if (args.data === "" && !args.close) throw new Error("nothing to do: pass data, close: true, or both");
  await checkExec(api, args);
  await sendStdin(api, args.exec_id, args.data, args.close);
  return `wrote ${Buffer.byteLength(args.data)} bytes${args.close ? " and closed stdin" : ""}`;
}

async function execKill(api, args) {
  await checkExec(api, args);
  try {
    await api.request("DELETE", execPath(args.exec_id));
  } catch (err) {
    if (isFinished(err)) return "already finished";
    throw err;
  }
  return "killed";
}

// ---- files ----

async function fsRead(api, args) {
  if (args.list) return fsList(api, args);
  // One byte more than wanted tells whether there is more.
  const got = await api.bytes("GET",
    sandboxPath(args.sandbox_id, `/fs${fsPath(args.path)}?offset=${args.offset}&length=${args.limit + 1}`),
    { timeoutMs: TRANSFER_TIMEOUT_MS });
  const cut = got.length > args.limit;
  const bytes = cut ? wholeCharacters(got.subarray(0, args.limit)) : got;
  const text = bytes.toString("utf8");
  const notes = [];
  if (!Buffer.from(text).equals(bytes)) notes.push("not valid UTF-8; the text above is approximate");
  if (cut) notes.push(`truncated; continue with offset=${args.offset + bytes.length}`);
  return [text, ...notes.map((n) => `(${n})`)].join("\n");
}

async function fsList(api, args) {
  const query = new URLSearchParams({ list: "true", limit: String(LIST_LIMIT) });
  if (args.cursor) query.set("after", args.cursor);
  const d = await api.request("GET", sandboxPath(args.sandbox_id, `/fs${fsPath(args.path, { directory: true })}?${query}`));
  const entries = d.entries ?? [];
  if (args.cursor && entries.some((e) => e.name === args.cursor)) {
    throw new Error("this server cannot continue a listing; use sandbox_exec with find or ls instead");
  }
  const lines = entries.map((e) => `${e.dir ? "d" : "-"} ${String(e.size).padStart(9)} ${e.name}`);
  if (d.truncated && entries.length > 0) {
    lines.push(`(truncated; ${d.count} entries in all)`, `next_cursor: ${entries.at(-1).name}`);
  }
  return lines.join("\n") || "(empty)";
}

async function fsWrite(api, args) {
  const rawBody = Buffer.from(args.content);
  await api.request("PUT", sandboxPath(args.sandbox_id, `/fs${fsPath(args.path)}${args.append ? "?append=true" : ""}`),
    // Appending twice is not the same as once, and servers do not all
    // deduplicate PUT.
    { rawBody, replaySafe: !args.append, timeoutMs: TRANSFER_TIMEOUT_MS });
  return `wrote ${rawBody.length} bytes to ${args.path}`;
}

// ---- ports ----

async function portExpose(api, { sandbox_id: id, port }) {
  const d = await api.request("POST", sandboxPath(id, "/ports"), { body: { port } });
  return `url: ${d.url}\ntoken: ${d.token || "(public)"}`;
}

async function portClose(api, { sandbox_id: id, port }) {
  await api.request("DELETE", sandboxPath(id, `/ports/${port}`));
  return "closed";
}

/** An API client for one bearer token. */
export function apiClient(token, version) {
  return new HTTP(process.env.SUBSTRATE_URL || "http://localhost:8080", token, {
    timeoutMs: positive("SUBSTRATE_TIMEOUT_MS", 30_000),
    userAgent: `substrate-mcp/${version}`,
  });
}

function positive(name, fallback) {
  const raw = process.env[name];
  if (!raw) return fallback;
  const value = Number(raw);
  if (!(value > 0 && Number.isFinite(value))) throw new Error(`${name} must be a positive number, got ${raw}`);
  return value;
}

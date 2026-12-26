import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { FakeExec, FakeSubstrate } from "../../sdk/typescript/test/fake.mjs";
import { VERSION, createServer, startHTTP, stopHTTP } from "../src/index.mjs";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const CLI = here("../src/cli.mjs");
const ALL_TOOLS = [
  "sandbox_create", "sandbox_exec", "sandbox_exec_status", "sandbox_exec_stdin", "sandbox_exec_kill",
  "sandbox_fs_read", "sandbox_fs_write", "sandbox_port_expose", "sandbox_port_close",
  "sandbox_pause", "sandbox_resume", "sandbox_destroy",
];

let api;
let cleanup = [];
beforeEach(async () => {
  api = await new FakeSubstrate().start();
  process.env.SUBSTRATE_URL = api.url;
});
afterEach(async () => {
  for (const undo of cleanup.reverse()) await undo();
  cleanup = [];
  await api.close();
});

async function connect(transport) {
  const client = new Client({ name: "test", version: "1.0.0" });
  await client.connect(transport);
  cleanup.push(() => client.close());
  return client;
}

/** A client wired to a server in this process, and a sandbox to work in. */
async function session({ token = "sk_test", ...options } = {}) {
  const [near, far] = InMemoryTransport.createLinkedPair();
  await createServer(token, options).connect(far);
  const client = await connect(near);
  const call = async (name, args) => {
    const r = await client.callTool({ name, arguments: args });
    return { text: r.content[0].text, isError: r.isError ?? false };
  };
  const ok = async (name, args) => {
    const r = await call(name, args);
    assert.equal(r.isError, false, r.text);
    return r.text;
  };
  const fail = async (name, args) => {
    const r = await call(name, args);
    assert.equal(r.isError, true, `${name} should fail, got: ${r.text}`);
    return r.text;
  };
  return { client, ok, fail };
}

async function withSandbox(options) {
  const s = await session(options);
  await s.ok("sandbox_create", { template_name: "demo" });
  return s;
}

const field = (text, name) => new RegExp(`^${name}: (.*)$`, "m").exec(text)?.[1];
const sandbox_id = "sb_1";

const sandboxToken = (scp) =>
  ["{}", JSON.stringify({ scp }), "sig"].map((s) => Buffer.from(s).toString("base64url")).join(".");

describe("tools", () => {
  it("are listed in a fixed order with closed schemas", async () => {
    const { client } = await session();
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name), ALL_TOOLS);
    assert.deepEqual((await client.listTools()).tools, tools);
    for (const { name, description, inputSchema } of tools) {
      assert.ok(description, name);
      assert.equal(inputSchema.type, "object", name);
      assert.equal(inputSchema.additionalProperties, false, name);
    }
    const exec = tools.find((t) => t.name === "sandbox_exec").inputSchema;
    assert.deepEqual(exec.required, ["sandbox_id", "argv"], "fields with a default are optional");
  });

  it("a sandbox token sees only what its scopes allow", async () => {
    const { client } = await session({ token: sandboxToken(["exec", "ports"]) });
    assert.deepEqual((await client.listTools()).tools.map((t) => t.name), [
      "sandbox_exec", "sandbox_exec_status", "sandbox_exec_stdin", "sandbox_exec_kill",
      "sandbox_port_expose", "sandbox_port_close",
    ]);
  });

  it("invalid arguments never reach the API", async () => {
    const { fail } = await session();
    assert.match(await fail("sandbox_exec", { sandbox_id, argv: "ls" }), /invalid arguments for sandbox_exec: argv/);
    assert.match(await fail("sandbox_exec", { sandbox_id, argv: [] }), /argv/);
    assert.match(await fail("sandbox_exec", { argv: ["ls"] }), /sandbox_id/);
    assert.match(await fail("sandbox_exec", { sandbox_id, argv: ["ls"], timeout: 5 }), /timeout/);
    assert.match(await fail("sandbox_port_expose", { sandbox_id, port: 70000 }), /port/);
    assert.match(await fail("sandbox_fs_read", { sandbox_id, path: "etc/passwd" }), /absolute/);
    assert.match(await fail("sandbox_fs_write", { sandbox_id, path: "/..", content: "" }), /segments/);
    assert.match(await fail("sandbox_pause", { sandbox_id: ".." }), /invalid id/);
    assert.match(await fail("no_such_tool", {}), /unknown tool/);
    assert.deepEqual(api.requests, []);
  });

  it("API errors carry the server's message", async () => {
    const { fail } = await session();
    assert.match(await fail("sandbox_exec", { sandbox_id: "sb_9", argv: ["ls"] }), /no POST \/v1\/sandboxes\/sb_9\/exec/);
  });
});

describe("sandboxes", () => {
  it("create waits until the sandbox runs", async () => {
    api.newState = "creating";
    const { ok } = await session();
    setTimeout(() => { api.sandboxes.get("sb_1").state = "running"; }, 100);
    const text = await ok("sandbox_create", { template_name: "demo", env: { A: "1" }, external_user_id: "u1" });
    assert.equal(field(text, "sandbox_id"), "sb_1");
    assert.equal(field(text, "state"), "running");
    assert.deepEqual(JSON.parse(api.calls("POST", "/v1/sandboxes")[0].body),
      { template_name: "demo", env: { A: "1" }, external_user_id: "u1" });
  });

  it("create says so when the sandbox is still starting", async () => {
    api.newState = "creating";
    const { ok } = await session({ createWaitMs: 50 });
    const text = await ok("sandbox_create", { template_name: "demo" });
    assert.equal(field(text, "state"), "creating");
    assert.match(text, /still starting/);
  });

  it("create reports why a sandbox failed", async () => {
    Object.assign(api, { newState: "error", newError: "no capacity" });
    const { fail } = await session();
    assert.match(await fail("sandbox_create", { template_name: "demo" }), /sb_1 is error: no capacity/);
  });

  it("create refuses a weaker isolation tier and cleans up", async () => {
    const { fail } = await session();
    assert.match(await fail("sandbox_create", { template_name: "demo", isolation: "hv" }), /has process; it was destroyed/);
    assert.equal(api.sandboxes.get("sb_1").state, "destroyed");
  });

  it("request_id makes a repeated create return the same sandbox", async () => {
    const { ok } = await session();
    const args = { template_name: "demo", request_id: "job-1" };
    assert.equal(await ok("sandbox_create", args), await ok("sandbox_create", args));
    assert.equal(api.sandboxes.size, 1);
    await ok("sandbox_create", { template_name: "demo" });
    await ok("sandbox_create", { template_name: "demo" });
    assert.equal(api.sandboxes.size, 3, "calls without a request_id are independent");
  });

  it("pause, resume and destroy", async () => {
    const { ok, fail } = await withSandbox();
    assert.equal(await ok("sandbox_pause", { sandbox_id }), "paused");
    assert.equal(await ok("sandbox_resume", { sandbox_id }), "resumed");
    assert.match(await fail("sandbox_destroy", { sandbox_id, confirm: "WRONG" }), /confirm must equal/);
    assert.equal(api.sandboxes.get(sandbox_id).state, "running");
    assert.equal(await ok("sandbox_destroy", { sandbox_id, confirm: sandbox_id }), "destroyed");
    assert.equal(api.sandboxes.get(sandbox_id).state, "destroyed");
  });
});

describe("exec", () => {
  it("returns output and a non-zero exit code, not protocol events", async () => {
    api.execFactory = () => new FakeExec("C:\\new\nran ok\n", { exitCode: 3 });
    const { ok } = await withSandbox();
    const text = await ok("sandbox_exec", { sandbox_id, argv: ["x"] });
    assert.equal(text, "exec_id: ex_1\nstate: exited\nexit_code: 3\nnext_offset: 14\noutput:\nC:\\new\nran ok\n");
  });

  it("a long command returns a handle that can be polled to the end", async () => {
    const ex = new FakeExec("started\n", { finishAfterMs: 1e9 });
    api.execFactory = () => ex;
    const { ok } = await withSandbox({ execWaitMs: 150 });
    const first = await ok("sandbox_exec", { sandbox_id, argv: ["sleep"] });
    assert.equal(field(first, "state"), "running");
    assert.equal(field(first, "exit_code"), undefined, "a running command has no exit code");
    assert.match(first, /started/);
    const exec_id = field(first, "exec_id");

    ex.log = Buffer.concat([ex.log, Buffer.from("more\n")]);
    const second = await ok("sandbox_exec_status", { sandbox_id, exec_id, offset: Number(field(first, "next_offset")) });
    assert.equal(field(second, "state"), "running");
    assert.ok(second.endsWith("output:\nmore\n"), second);

    ex.done = true;
    const last = await ok("sandbox_exec_status", { sandbox_id, exec_id, offset: Number(field(second, "next_offset")) });
    assert.equal(last, `exec_id: ${exec_id}\nstate: exited\nexit_code: 0\nnext_offset: 13`);
  });

  it("concise keeps the end, full keeps the start and says how to go on", async () => {
    const log = Array.from({ length: 20000 }, (_, i) => `line ${i}\n`).join("");
    api.execFactory = () => new FakeExec(log);
    const { ok } = await withSandbox();
    const concise = await ok("sandbox_exec", { sandbox_id, argv: ["x"] });
    assert.match(concise, /line 19999\n/);
    assert.match(concise, new RegExp(`last 4096 of ${log.length} bytes`));
    assert.ok(concise.length < 4500);

    const full = await ok("sandbox_exec", { sandbox_id, argv: ["x"], mode: "full" });
    assert.ok(full.includes(`output:\n${log.slice(0, 65536)}\n`));
    assert.match(full, /offset=65536/);
  });

  it("polling with a limit returns every byte once, never half a character", async () => {
    const log = "aé€😀".repeat(50);
    api.execFactory = () => new FakeExec(log, { chunk: 7 });
    const { ok } = await withSandbox();
    await ok("sandbox_exec", { sandbox_id, argv: ["x"] });
    let offset = 0;
    let seen = "";
    for (let i = 0; i < 200 && offset < Buffer.byteLength(log); i++) {
      const text = await ok("sandbox_exec_status", { sandbox_id, exec_id: "ex_1", offset, limit: 9 });
      seen += text.split("output:\n")[1].replace(/\n\(more output.*$/s, "");
      offset = Number(field(text, "next_offset"));
    }
    assert.equal(seen, log);
  });

  it("stdin is sent and closed", async () => {
    api.execFactory = () => new FakeExec("", { wantsStdin: true });
    const { ok } = await withSandbox();
    assert.match(await ok("sandbox_exec", { sandbox_id, argv: ["wc", "-c"], stdin: "hello" }), /exit_code: 0[^]*output:\n5\n/);
  });

  it("stdin can be written to a running command", async () => {
    api.execFactory = () => new FakeExec("", { wantsStdin: true });
    const { ok, fail } = await withSandbox({ execWaitMs: 50 });
    const exec_id = field(await ok("sandbox_exec", { sandbox_id, argv: ["cat"] }), "exec_id");
    assert.equal(await ok("sandbox_exec_stdin", { sandbox_id, exec_id, data: "hé" }), "wrote 3 bytes");
    assert.match(await fail("sandbox_exec_stdin", { sandbox_id, exec_id }), /nothing to do/);
    await ok("sandbox_exec_stdin", { sandbox_id, exec_id, close: true });
    assert.match(await ok("sandbox_exec_status", { sandbox_id, exec_id }), /output:\n3\n/);
    assert.match(await fail("sandbox_exec_stdin", { sandbox_id, exec_id, data: "x" }), /finished/);
  });

  it("kill", async () => {
    api.execFactory = () => new FakeExec("", { finishAfterMs: 1e9 });
    const { ok } = await withSandbox({ execWaitMs: 50 });
    const exec_id = field(await ok("sandbox_exec", { sandbox_id, argv: ["sleep"] }), "exec_id");
    assert.equal(await ok("sandbox_exec_kill", { sandbox_id, exec_id }), "killed");
    assert.match(await ok("sandbox_exec_status", { sandbox_id, exec_id }), /state: killed\nexit_code: 137/);
    assert.equal(await ok("sandbox_exec_kill", { sandbox_id, exec_id }), "already finished");
  });

  it("an exec of another sandbox is refused", async () => {
    api.execFactory = () => new FakeExec("", { finishAfterMs: 1e9 });
    const { ok, fail } = await withSandbox({ execWaitMs: 50 });
    const exec_id = field(await ok("sandbox_exec", { sandbox_id, argv: ["sleep"] }), "exec_id");
    for (const tool of ["sandbox_exec_kill", "sandbox_exec_status", "sandbox_exec_stdin"]) {
      const extra = tool === "sandbox_exec_stdin" ? { data: "x" } : {};
      assert.match(await fail(tool, { sandbox_id: "sb_2", exec_id, ...extra }), /another sandbox/);
    }
    assert.equal(api.execs.get(exec_id).done, false);
  });

  it("a failure after the start still names the exec", async () => {
    api.execFactory = () => new FakeExec("", { statuses: [[403, {}]] });
    const { fail } = await withSandbox();
    assert.match(await fail("sandbox_exec", { sandbox_id, argv: ["x"] }), /exec_id: ex_1, which may still be running/);
  });

  it("request_id makes a repeated exec return the same command", async () => {
    const { ok } = await withSandbox();
    const args = { sandbox_id, argv: ["x"], request_id: "step-1" };
    assert.equal(await ok("sandbox_exec", args), await ok("sandbox_exec", args));
    assert.equal(api.execs.size, 1);
  });
});

describe("files and ports", () => {
  it("write, append and read", async () => {
    const { ok } = await withSandbox();
    assert.equal(await ok("sandbox_fs_write", { sandbox_id, path: "/a b#1", content: "hé" }), "wrote 3 bytes to /a b#1");
    await ok("sandbox_fs_write", { sandbox_id, path: "/a b#1", content: "!", append: true });
    assert.equal(await ok("sandbox_fs_read", { sandbox_id, path: "/a b#1" }), "hé!");
  });

  it("an append is not repeated after an ambiguous failure", async () => {
    const { fail } = await withSandbox();
    const path = "/v1/sandboxes/sb_1/fs/log";
    api.faultOnce("PUT", path, (r, res) => res.destroy());
    await fail("sandbox_fs_write", { sandbox_id, path: "/log", content: "x", append: true });
    assert.equal(api.calls("PUT", path).length, 1);
  });

  it("read says where to continue only when something is left", async () => {
    const { ok } = await withSandbox();
    api.files.set("/f", Buffer.from("a€b"));
    assert.equal(await ok("sandbox_fs_read", { sandbox_id, path: "/f", limit: 5 }), "a€b");
    assert.equal(await ok("sandbox_fs_read", { sandbox_id, path: "/f", limit: 3 }), "a\n(truncated; continue with offset=1)");
    assert.equal(await ok("sandbox_fs_read", { sandbox_id, path: "/f", offset: 1 }), "€b");
    api.files.set("/bin", Buffer.from([0xff, 0xfe, 0x41]));
    assert.match(await ok("sandbox_fs_read", { sandbox_id, path: "/bin" }), /not valid UTF-8/);
  });

  it("a listing can be paged to the end", async () => {
    const { ok, fail } = await withSandbox();
    api.pageCap = 2;
    for (const n of ["a", "b", "c", "d", "e"]) api.files.set(`/d/${n}`, Buffer.from("x"));
    const names = [];
    let cursor;
    do {
      const text = await ok("sandbox_fs_read", { sandbox_id, path: "/d", list: true, cursor });
      names.push(...[...text.matchAll(/^- +\d+ (.*)$/gm)].map((m) => m[1]));
      cursor = field(text, "next_cursor");
    } while (cursor && names.length < 10);
    assert.deepEqual(names, ["a", "b", "c", "d", "e"]);
    assert.equal(await ok("sandbox_fs_read", { sandbox_id, path: "/none", list: true }), "(empty)");

    api.fsPaging = false; // a server that would send the first page for ever
    assert.match(await fail("sandbox_fs_read", { sandbox_id, path: "/d", list: true, cursor: "b" }), /cannot continue/);
  });

  it("ports", async () => {
    const { ok } = await withSandbox();
    assert.equal(await ok("sandbox_port_expose", { sandbox_id, port: 8000 }), "url: http://preview\ntoken: pt_1");
    assert.equal(await ok("sandbox_port_close", { sandbox_id, port: 8000 }), "closed");
    assert.equal(api.ports.size, 0);
  });
});

describe("HTTP", () => {
  let server;
  let base;
  const listen = async (options) => {
    server = await startHTTP(0, options);
    cleanup.push(() => stopHTTP(server, 0));
    base = `http://127.0.0.1:${server.address().port}`;
  };

  it("serves an MCP client, passing its own token on", async () => {
    await listen();
    const client = await connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`),
      { requestInit: { headers: { Authorization: "Bearer sk_caller" } } }));
    assert.equal((await client.listTools()).tools.length, ALL_TOOLS.length);
    await client.callTool({ name: "sandbox_create", arguments: { template_name: "demo" } });
    assert.equal(api.requests[0].headers.authorization, "Bearer sk_caller");
  });

  it("listens on loopback unless told otherwise", async () => {
    await listen();
    assert.equal(server.address().address, "127.0.0.1");
  });

  it("answers health checks without a token", async () => {
    await listen();
    const r = await fetch(`${base}/healthz`);
    assert.deepEqual([r.status, await r.json()], [200, { ok: true }]);
  });

  it("points clients without a token at its metadata", async () => {
    await listen({ publicUrl: "https://mcp.example/", authorizationServers: ["https://login.example"] });
    const r = await fetch(`${base}/mcp`, { method: "POST" });
    assert.equal(r.status, 401);
    assert.equal(r.headers.get("www-authenticate"),
      'Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp"');
    const meta = await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json();
    assert.equal(meta.resource, "https://mcp.example/mcp");
    assert.deepEqual(meta.authorization_servers, ["https://login.example"]);
  });

  it("serves nothing else", async () => {
    await listen();
    const headers = { Authorization: "Bearer sk_x" };
    const status = async (method, path) => (await fetch(base + path, { method, headers })).status;
    assert.equal(await status("POST", "/"), 404);
    assert.equal(await status("POST", "/mcp/other"), 404);
    assert.equal(await status("GET", "//"), 404);
    assert.equal(await status("GET", "/mcp"), 405);
    assert.equal(await status("DELETE", "/mcp"), 405);
    assert.equal((await fetch(`${base}/mcp`, { method: "POST", headers, body: "{" })).status >= 400, true);
    assert.equal(await status("GET", "/healthz"), 200, "still alive");
  });

  it("rejects when the port is taken", async () => {
    await listen();
    await assert.rejects(startHTTP(server.address().port), { code: "EADDRINUSE" });
  });
});

describe("command line", () => {
  const start = (args, env = {}) => {
    const child = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, SUBSTRATE_TOKEN: "", ...env } });
    const out = { stdout: "", stderr: "" };
    child.stdout.on("data", (d) => { out.stdout += d; });
    child.stderr.on("data", (d) => { out.stderr += d; });
    const exited = new Promise((resolve) => child.on("close", (code) => resolve({ code, ...out })));
    cleanup.push(() => { child.kill("SIGKILL"); return exited; });
    return { child, exited, out };
  };

  it("speaks MCP on stdio", async () => {
    const client = await connect(new StdioClientTransport({
      command: process.execPath, args: [CLI], env: { SUBSTRATE_URL: api.url, SUBSTRATE_TOKEN: "sk_stdio" },
    }));
    assert.equal(client.getServerVersion().version, VERSION);
    const r = await client.callTool({ name: "sandbox_create", arguments: { template_name: "demo" } });
    assert.match(r.content[0].text, /sb_1/);
    assert.equal(api.requests[0].headers.authorization, "Bearer sk_stdio");
  });

  it("refuses what it does not understand", async () => {
    assert.equal((await start(["--version"]).exited).stdout.trim(), VERSION);
    assert.match((await start(["--help"]).exited).stdout, /Usage/);
    for (const args of [["bogus"], ["serve", "--port=1"], ["stdio"]]) {
      const { code, stdout, stderr } = await start(args).exited;
      assert.equal(code, 2, args.join(" "));
      assert.equal(stdout, "");
      assert.match(stderr, /unknown command|unexpected argument|SUBSTRATE_TOKEN is not set/);
    }
    assert.equal((await start(["serve"], { MCP_PORT: "http" }).exited).code, 2);
  });

  it("SIGTERM lets a running call finish", async () => {
    let started;
    const running = new Promise((resolve) => { started = resolve; });
    api.execFactory = () => { started(); return new FakeExec("drained\n", { finishAfterMs: 700 }); };
    const { child, exited, out } = start(["serve"], { MCP_PORT: "0" });
    while (!/port \d+/.test(out.stderr)) await new Promise((r) => setTimeout(r, 20));
    const url = new URL(`http://127.0.0.1:${/port (\d+)/.exec(out.stderr)[1]}/mcp`);
    const client = await connect(new StreamableHTTPClientTransport(url,
      { requestInit: { headers: { Authorization: "Bearer sk_x" } } }));
    await client.callTool({ name: "sandbox_create", arguments: { template_name: "demo" } });
    const call = client.callTool({ name: "sandbox_exec", arguments: { sandbox_id, argv: ["x"] } });
    await running;
    child.kill("SIGTERM");
    assert.match((await call).content[0].text, /drained/);
    assert.equal((await exited).code, 0);
    await assert.rejects(fetch(url), "no longer listening");
  });
});

it("the API client is the TypeScript SDK's, unchanged", () => {
  for (const file of ["http.mjs", "sse.mjs"]) {
    assert.ok(fs.readFileSync(here(`../src/${file}`)).equals(fs.readFileSync(here(`../../sdk/typescript/src/${file}`))),
      `copy sdk/typescript/src/${file} to mcp/src/${file}`);
  }
});

it("the version matches package.json", () => {
  assert.equal(VERSION, JSON.parse(fs.readFileSync(here("../package.json"), "utf8")).version);
});

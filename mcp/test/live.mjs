// Conformance test against a real server. Opt-in:
//
//   SUBSTRATE_URL=http://localhost:8080 SUBSTRATE_KEY=sk_... npm run test:live
//
// Sandbox tokens and paging of sandboxes have no MCP tool; a token minted over
// the API stands in for the first, and a directory listing covers paging.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/index.mjs";
import { apiClient } from "../src/tools.mjs";

const { SUBSTRATE_URL: url, SUBSTRATE_KEY: key, SUBSTRATE_TEMPLATE: template = "demo" } = process.env;

async function connect(token) {
  const [near, far] = InMemoryTransport.createLinkedPair();
  await createServer(token).connect(far);
  const client = new Client({ name: "conformance", version: "1.0.0" });
  await client.connect(near);
  const call = async (name, args) => {
    const r = await client.callTool({ name, arguments: args });
    if (r.isError) throw new Error(r.content[0].text);
    return r.content[0].text;
  };
  return { client, call };
}

const field = (text, name) => new RegExp(`^${name}: (.*)$`, "m").exec(text)?.[1];

describe("live conformance", { skip: !(url && key) && "set SUBSTRATE_URL and SUBSTRATE_KEY" }, () => {
  let call;
  let sandbox_id;
  const sh = (script, extra) => call("sandbox_exec", { sandbox_id, argv: ["sh", "-c", script], ...extra });
  before(async () => {
    ({ call } = await connect(key));
    sandbox_id = field(await call("sandbox_create", { template_name: template }), "sandbox_id");
  });
  after(async () => {
    if (sandbox_id) assert.equal(await call("sandbox_destroy", { sandbox_id, confirm: sandbox_id }), "destroyed");
  });

  it("output and exit code", async () => {
    const text = await sh(String.raw`printf '%s' 'C:\new\readme'; exit 3`);
    assert.equal(field(text, "exit_code"), "3");
    assert.ok(text.endsWith(String.raw`C:\new\readme`), text);
  });

  it("binary output is counted in raw bytes", async () => {
    assert.equal(field(await sh(String.raw`printf '\000\377\376\r\n'`), "next_offset"), "5");
  });

  it("stdin close", async () => {
    assert.match(await call("sandbox_exec", { sandbox_id, argv: ["wc", "-c"], stdin: "hello" }), /exit_code: 0[^]*\b5\n/);
  });

  it("long command, poll and kill", async () => {
    const text = await sh("echo started; exec sleep 60");
    assert.equal(field(text, "state"), "running");
    const exec_id = field(text, "exec_id");
    await call("sandbox_exec_kill", { sandbox_id, exec_id });
    let status;
    for (let i = 0; i < 20; i++) {
      status = await call("sandbox_exec_status", { sandbox_id, exec_id });
      if (field(status, "state") !== "running") break;
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.equal(field(status, "state"), "killed");
    assert.match(status, /started/);
  });

  it("files and listing", async () => {
    await call("sandbox_fs_write", { sandbox_id, path: "/tmp/conf/a b#1", content: "hé" });
    await call("sandbox_fs_write", { sandbox_id, path: "/tmp/conf/a b#1", content: "!", append: true });
    assert.equal(await call("sandbox_fs_read", { sandbox_id, path: "/tmp/conf/a b#1" }), "hé!");
    // Over the API: with the process driver commands see another root.
    const wanted = ["a b#1", ...Array.from({ length: 249 }, (_, i) => `f${1000 + i}`)];
    for (const name of wanted.slice(1)) {
      await call("sandbox_fs_write", { sandbox_id, path: `/tmp/conf/${name}`, content: "x" });
    }
    const names = [];
    let cursor;
    do {
      const text = await call("sandbox_fs_read", { sandbox_id, path: "/tmp/conf", list: true, cursor });
      names.push(...[...text.matchAll(/^- +\d+ (.*)$/gm)].map((m) => m[1]));
      cursor = field(text, "next_cursor");
    } while (cursor);
    assert.deepEqual(names, wanted);
  });

  it("ports", async () => {
    assert.ok(field(await call("sandbox_port_expose", { sandbox_id, port: 8000 }), "url"));
    assert.equal(await call("sandbox_port_close", { sandbox_id, port: 8000 }), "closed");
  });

  it("sandbox token", async () => {
    const { token } = await apiClient(key, "test").request("POST", `/v1/sandboxes/${sandbox_id}/tokens`,
      { body: { scopes: ["exec"], ttl_secs: 60 } });
    const scoped = await connect(token);
    const names = (await scoped.client.listTools()).tools.map((t) => t.name);
    assert.ok(names.includes("sandbox_exec") && !names.includes("sandbox_create"), names.join());
    assert.match(await scoped.call("sandbox_exec", { sandbox_id, argv: ["echo", "hi"] }), /\nhi\n/);
  });
});

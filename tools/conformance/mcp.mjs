// MCP server against the node at SUBSTRATE_URL, through a real MCP client.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const mcp = new URL("../../mcp/", import.meta.url);
const require = createRequire(new URL("package.json", mcp));
const load = (name) => import(pathToFileURL(require.resolve(name)));
const { Client } = await load("@modelcontextprotocol/sdk/client/index.js");
const { InMemoryTransport } = await load("@modelcontextprotocol/sdk/inMemory.js");
const { createServer } = await import(new URL("src/index.mjs", mcp));

const [near, far] = InMemoryTransport.createLinkedPair();
await createServer(process.env.SUBSTRATE_KEY).connect(far);
const client = new Client({ name: "conformance", version: "0.0.0" });
await client.connect(near);

async function call(name, args) {
  const r = await client.callTool({ name, arguments: args });
  assert.ok(!r.isError, `${name}: ${r.content[0].text}`);
  return r.content[0].text;
}

const sandbox_id = (await call("sandbox_create", { template_name: "demo" })).match(/sb_\w+/)[0];
try {
  const ran = await call("sandbox_exec", { sandbox_id, argv: ["sh", "-c", "echo hello; exit 3"] });
  assert.match(ran, /exit_code: 3/);
  assert.match(ran, /hello/);
  await call("sandbox_fs_write", { sandbox_id, path: "/workspace/note.txt", content: "from mcp" });
  assert.equal(await call("sandbox_fs_read", { sandbox_id, path: "/workspace/note.txt" }), "from mcp");
} finally {
  await call("sandbox_destroy", { sandbox_id, confirm: sandbox_id });
}
await client.close();

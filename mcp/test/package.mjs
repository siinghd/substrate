// Install the package the two ways a user would, and run its command: packed,
// into an empty project, and with the command from the README.
// Run: npm run test:package

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "substrate-mcp-"));
// Two directories side by side: below the project, the second installation would
// find the dependencies of the first and hide that it has none.
const project = path.join(tmp, "project");
const checkout = path.join(tmp, "checkout");
const run = (cwd, cmd, args, env = {}) => execFileSync(cmd, args, { cwd, encoding: "utf8", env: { ...process.env, ...env } });

async function check(bin, version) {
  assert.equal(run(tmp, bin, ["--version"]).trim(), version);
  const client = new Client({ name: "test", version: "1.0.0" });
  await client.connect(new StdioClientTransport({ command: bin, env: { PATH: process.env.PATH, SUBSTRATE_TOKEN: "sk_x" } }));
  assert.ok((await client.listTools()).tools.length > 0);
  await client.close();
}

try {
  fs.mkdirSync(project);
  fs.mkdirSync(checkout);
  const [pack] = JSON.parse(run(project, "npm", ["pack", root, "--json", "--silent"]));
  assert.deepEqual(pack.files.map((f) => f.path).sort(), [
    "LICENSE", "README.md", "package.json",
    "src/cli.mjs", "src/http.mjs", "src/index.mjs", "src/sse.mjs", "src/tools.mjs",
  ]);
  fs.writeFileSync(path.join(project, "package.json"), '{"private":true,"type":"module"}');
  run(project, "npm", ["install", "--no-audit", "--no-fund", "--silent", "--prefer-offline", `./${pack.filename}`]);
  await check(path.join(project, "node_modules", ".bin", "substrate-mcp"), pack.version);

  // A fresh checkout has no node_modules, and neither does the copy.
  const documented = fs.readFileSync(path.join(root, "README.md"), "utf8").match(/^npm (install -g .*\.\/mcp)\b/m);
  assert.ok(documented, "README.md has no install command");
  fs.cpSync(root, path.join(checkout, "mcp"), { recursive: true, filter: (src) => path.basename(src) !== "node_modules" });
  const prefix = path.join(tmp, "global");
  fs.mkdirSync(prefix);
  run(checkout, "npm", documented[1].split(" "), {
    npm_config_prefix: prefix, npm_config_audit: "false", npm_config_fund: "false",
    npm_config_loglevel: "error", npm_config_prefer_offline: "true",
  });
  await check(path.join(prefix, "bin", "substrate-mcp"), pack.version);
} finally {
  fs.rmSync(tmp, { recursive: true });
}
console.log("mcp-package-test: PASS");

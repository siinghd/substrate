// Pack the package, install the tarball into an empty project and import it
// by name, as a user would. Run: npm run test:package

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = path.resolve(import.meta.dirname ?? path.dirname(new URL(import.meta.url).pathname), "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "substrate-sdk-"));
const run = (cmd, args) => execFileSync(cmd, args, { cwd: tmp, encoding: "utf8" });
try {
  const [pack] = JSON.parse(run("npm", ["pack", root, "--json", "--silent"]));
  const files = pack.files.map((f) => f.path).sort();
  assert.deepEqual(files, [
    "LICENSE", "README.md", "package.json", "src/http.mjs", "src/index.d.ts", "src/index.mjs", "src/sse.mjs",
  ]);
  fs.writeFileSync(path.join(tmp, "package.json"), '{"private":true,"type":"module"}');
  run("npm", ["install", "--no-audit", "--no-fund", "--silent", "--offline", `./${pack.filename}`]);
  run(process.execPath, ["--input-type=module", "-e", `
    import Substrate, { APIError, VERSION } from "@substrate-sh/sdk";
    if (!(new Substrate().sandboxes && APIError && VERSION === "${pack.version}")) process.exit(1);
  `]);
} finally {
  fs.rmSync(tmp, { recursive: true });
}
console.log("ts-package-test: PASS");

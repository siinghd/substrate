// TypeScript SDK against the node at SUBSTRATE_URL. It is loaded through its
// package.json entry point, as a user would.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const sdk = new URL("../../sdk/typescript/", import.meta.url);
const pkg = JSON.parse(await readFile(new URL("package.json", sdk), "utf8"));
const entry = pkg.exports?.["."]?.import ?? pkg.exports?.["."] ?? pkg.main;
const { Substrate } = await import(new URL(entry, sdk));

const client = new Substrate(process.env.SUBSTRATE_URL, process.env.SUBSTRATE_KEY);
const sb = await client.sandboxes.create({ templateName: "demo", externalUserId: "conformance" });
try {
  const r = await sb.exec(["sh", "-c", "printf 'one\\n\\ntwo\\\\n'; exit 3"]);
  assert.equal(r.exitCode, 3);
  assert.equal(r.output, "one\n\ntwo\\n");

  const path = "/workspace/a b?#.bin";
  const data = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  await sb.write(path, data);
  assert.deepEqual(Buffer.from(await sb.read(path)), data);
  await sb.remove(path);
  await assert.rejects(sb.read(path), (e) => e.status === 404);
} finally {
  await sb.destroy();
}

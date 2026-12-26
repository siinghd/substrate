// Conformance test against a real server. Opt-in:
//
//   SUBSTRATE_URL=http://localhost:8080 SUBSTRATE_KEY=sk_... npm run test:live

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, before, describe, it } from "node:test";
import Substrate, { NotFoundError } from "../src/index.mjs";

const { SUBSTRATE_URL: url, SUBSTRATE_KEY: key, SUBSTRATE_TEMPLATE: template = "demo" } = process.env;

describe("live conformance", { skip: !(url && key) && "set SUBSTRATE_URL and SUBSTRATE_KEY" }, () => {
  const client = new Substrate(url, key);
  const user = `conformance+${randomUUID()}`;
  let sb;
  before(async () => { sb = await client.sandboxes.create({ templateName: template, externalUserId: user }); });
  after(() => sb?.destroy());

  it("binary output and exit code", async () => {
    const script = String.raw`printf '\000\377\376\r\n'; printf '%s' 'C:\new\readme'; exit 3`;
    const r = await sb.exec(["sh", "-c", script]);
    assert.equal(Buffer.from(r.outputBytes).toString("latin1"), "\0\xff\xfe\r\n" + String.raw`C:\new\readme`);
    assert.equal(r.exitCode, 3);
  });

  it("large output", async () => {
    const r = await sb.exec(["sh", "-c", String.raw`head -c 200000 /dev/zero | tr '\0' '\n'; printf END`]);
    assert.ok(r.output === "\n".repeat(200000) + "END", `got ${r.outputBytes.length} bytes`);
  });

  it("stdin close", async () => {
    assert.equal((await sb.exec(["wc", "-c"], { stdin: "hello", timeoutMs: 20_000 })).output.trim(), "5");
  });

  it("kill", async () => {
    const p = await sb.execStart(["sleep", "60"]);
    await p.kill();
    assert.ok((await p.wait({ timeoutMs: 20_000 })).killed);
  });

  it("files", async () => {
    const data = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    const dir = `/tmp/conf-${randomUUID()}`;
    await sb.write(`${dir}/a b#1.bin`, data);
    await sb.write(`${dir}/a b#1.bin`, "!", true);
    assert.deepEqual(await sb.read(`${dir}/a b#1.bin`), Buffer.concat([data, Buffer.from("!")]));
    assert.deepEqual((await sb.list(dir)).map((e) => e.name), ["a b#1.bin"]);
    await sb.remove(`${dir}/a b#1.bin`);
    await assert.rejects(sb.read(`${dir}/a b#1.bin`), NotFoundError);
  });

  it("ports", async () => {
    assert.ok((await sb.exposePort(8000)).url);
    await sb.closePort(8000);
  });

  it("token", async () => {
    const scoped = Substrate.forSandbox(url, await sb.mintToken(["exec"], 60)).sandbox(sb.id);
    assert.equal((await scoped.exec(["echo", "hi"])).output, "hi\n");
  });

  it("pagination and destroy", async () => {
    const other = await client.sandboxes.create({ templateName: template, externalUserId: user });
    try {
      const found = [];
      for await (const s of client.sandboxes.iterate({ externalUserId: user, pageSize: 1 })) found.push(s.id);
      assert.deepEqual(found.sort(), [sb.id, other.id].sort());
    } finally {
      await other.destroy();
    }
    // A server may forget a destroyed sandbox instead of reporting it.
    await other.wait(["destroyed"]).catch((e) => { if (!(e instanceof NotFoundError)) throw e; });
  });
});

// Unit tests against an in-process fake server. Run: npm test

import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import Substrate, * as sdk from "../src/index.mjs";
import { EventParser } from "../src/sse.mjs";
import { FakeExec, FakeSubstrate } from "./fake.mjs";

/** Define a test that gets a fresh fake server, client and sandbox. */
function check(name, body) {
  test(name, async () => {
    const srv = await new FakeSubstrate().start();
    try {
      const c = new Substrate(srv.url, "sk_test");
      c._http.retryBaseDelayMs = 10;
      const sb = await c.sandboxes.create({ templateName: "demo" });
      const run = (fake, options) => {
        srv.execFactory = () => fake;
        return sb.exec(["x"], options);
      };
      await body({ srv, c, sb, run });
    } finally {
      await srv.close();
    }
  });
}

async function elapsed(promise) {
  const started = Date.now();
  await promise;
  return Date.now() - started;
}

check("output is lossless", async ({ run }) => {
  const vectors = {
    everyByte: Buffer.from(Array.from({ length: 768 }, (_, i) => i % 256)),
    literalEscapes: Buffer.from(String.raw`{"a":"x\ny\r"} C:\new\readme \\n`),
    splitMultibyte: Buffer.from("a" + "\u00e9".repeat(40000)),
    newlines: Buffer.from("\n".repeat(100000) + "END"),
    empty: Buffer.alloc(0),
  };
  for (const [name, log] of Object.entries(vectors)) {
    const r = await run(new FakeExec(log));
    assert.ok(log.equals(r.outputBytes), name);
    assert.equal(r.output, log.toString("utf8"), name);
    assert.ok(r.ok, name);
  }
});

check("callbacks get whole characters and raw bytes", async ({ run }) => {
  const log = "a" + "\u00e9\u{1F600}".repeat(50);
  let text = "";
  const raw = [];
  await run(new FakeExec(log, { chunk: 7 }), { onOutput: (s) => { text += s; }, onOutputBytes: (b) => raw.push(b) });
  assert.equal(text, log);
  assert.equal(Buffer.concat(raw).toString(), log);
});

check("a cut at every byte loses and repeats nothing", async ({ run }) => {
  const log = Buffer.from("first\nsecond \xff\\n", "latin1");
  for (let cut = 0; cut < 240; cut++) { // longer than the whole stream
    const r = await run(new FakeExec(log, { exitCode: 3, chunk: 9, cuts: [cut] }));
    assert.deepEqual([cut, r.outputBytes.toString("latin1"), r.exitCode], [cut, log.toString("latin1"), 3]);
  }
});

test("the event parser accepts any split of its input", () => {
  const input = Buffer.from(": ping\r\n\r\nid: 7\nevent: a\ndata: x\ndata:y\n\nevent: b\n\ndata: unfinished");
  for (let size = 1; size <= input.length; size++) {
    const parser = new EventParser();
    const events = [];
    for (let i = 0; i < input.length; i += size) events.push(...parser.feed(input.subarray(i, i + size)));
    assert.deepEqual(events.map((e) => [e.name, e.data.toString(), e.id]), [["a", "x\ny", "7"], ["b", "", ""]]);
  }
});

check("exit code and state", async ({ run }) => {
  let r = await run(new FakeExec("", { exitCode: 3 }));
  assert.deepEqual([r.exitCode, r.ok, r.killed], [3, false, false]);
  r = await run(new FakeExec("", { state: "killed" }));
  assert.deepEqual([r.ok, r.killed], [false, true]);
});

check("servers without base64 still work", async ({ srv, run }) => {
  srv.legacyStream = true;
  assert.equal((await run(new FakeExec("hi\r\nthere\n"))).output, "hi\r\nthere\n");
});

check("timeout is enforced and kills", async ({ run }) => {
  const fake = new FakeExec("partial", { finishAfterMs: 20_000 });
  const took = await elapsed(assert.rejects(run(fake, { timeoutMs: 400 }), (e) => {
    assert.ok(e instanceof sdk.ExecTimeoutError);
    assert.deepEqual([e.output, e.offset, e.killed, e.execId], ["partial", 7, true, "ex_1"]);
    return true;
  }));
  assert.ok(took < 3000, `took ${took}ms`);
  assert.equal(fake.state, "killed");
});

check("timeout can leave the process running", async ({ run }) => {
  const fake = new FakeExec("", { finishAfterMs: 20_000 });
  await assert.rejects(run(fake, { timeoutMs: 200, killOnTimeout: false }), { killed: false });
  assert.equal(fake.state, "exited");
});

check("silence longer than the read timeout is not an error", async ({ c, run }) => {
  c._http.timeoutMs = 200;
  const r = await run(new FakeExec("x\n", { finishAfterMs: 900 }), { timeoutMs: 10_000 });
  assert.deepEqual([r.output, r.exitCode], ["x\n", 0]);
});

check("a refused stream reports the real error, once", async ({ srv, run }) => {
  await assert.rejects(run(new FakeExec("", { statuses: Array(5).fill([401, {}]) })), (e) => {
    assert.ok(e instanceof sdk.AuthenticationError);
    assert.equal(e.execId, "ex_1");
    return true;
  });
  assert.equal(srv.calls("GET", "/v1/execs/ex_1/stream").length, 1);
});

check("a busy stream backs off as told", async ({ run }) => {
  const fake = new FakeExec("ok", { statuses: [[429, { "Retry-After": "1" }], [503, {}]] });
  assert.ok(await elapsed(run(fake)) >= 990);
});

check("stdin is sent whole and closed", async ({ run }) => {
  const data = Buffer.alloc((1 << 20) + 5, "z");
  assert.equal((await run(new FakeExec("", { wantsStdin: true }), { stdin: data })).output, `${data.length}\n`);
  assert.ok((await run(new FakeExec(), { stdin: "unread" })).ok, "stdin to a finished process is ignored");
});

check("exec handle", async ({ srv, c, sb }) => {
  srv.execFactory = () => new FakeExec("", { wantsStdin: true });
  const p = await sb.execStart(["wc", "-c"], { tty: true });
  assert.equal((await p.status()).state, "running");
  await p.writeStdin("hello");
  await p.closeStdin();
  const chunks = [];
  for await (const chunk of p.stream()) chunks.push(chunk);
  assert.equal(Buffer.concat(chunks).toString(), "5\n");
  assert.equal((await c.exec(p.id).wait({ timeoutMs: 5000 })).output, "5\n");
  await p.kill(); // already finished: not an error
  await assert.rejects(sb.exec("ls -l"), TypeError);
});

check("every mutation sends a key and works", async ({ c, sb }) => {
  await sb.write("/tmp/x", "ab");
  await sb.write("/tmp/x", Buffer.from("c"), true);
  assert.equal(await sb.readText("/tmp/x"), "abc");
  assert.equal((await sb.read("/tmp/x", { offset: 1, length: 1 })).toString(), "b");
  await sb.remove("/tmp/x");
  assert.equal((await sb.exposePort(8000)).token, "pt_1");
  await sb.closePort(8000);
  assert.equal(await sb.mintToken(["exec"]), "tok_1");
  assert.equal(await sb.revokeTokens(), undefined);
  await sb.pause();
  assert.equal(sb.state, "paused");
  await sb.resume();
  assert.equal((await sb.snapshot()).id, "snap_1");
  assert.equal((await c.templates.create("t", { image: "base" })).image, "base");
  await assert.rejects(c.templates.create("t", { rootfsPath: "/etc" }), sdk.PermissionDeniedError);
  assert.equal(await c.templates.delete("tpl_1"), undefined);
  await assert.rejects(c.templates.delete("tpl_9"), sdk.NotFoundError);
  await sb.destroy();
  await assert.rejects(sb.wait(), sdk.SandboxStartError);
});

check("a lost response is retried with the same key", async ({ srv, c }) => {
  srv.faultOnce("POST", "/v1/sandboxes", (r, res) => {
    srv.replays.set(`${r.headers["idempotency-key"]} ${r.path}`, { body: r.body, answer: srv.mutate(r) });
    res.socket.resetAndDestroy();
  });
  await c.sandboxes.create({ templateName: "demo" });
  assert.equal(srv.sandboxes.size, 2);
  const keys = srv.calls("POST", "/v1/sandboxes").slice(1).map((r) => r.headers["idempotency-key"]);
  assert.equal(keys.length, 2);
  assert.equal(keys[0], keys[1]);
});

check("separate calls use separate keys", async ({ srv, c }) => {
  await c.sandboxes.create({ templateName: "demo" });
  assert.equal(srv.sandboxes.size, 2);
  await c.sandboxes.create({ templateName: "demo", idempotencyKey: "mine" });
  await c.sandboxes.create({ templateName: "demo", idempotencyKey: "mine" });
  assert.equal(srv.sandboxes.size, 3);
});

check("Retry-After is honoured", async ({ srv, c }) => {
  srv.faultOnce("POST", "/v1/sandboxes", (_, res) => srv.send(res, 429, { code: "rate_limited" }, { "Retry-After": "1" }));
  assert.ok(await elapsed(c.sandboxes.create({ templateName: "demo" })) >= 990);
});

check("a call in progress is waited for beyond maxRetries", async ({ srv, c }) => {
  srv.faultOnce("POST", "/v1/sandboxes",
    (_, res) => srv.send(res, 409, { code: "idempotency_in_progress" }, { "Retry-After": "0" }), 5);
  await c.sandboxes.create({ templateName: "demo" });
  assert.equal(srv.calls("POST", "/v1/sandboxes").length, 7);
});

check("an append is not repeated after an ambiguous failure", async ({ srv, sb }) => {
  srv.faultOnce("PUT", "/v1/sandboxes/sb_1/fs/log", (_, res) => res.socket.resetAndDestroy());
  await assert.rejects(sb.write("/log", "x", true), sdk.SubstrateConnectionError);
  assert.equal(srv.calls("PUT", "/v1/sandboxes/sb_1/fs/log").length, 1);
});

check("a body that stalls hits the timeout", async ({ srv, c }) => {
  c._http.timeoutMs = 200;
  c._http.maxRetries = 0;
  srv.faultOnce("GET", "/v1/templates", (_, res) => { res.writeHead(200); res.write("{"); });
  await assert.rejects(c.templates.list(), sdk.SubstrateTimeoutError);
});

check("error types", async ({ srv, c }) => {
  c._http.maxRetries = 0;
  for (const [status, code, Type] of [
    [401, "unauthorized", sdk.AuthenticationError], [402, "quota_exceeded", sdk.QuotaExceededError],
    [403, "forbidden", sdk.PermissionDeniedError], [404, "not_found", sdk.NotFoundError],
    [409, "conflict", sdk.ConflictError], [429, "rate_limited", sdk.RateLimitError],
    [429, "quota_exceeded", sdk.QuotaExceededError], [500, "internal", sdk.APIError],
  ]) {
    srv.faultOnce("GET", "/v1/templates",
      (_, res) => srv.send(res, status, { code, message: "m", fix: "f" }, { "X-Request-Id": "req_1" }));
    await assert.rejects(c.templates.list(), (e) => {
      assert.equal(e.constructor, Type);
      assert.ok(e instanceof sdk.APIError && e instanceof sdk.SubstrateError);
      assert.deepEqual([e.status, e.code, e.serverMessage, e.fix, e.requestId], [status, code, "m", "f", "req_1"]);
      return true;
    });
  }
});

check("unusual error bodies", async ({ srv, c }) => {
  for (const body of ["<html>bad gateway</html>", "[1]", "null", ""]) {
    srv.faultOnce("GET", "/v1/templates", (_, res) => srv.send(res, 500, body));
    await assert.rejects(c.templates.list(), (e) => e instanceof sdk.APIError && e.serverMessage !== "");
  }
});

check("redirects are refused", async ({ srv, c }) => {
  srv.faultOnce("GET", "/v1/templates", (_, res) => srv.send(res, 302, "", { Location: "/v1/events" }));
  await assert.rejects(c.templates.list(), { status: 302 });
  assert.equal(srv.calls("GET", "/v1/events").length, 0);
});

check("create passes everything through and rejects misspelt options", async ({ srv, c }) => {
  srv.isolation = "hv";
  await c.sandboxes.create({
    templateId: "tpl_1", isolation: "hv", projectId: "p", ttlAbsoluteSecs: 60, region: "eu", ttlIdleSecs: 5,
    memMib: 256, vcpus: 2, env: { A: "b" },
  });
  assert.deepEqual(JSON.parse(srv.calls("POST", "/v1/sandboxes").at(-1).body), {
    template_id: "tpl_1", isolation: "hv", project_id: "p", ttl_absolute_secs: 60, region: "eu", ttl_idle_secs: 5,
    mem_mib: 256, vcpus: 2, env: { A: "b" },
  });
  await assert.rejects(c.sandboxes.create({ templateName: "demo", isolatoin: "hv" }), /unknown option isolatoin/);
});

check("a downgraded isolation tier is refused and cleaned up", async ({ srv, c }) => {
  await assert.rejects(c.sandboxes.create({ templateName: "demo", isolation: "hv" }), /isolation "hv"/);
  assert.equal(srv.sandboxes.get("sb_2").state, "destroyed");
});

check("a failed start is reported at once", async ({ srv, c }) => {
  srv.newState = "error";
  srv.newError = "shim socket never appeared";
  const took = await elapsed(assert.rejects(c.sandboxes.create({ templateName: "demo" }), (e) => {
    assert.ok(e instanceof sdk.SandboxStartError);
    assert.deepEqual([e.serverError, e.sandbox.id], ["shim socket never appeared", "sb_2"]);
    return true;
  }));
  assert.ok(took < 2000);
});

check("wait follows a slow start and stops on auth errors", async ({ srv, c, sb }) => {
  srv.newState = "creating";
  const slow = await c.sandboxes.create({ templateName: "demo", wait: false });
  await assert.rejects(slow.wait(["running"], 200), sdk.WaitTimeoutError);
  setTimeout(() => { srv.sandboxes.get(slow.id).state = "running"; }, 200);
  assert.equal((await slow.wait()).state, "running");
  srv.faultOnce("GET", "/v1/sandboxes/sb_1", (_, res) => srv.send(res, 401, { code: "unauthorized" }));
  await assert.rejects(sb.wait(), sdk.AuthenticationError);
});

check("lists follow cursors", async ({ srv, c }) => {
  srv.pageCap = 2;
  for (let i = 0; i < 4; i++) await c.sandboxes.create({ templateName: "demo" });
  assert.deepEqual((await c.sandboxes.list()).map((s) => s.id), ["sb_1", "sb_2", "sb_3", "sb_4", "sb_5"]);
  assert.equal((await c.events("", Infinity)).length, 7);
  assert.equal((await c.events("", 3)).length, 3);
  assert.equal((await c.usage()).length, 3);
  assert.equal((await c.templates.list())[0].name, "demo");
});

check("directory listing", async ({ srv, sb }) => {
  for (let i = 0; i < 7; i++) await sb.write(`/d/f${i}`, "x");
  srv.pageCap = 3;
  let listing = await sb.list("/d");
  assert.deepEqual(listing.map((e) => e.name), ["f0", "f1", "f2", "f3", "f4", "f5", "f6"]);
  assert.deepEqual([listing.truncated, listing.total], [false, 7]);
  srv.fsPaging = false; // an older server repeats page one forever
  listing = await sb.list("/d/");
  assert.deepEqual([listing.length, listing.truncated, listing.total], [3, true, 7]);
});

check("values are escaped", async ({ c, sb }) => {
  for (const user of ["a+b@x.io", "bob smith", "x&state=running", "\u00e9"]) {
    await c.sandboxes.create({ templateName: "demo", externalUserId: user });
    assert.equal((await c.sandboxes.list({ externalUserId: user })).length, 1, user);
  }
  await sb.write("/tmp/d#1/what?.txt", "x");
  assert.equal((await sb.list("/tmp/d#1"))[0].name, "what?.txt");
});

check("bad paths and ids never reach the server", async ({ srv, c, sb }) => {
  const before = srv.requests.length;
  for (const path of ["relative", "", "/a/../b", "/..", "/dir/", undefined]) {
    await assert.rejects(sb.remove(path), TypeError);
  }
  await assert.rejects(c.sandboxes.get(".."), TypeError);
  await assert.rejects(sb.closePort("80/../.."), TypeError);
  assert.equal(srv.requests.length, before);
});

check("reporting parameters and scoped clients", async ({ srv, c }) => {
  const when = new Date("2026-01-02T00:00:00Z");
  await c.usage("project_id", { from: when, to: 5 });
  assert.equal(srv.requests.at(-1).query.from, String(when.getTime()));
  assert.equal((await c.invoice({ from: when })).period_start, "2026-01-02T00:00:00.000Z");
  await c.events("a&b", 5, { type: "created", after: when });
  assert.equal(srv.requests.at(-1).query.sandbox_id, "a&b");
  assert.ok((await Substrate.forSandbox(srv.url, "tok_1").sandbox("sb_1").exec(["x"])).ok);
  assert.equal(srv.requests.at(-1).headers.authorization, "Bearer tok_1");
  assert.equal(srv.requests.at(-1).headers["user-agent"], `substrate-typescript/${sdk.VERSION}`);
});

test("the version matches package.json", () => {
  const pkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url)));
  assert.equal(sdk.VERSION, pkg.version);
});

test("index.d.ts declares exactly what index.mjs exports", () => {
  const dts = fs.readFileSync(new URL("../src/index.d.ts", import.meta.url), "utf8");
  const declared = [...dts.matchAll(/^export declare (?:class|const) (\w+)/gm)].map((m) => m[1]);
  assert.deepEqual([...declared, "default"].sort(), Object.keys(sdk).sort());
});

test("every tenant route in openapi.yaml has a method", { skip: !fs.existsSync(new URL("../../../docs/openapi.yaml", import.meta.url)) }, () => {
  const spec = fs.readFileSync(new URL("../../../docs/openapi.yaml", import.meta.url), "utf8");
  const mapping = JSON.parse(fs.readFileSync(new URL("../../parity.json", import.meta.url)));
  let path;
  for (const line of spec.split("\n")) {
    const route = line.match(/^  (\/\S*):/);
    if (route) path = route[1];
    else if (/^\S/.test(line)) path = undefined;
    const verb = line.match(/^    (get|post|put|delete|patch):/);
    const tenant = path?.startsWith("/v1/") && !/^\/v1\/(admin|nodes?)\b/.test(path);
    if (verb && tenant) assert.ok(mapping[`${verb[1].toUpperCase()} ${path}`], `${verb[1]} ${path} is not in parity.json`);
  }
  const client = new Substrate();
  for (const [route, { typescript }] of Object.entries(mapping)) {
    const [owner, name] = typescript.split(".");
    const target = client[owner] ?? sdk[owner].prototype;
    assert.equal(typeof target[name], "function", `${route}: ${typescript}`);
  }
});

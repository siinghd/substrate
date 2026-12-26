// In-process fake of the Substrate API contract, for the SDK and MCP tests.
//
// It is deliberately strict: mutating calls without an Idempotency-Key are
// refused and replays are answered from a cache, as a real server does.

import http from "node:http";

export class FakeExec {
  constructor(log = "", { exitCode = 0, state = "exited", chunk = 32 << 10, cuts = [], statuses = [],
    finishAfterMs = 0, wantsStdin = false } = {}) {
    this.log = Buffer.from(log);
    this.exitCode = exitCode;
    this.state = state;
    this.chunk = chunk;
    this.cuts = [...cuts]; // cut connection N after cuts[N] bytes
    this.statuses = [...statuses]; // [status, headers] answers before streaming
    this.doneAt = Date.now() + finishAfterMs;
    this.wantsStdin = wantsStdin;
    this.stdin = Buffer.alloc(0);
    this.done = false;
  }
  get finished() {
    if (!this.wantsStdin && Date.now() >= this.doneAt) this.done = true;
    return this.done;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class FakeSubstrate {
  constructor() {
    this.sandboxes = new Map();
    this.execs = new Map();
    this.files = new Map();
    this.ports = new Map();
    this.replays = new Map();
    this.requests = []; // { method, path, query, headers, body }
    this.faults = []; // (request, response) => true when handled
    this.isolation = "process";
    this.newState = "running";
    this.newError = "";
    this.execFactory = () => new FakeExec();
    this.pageCap = 500;
    this.fsPaging = true;
    this.legacyStream = false;
    this.events = Array.from({ length: 7 }, (_, i) => ({ id: `ev_${i}`, type: "created" }));
    this.server = http.createServer((req, res) => this.handle(req, res).catch((err) => {
      console.error("fake server failed:", err);
      res.destroy();
    }));
  }

  async start() {
    await new Promise((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${this.server.address().port}`;
    return this;
  }

  close() {
    this.server.closeAllConnections();
    return new Promise((resolve) => this.server.close(resolve));
  }

  calls(method, path) { return this.requests.filter((r) => r.method === method && r.path === path); }

  /** Run `action` instead of the next matching request. */
  faultOnce(method, path, action, times = 1) {
    this.faults.push((r, res) => {
      if (times > 0 && r.method === method && r.path === path) {
        times--;
        action(r, res);
        return true;
      }
      return false;
    });
  }

  send(res, status, body, headers = {}) {
    res.writeHead(status, headers);
    res.end(Buffer.isBuffer(body) || typeof body === "string" ? body : JSON.stringify(body));
  }

  async handle(req, res) {
    const url = new URL(req.url, "http://x");
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const r = {
      method: req.method, path: url.pathname, query: Object.fromEntries(url.searchParams), headers: req.headers,
      body: Buffer.concat(chunks),
    };
    this.requests.push(r);
    if (this.faults.some((fault) => fault(r, res))) return;
    if (r.method !== "GET") {
      const key = r.headers["idempotency-key"];
      if (!key) return this.send(res, 400, { code: "idempotency_key_required", message: "send an Idempotency-Key" });
      const id = `${key} ${r.path}`;
      let prior = this.replays.get(id);
      if (!prior) {
        prior = { body: r.body, answer: this.mutate(r) };
        if (prior.answer[0] < 300) this.replays.set(id, prior);
      } else if (!prior.body.equals(r.body)) {
        return this.send(res, 422, { code: "idempotency_key_reused", message: "same key, different body" });
      }
      return this.send(res, ...prior.answer);
    }
    if (r.path.endsWith("/stream")) return this.stream(r, res);
    return this.send(res, ...this.get(r));
  }

  mutate({ method, path, query, body }) {
    const parts = path.split("/").slice(2);
    const missing = [404, { code: "not_found", message: `no ${method} ${path}` }];
    const js = body[0] === 0x7b ? JSON.parse(body) : {};
    if (method === "POST" && path === "/v1/sandboxes") {
      const id = `sb_${this.sandboxes.size + 1}`;
      this.sandboxes.set(id, {
        id, state: this.newState, error: this.newError, isolation: this.isolation, external_user_id: js.external_user_id ?? "",
      });
      return [this.newState === "creating" ? 202 : 201, this.sandboxes.get(id)];
    }
    if (method === "POST" && path === "/v1/templates") {
      if (js.rootfs_path || js.kernel_path) return [403, { code: "host_path_forbidden", message: "use image" }];
      return [201, { id: "tpl_1", ...js }];
    }
    if (method === "DELETE" && parts[0] === "templates") return parts[1] === "tpl_1" ? [204, {}] : missing;
    if (parts[0] === "execs") {
      const ex = this.execs.get(parts[1]);
      if (!ex) return missing;
      if (ex.finished) return [409, { code: "exec_finished", message: "exec already finished" }];
      if (method === "DELETE") {
        Object.assign(ex, { state: "killed", exitCode: 137, done: true });
        return [202, { state: "killing" }];
      }
      ex.stdin = Buffer.concat([ex.stdin, body]);
      if (query.close === "1") Object.assign(ex, { log: Buffer.from(`${ex.stdin.length}\n`), done: true });
      return [200, { written: body.length }];
    }
    const sb = parts[0] === "sandboxes" && this.sandboxes.get(parts[1]);
    if (!sb) return missing;
    const action = parts[2] ?? "";
    if (method === "DELETE" && !action) {
      sb.state = "destroyed";
      return [202, { state: "destroying" }];
    }
    if (action === "exec") {
      const id = `ex_${this.execs.size + 1}`;
      this.execs.set(id, this.execFactory(js));
      return [201, { exec_id: id, state: "running" }];
    }
    if (action === "fs") {
      const name = decodeURIComponent(path.slice(path.indexOf("/fs") + 3));
      if (method === "DELETE") return this.files.delete(name) ? [200, {}] : missing;
      const old = query.append === "true" ? this.files.get(name) : undefined;
      this.files.set(name, Buffer.concat([old ?? Buffer.alloc(0), body]));
      return [201, { size: body.length }];
    }
    if (action === "ports") {
      if (method === "DELETE") return this.ports.delete(Number(parts[3])) ? [200, {}] : missing;
      this.ports.set(js.port, js);
      return [201, { port: js.port, url: "http://preview", public: js.public ?? false, token: "pt_1" }];
    }
    if (action === "tokens" && method === "DELETE") return [204];
    if (action === "tokens") return [201, { token: "tok_1", scopes: js.scopes }];
    if (action === "pause" || action === "resume") {
      sb.state = action === "pause" ? "paused" : "running";
      return [200, sb];
    }
    if (action === "snapshots") return [201, { id: "snap_1", kind: "user", lineage: "lin_1" }];
    return missing;
  }

  page(field, rows, query) {
    const start = Number(query.cursor || 0);
    const limit = Math.min(Number(query.limit || 100), this.pageCap);
    const out = { [field]: rows.slice(start, start + limit) };
    if (start + limit < rows.length) out.next_cursor = String(start + limit);
    return out;
  }

  get({ path, query }) {
    const parts = path.split("/").slice(2);
    const missing = [404, { code: "not_found", message: `no GET ${path}` }];
    if (path === "/v1/sandboxes") {
      const rows = [...this.sandboxes.values()]
        .filter((s) => !query.external_user_id || s.external_user_id === query.external_user_id);
      return [200, this.page("sandboxes", rows, query)];
    }
    if (path === "/v1/events") return [200, this.page("events", this.events, query)];
    if (path === "/v1/templates") return [200, this.page("templates", [{ id: "tpl_1", name: "demo" }], query)];
    if (path === "/v1/usage") return [200, this.page("rows", [{ group: "a" }, { group: "b" }, { group: "c" }], query)];
    if (path === "/v1/usage/invoice") return [200, { total_cents: 12, period_start: query.from }];
    if (parts[0] === "execs" && this.execs.has(parts[1])) {
      const ex = this.execs.get(parts[1]);
      return [200, {
        id: parts[1], sandbox_id: "sb_1", state: ex.finished ? ex.state : "running", exit_code: ex.exitCode,
      }];
    }
    const sb = parts[0] === "sandboxes" && this.sandboxes.get(parts[1]);
    if (!sb) return missing;
    if (parts.length === 2) return [200, sb];
    const name = decodeURIComponent(path.slice(path.indexOf("/fs") + 3));
    if (query.list === "true") {
      const prefix = name.replace(/\/+$/, "") + "/";
      const names = [...this.files.keys()].filter((f) => f.startsWith(prefix)).map((f) => f.slice(prefix.length)).sort();
      const left = names.filter((n) => !this.fsPaging || !query.after || n > query.after);
      const limit = Math.min(Number(query.limit || 200), this.pageCap);
      return [200, {
        entries: left.slice(0, limit).map((n) => ({ name: n, size: 1, dir: false })),
        truncated: left.length > limit, count: names.length,
      }];
    }
    if (!this.files.has(name)) return missing;
    const data = this.files.get(name).subarray(Number(query.offset || 0));
    return [200, query.length ? data.subarray(0, Number(query.length)) : data];
  }

  *outputEvents(ex, offset, query) {
    while (offset < ex.log.length) {
      const raw = ex.log.subarray(offset, offset + ex.chunk);
      offset += raw.length;
      if (query.encoding === "base64" && !this.legacyStream) {
        yield [Buffer.from(`: ping\n\nevent: output.b64\nid: ${offset}\ndata: ${raw.toString("base64")}\n\n`), offset];
      } else {
        const text = raw.toString("latin1").replaceAll("\n", "\\n").replaceAll("\r", "\\r");
        yield [Buffer.from(`id: ${offset}\nevent: output\ndata: ${text}\n\n`, "latin1"), offset];
      }
    }
  }

  async stream({ path, query }, res) {
    const ex = this.execs.get(path.split("/")[3]);
    if (!ex) return this.send(res, 404, { code: "not_found", message: "no such exec" });
    if (ex.statuses.length > 0) {
      const [status, headers] = ex.statuses.shift();
      return this.send(res, status, { code: "refused", message: "stream refused" }, headers);
    }
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.flushHeaders();
    let budget = ex.cuts.shift() ?? Infinity;
    let offset = Number(query.offset || 0);
    const emit = async (event) => {
      if (event.length < budget) {
        budget -= event.length;
        res.write(event);
        return true;
      }
      // Odd cuts reset the connection, even ones close it cleanly.
      const reset = budget % 2 === 1;
      await new Promise((resolve) => res.write(event.subarray(0, budget), resolve));
      if (reset) res.socket.resetAndDestroy();
      else res.end();
      return false;
    };
    for (let live = true; live;) {
      live = !ex.finished; // read before the log, so nothing after it is missed
      if (!ex.wantsStdin || ex.done) {
        for (const [event, next] of this.outputEvents(ex, offset, query)) {
          if (!await emit(event)) return;
          offset = next;
        }
      }
      if (live) {
        if (query.follow === "false") return res.end();
        await sleep(10);
        if (res.destroyed) return;
      }
    }
    const exit = JSON.stringify({ exit_code: ex.exitCode, state: ex.state });
    if (await emit(Buffer.from(`id: ${offset}\nevent: exit\ndata: ${exit}\n\n`))) res.end();
  }
}

// Exec output streaming.
//
// An event counts only once its terminating blank line has arrived. The resume
// offset moves at that moment and never earlier, so a connection cut anywhere
// inside an event loses nothing and repeats nothing.
//
// mcp/src/sse.mjs is a byte-for-byte copy (its tests check this). Edit both.

import {
  APIError, SubstrateConnectionError, SubstrateError, SubstrateTimeoutError, asSubstrateError, segment, sleep,
} from "./http.mjs";

// Server chunks are 32 KiB; anything near this size is not our protocol.
const MAX_EVENT_BYTES = 8 << 20;
// Connections in a row that fail before the server accepts the stream.
const MAX_CONNECT_FAILURES = 10;
const LF = 10;
const CR = 13;

/** The exec stream was not understood. */
export class StreamProtocolError extends SubstrateError {}

/** The caller's own deadline passed, as opposed to one slow read. */
export class DeadlineExceeded extends Error {}

/** Incremental server-sent-events parser working on raw bytes. */
export class EventParser {
  constructor() {
    this._partial = []; // pieces of an unfinished line
    this._size = 0;
    this._reset();
  }

  _reset() {
    this._name = "";
    this._id = "";
    this._data = [];
    this._size = 0;
  }

  *feed(chunk) {
    const buf = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    let start = 0;
    for (let end; (end = buf.indexOf(LF, start)) >= 0; start = end + 1) {
      this._partial.push(buf.subarray(start, end));
      let line = this._partial.length === 1 ? this._partial[0] : Buffer.concat(this._partial);
      this._partial = [];
      this._size += end - start;
      if (line[line.length - 1] === CR) line = line.subarray(0, -1);
      if (line.length > 0) {
        this._field(line);
        continue;
      }
      const event = { name: this._name, data: join(this._data), id: this._id };
      const complete = this._name !== "" || this._data.length > 0;
      this._reset();
      if (complete) yield event;
    }
    if (start < buf.length) {
      this._partial.push(buf.subarray(start));
      this._size += buf.length - start;
    }
    if (this._size > MAX_EVENT_BYTES) throw new StreamProtocolError("exec stream event is too large");
  }

  _field(line) {
    const colon = line.indexOf(":");
    const name = (colon < 0 ? line : line.subarray(0, colon)).toString("latin1");
    let value = colon < 0 ? Buffer.alloc(0) : line.subarray(colon + 1);
    if (value[0] === 32) value = value.subarray(1);
    if (name === "event") this._name = value.toString("utf8");
    else if (name === "id") this._id = value.toString("utf8");
    else if (name === "data") this._data.push(value);
    // An empty name is a ": ping" comment; other fields are not ours.
  }
}

function join(lines) {
  if (lines.length < 2) return lines[0] ?? Buffer.alloc(0);
  return Buffer.concat(lines.flatMap((l, i) => (i ? [Buffer.from("\n"), l] : [l])));
}

/** Undo the escaping of servers that do not know encoding=base64. It is
 *  ambiguous for a literal backslash-n, which is why it was replaced. */
function unescapeLegacy(data) {
  return Buffer.from(data.toString("latin1").replaceAll("\\n", "\n").replaceAll("\\r", "\r"), "latin1");
}

/**
 * Follows one exec's output across reconnects.
 *
 * Iterating yields raw chunks. When iteration ends normally `exit` is set,
 * except with follow: false, which stops after what is recorded so far.
 * Passing `deadline` (epoch ms) throws DeadlineExceeded, with `offset` still
 * valid for resuming.
 */
export class ExecStream {
  constructor(http, execId, { offset = 0, deadline, follow = true } = {}) {
    this._http = http;
    this._path = `/v1/execs/${segment(execId)}/stream`;
    this._deadline = deadline;
    this._follow = follow;
    this.offset = offset;
    this.exit = undefined;
  }

  async *[Symbol.asyncIterator]() {
    let failures = 0;
    while (!this.exit) {
      const before = this.offset;
      let accepted = false;
      let error;
      const ctrl = new AbortController();
      const timer = new ReadTimer(ctrl, this._http.timeoutMs, this._deadline);
      try {
        timer.rearm();
        const resp = await this._http.open("GET",
          `${this._path}?offset=${this.offset}&encoding=base64${this._follow ? "" : "&follow=false"}`,
          { headers: { Accept: "text/event-stream" }, signal: ctrl.signal });
        accepted = true;
        const parser = new EventParser();
        timer.rearm();
        for await (const chunk of resp.body) {
          for (const event of parser.feed(chunk)) {
            const raw = this._handle(event);
            if (raw.length > 0) yield raw;
            if (this.exit) return;
          }
          timer.rearm();
        }
        if (!this._follow) return;
      } catch (err) {
        if (err instanceof DeadlineExceeded) throw err;
        // Silence and dropped connections are normal for a long command;
        // anything else is final.
        error = asSubstrateError(err, timer.fired, "exec stream");
      } finally {
        timer.stop();
        ctrl.abort(); // frees the socket when the consumer stops early
      }
      const transient = !error || error instanceof SubstrateConnectionError || error instanceof SubstrateTimeoutError;
      failures = accepted ? 0 : failures + 1;
      if (failures >= MAX_CONNECT_FAILURES) throw error;
      let delay = this._http.backoff(Math.max(failures, 1));
      if (error instanceof APIError) delay = this._http.retryDelay(error, failures);
      else if (!transient) throw error;
      if (delay === undefined) throw error;
      if (this.offset > before) continue;
      if (this._deadline !== undefined) delay = Math.min(delay, Math.max(0, this._deadline - Date.now()));
      await sleep(delay);
    }
  }

  _handle(event) {
    switch (event.name) {
      case "output.b64":
      case "output": {
        const raw = event.name === "output" ? unescapeLegacy(event.data) : decodeBase64(event.data);
        this.offset = /^\d+$/.test(event.id) ? Number(event.id) : this.offset + raw.length;
        return raw;
      }
      case "exit": {
        let payload;
        try { payload = JSON.parse(event.data.toString("utf8")); } catch { /* the caller asks for the status */ }
        this.exit = {
          exitCode: Number.isInteger(payload?.exit_code) ? payload.exit_code : undefined,
          state: String(payload?.state ?? ""),
        };
        break;
      }
      case "error":
        throw new StreamProtocolError(`exec stream failed: ${event.data.toString("utf8")}`);
      // "timeout" means the server recycled a long stream: it closes the
      // connection and the loop reconnects. Unknown events are ignored.
    }
    return Buffer.alloc(0);
  }
}

function decodeBase64(data) {
  const text = data.toString("latin1");
  // Buffer.from skips characters it does not know, which would hide damage.
  if (text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    throw new StreamProtocolError("exec stream sent invalid base64");
  }
  return Buffer.from(text, "base64");
}

/** Aborts a connection that stays silent too long or outlives the deadline. */
class ReadTimer {
  constructor(ctrl, timeoutMs, deadline) {
    this._ctrl = ctrl;
    this._timeoutMs = timeoutMs;
    this._deadline = deadline;
    this.fired = false;
  }

  rearm() {
    this.stop();
    const left = this._deadline === undefined ? Infinity : this._deadline - Date.now();
    if (left <= 0) throw new DeadlineExceeded("deadline exceeded");
    this._timer = setTimeout(() => {
      this.fired = true;
      this._ctrl.abort();
    }, Math.min(this._timeoutMs, left));
  }

  stop() { clearTimeout(this._timer); }
}

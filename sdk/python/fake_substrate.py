"""In-process fake of the Substrate API contract, for the SDK tests.

It is deliberately strict: mutating calls without an Idempotency-Key are
refused and replays are answered from a cache, as a real server does.
"""

import base64
import json
import socket
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeExec:
    def __init__(self, log=b"", exit_code=0, state="exited", chunk=32 << 10, cuts=(), statuses=(),
                 finish_after=0.0, wants_stdin=False):
        self.log = log
        self.exit_code = exit_code
        self.state = state
        self.chunk = chunk
        self.cuts = list(cuts)          # cut connection N after cuts[N] bytes
        self.statuses = list(statuses)  # (status, headers) answers before streaming
        self.done_at = time.monotonic() + finish_after
        self.done = threading.Event()
        self.wants_stdin = wants_stdin
        self.stdin = b""
        self.stdin_closed = False
        if not finish_after and not wants_stdin:
            self.done.set()

    def finished(self):
        if not self.wants_stdin and time.monotonic() >= self.done_at:
            self.done.set()
        return self.done.is_set()


class FakeSubstrate:
    def __init__(self):
        self.lock = threading.RLock()
        self.sandboxes = {}
        self.execs = {}
        self.files = {}
        self.ports = {}
        self.replays = {}
        self.requests = []      # (method, path, query dict, headers, body)
        self.faults = []        # callables(handler, method, path) -> bool, True when handled
        self.isolation = "process"
        self.new_state = "running"
        self.new_error = ""
        self.exec_factory = lambda argv: FakeExec()
        self.page_cap = 500
        self.fs_paging = True
        self.events = [{"id": f"ev_{i}", "type": "created"} for i in range(7)]
        self.legacy_stream = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _any(self):
                outer.handle(self)

            do_GET = do_POST = do_PUT = do_DELETE = _any

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def calls(self, method, path):
        return [r for r in self.requests if r[0] == method and r[1] == path]

    # ---- plumbing ----

    def handle(self, h):
        url = urllib.parse.urlsplit(h.path)
        q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        body = h.rfile.read(int(h.headers.get("Content-Length") or 0))
        with self.lock:
            self.requests.append((h.command, url.path, q, dict(h.headers), body))
            for fault in list(self.faults):
                if fault(h, h.command, url.path):
                    return
        if h.command != "GET":
            key = h.headers.get("Idempotency-Key")
            if not key:
                return self.error(h, 400, "idempotency_key_required", "mutating requests require an Idempotency-Key")
            with self.lock:
                prior = self.replays.get((key, url.path))
                if prior is None:
                    prior = (body, self.mutate(h.command, url.path, q, body))
                    if prior[1][0] < 300:
                        self.replays[key, url.path] = prior
                elif prior[0] != body:
                    return self.error(h, 422, "idempotency_key_reused", "same key, different body")
            return self.send(h, *prior[1])
        if url.path.endswith("/stream"):
            return self.stream(h, url.path.split("/")[3], q)
        return self.send(h, *self.get(url.path, q))

    def send(self, h, status, obj, headers=()):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        h.send_response(status)
        h.send_header("Content-Length", str(len(raw)))
        for k, v in headers:
            h.send_header(k, v)
        h.end_headers()
        h.wfile.write(raw)

    def error(self, h, status, code, message, headers=()):
        self.send(h, status, {"code": code, "message": message}, headers)

    @staticmethod
    def drop(h):
        """Reset the connection, as a crashing proxy would."""
        h.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        h.close_connection = True
        h.wfile.flush()
        h.connection.close()

    # ---- behaviour ----

    def mutate(self, method, path, q, body):
        parts = path.split("/")[2:]
        missing = (404, {"code": "not_found", "message": f"no {method} {path}"})
        js = json.loads(body) if body[:1] == b"{" else {}
        if (method, path) == ("POST", "/v1/sandboxes"):
            sid = f"sb_{len(self.sandboxes) + 1}"
            self.sandboxes[sid] = {"id": sid, "state": self.new_state, "error": self.new_error,
                                   "isolation": self.isolation, "external_user_id": js.get("external_user_id", "")}
            return 201, self.sandboxes[sid]
        if (method, path) == ("POST", "/v1/templates"):
            if js.get("rootfs_path") or js.get("kernel_path"):
                return 403, {"code": "host_path_forbidden", "message": "use image"}
            return 201, {"id": "tpl_1", **js}
        if method == "DELETE" and parts[0] == "templates":
            return (204, {}) if parts[1] == "tpl_1" else missing
        if parts[0] == "execs":
            ex = self.execs.get(parts[1])
            if ex is None:
                return missing
            if ex.finished():
                return 409, {"code": "exec_finished", "message": "exec already finished"}
            if method == "DELETE":
                ex.state, ex.exit_code = "killed", 137
                ex.done.set()
                return 202, {"state": "killing"}
            ex.stdin += body
            if q.get("close") == "1":
                ex.stdin_closed = True
                ex.log = str(len(ex.stdin)).encode() + b"\n"
                ex.done.set()
            return 200, {"written": len(body)}
        if parts[0] != "sandboxes" or parts[1] not in self.sandboxes:
            return missing
        action = parts[2] if len(parts) > 2 else ""
        if method == "DELETE" and not action:
            self.sandboxes[parts[1]]["state"] = "destroyed"
            return 202, {"state": "destroying"}
        if action == "exec":
            eid = f"ex_{len(self.execs) + 1}"
            self.execs[eid] = self.exec_factory(js["argv"])
            return 201, {"exec_id": eid, "state": "running"}
        if action == "fs":
            name = urllib.parse.unquote(path.split("/fs", 1)[1])
            if method == "DELETE":
                return (200, {}) if self.files.pop(name, None) is not None else missing
            self.files[name] = (self.files.get(name, b"") if q.get("append") == "true" else b"") + body
            return 201, {"size": len(body)}
        if action == "ports":
            if method == "DELETE":
                return (200, {}) if self.ports.pop(int(parts[3]), None) else missing
            self.ports[js["port"]] = js
            return 201, {"port": js["port"], "url": "http://preview", "public": js["public"], "token": "pt_1"}
        if action == "tokens":
            if method == "DELETE":
                return 204, {}
            return 201, {"token": "tok_1", "scopes": js["scopes"]}
        if action in ("pause", "resume"):
            self.sandboxes[parts[1]]["state"] = {"pause": "paused", "resume": "running"}[action]
            return 200, self.sandboxes[parts[1]]
        if action == "snapshots":
            return 201, {"id": "snap_1", "kind": "user", "lineage": "lin_1"}
        return missing

    def page(self, rows, q, default=100):
        start = int(q.get("cursor") or 0)
        limit = min(int(q.get("limit") or default), self.page_cap)
        out = {"rows": rows[start:start + limit]}
        if start + limit < len(rows):
            out["next_cursor"] = str(start + limit)
        return out

    def get(self, path, q):
        parts = path.split("/")[2:]
        missing = (404, {"code": "not_found", "message": f"no GET {path}"})
        for field, rows in (("sandboxes", list(self.sandboxes.values())), ("events", self.events),
                            ("templates", [{"id": "tpl_1", "name": "demo"}])):
            if path == f"/v1/{field}":
                if q.get("external_user_id"):
                    rows = [r for r in rows if r.get("external_user_id") == q["external_user_id"]]
                page = self.page(rows, q)
                page[field] = page.pop("rows")
                return 200, page
        if path == "/v1/usage":
            return 200, self.page([{"group": f"u{i}"} for i in range(3)], q)
        if path == "/v1/usage/invoice":
            return 200, {"total_cents": 12, "period_start": q.get("from")}
        if parts[0] == "execs" and parts[1] in self.execs:
            ex = self.execs[parts[1]]
            done = ex.finished()
            return 200, {"id": parts[1], "state": ex.state if done else "running", "exit_code": ex.exit_code}
        if parts[0] != "sandboxes" or parts[1] not in self.sandboxes:
            return missing
        if len(parts) == 2:
            return 200, self.sandboxes[parts[1]]
        name = urllib.parse.unquote(path.split("/fs", 1)[1])
        if q.get("list") == "true":
            prefix = name.rstrip("/") + "/"
            names = sorted(f[len(prefix):] for f in self.files if f.startswith(prefix))
            after = q.get("after", "") if self.fs_paging else ""
            left = [n for n in names if n > after]
            limit = min(int(q.get("limit") or 200), self.page_cap)
            return 200, {"entries": [{"name": n, "size": 1, "dir": False} for n in left[:limit]],
                         "truncated": len(left) > limit, "count": len(names)}
        if name not in self.files:
            return missing
        data = self.files[name][int(q.get("offset") or 0):]
        return 200, data[:int(q["length"])] if q.get("length") else data

    def stream(self, h, exec_id, q):
        ex = self.execs[exec_id]
        if ex.statuses:
            status, headers = ex.statuses.pop(0)
            return self.error(h, status, "refused", "stream refused", headers)
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Connection", "close")
        h.end_headers()
        h.close_connection = True
        budget = ex.cuts.pop(0) if ex.cuts else None
        offset = int(q.get("offset") or 0)
        try:
            if ex.finished() or not ex.wants_stdin:
                for event, offset in self.output_events(ex, offset, q):
                    if budget is not None and len(event) >= budget:
                        h.wfile.write(event[:budget])
                        return self.drop(h) if budget % 2 else None
                    budget = budget - len(event) if budget is not None else None
                    h.wfile.write(event)
            h.wfile.flush()
            while not ex.finished():
                ex.done.wait(0.02)
            if ex.wants_stdin:
                for event, offset in self.output_events(ex, offset, q):
                    h.wfile.write(event)
            exit_event = (f'id: {offset}\nevent: exit\ndata: {{"exit_code":{ex.exit_code},'
                          f'"state":"{ex.state}"}}\n\n').encode()
            h.wfile.write(exit_event if budget is None else exit_event[:budget])
        except OSError:
            pass  # the client hung up

    def output_events(self, ex, offset, q):
        while offset < len(ex.log):
            raw = ex.log[offset:offset + ex.chunk]
            offset += len(raw)
            if q.get("encoding") == "base64" and not self.legacy_stream:
                yield b": ping\n\nevent: output.b64\nid: %d\ndata: %s\n\n" % (offset, base64.b64encode(raw)), offset
            else:
                text = raw.replace(b"\n", b"\\n").replace(b"\r", b"\\r")
                yield b"id: %d\nevent: output\ndata: %s\n\n" % (offset, text), offset

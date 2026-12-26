"""Unit tests against an in-process fake server. Run: python3 test_sdk.py"""

import datetime
import json
import os
import pathlib
import re
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import substrate  # noqa: E402
from fake_substrate import FakeExec, FakeSubstrate  # noqa: E402
from substrate import Substrate  # noqa: E402


class SDKTest(unittest.TestCase):
    def setUp(self):
        self.srv = FakeSubstrate()
        self.addCleanup(self.srv.close)
        self.c = Substrate(self.srv.url, "sk_test")
        self.c._http.retry_base_delay = 0.01
        self.sb = self.c.sandboxes.create(template_name="demo")

    def run_exec(self, fake, **kw):
        self.srv.exec_factory = lambda argv: fake
        return self.sb.exec(["x"], **kw)

    def fault_once(self, method, path, action):
        state = {"left": 1}

        def fault(h, m, p):
            if state["left"] and (m, p) == (method, path):
                state["left"] -= 1
                return action(h)
            return False
        self.srv.faults.append(fault)


class ExecTests(SDKTest):
    VECTORS = {
        "every byte": bytes(range(256)) * 3,
        "literal escapes": rb'{"a":"x\ny\r"} C:\new\readme \\n',
        "split multibyte": b"a" + "\u00e9".encode() * 40000,
        "newlines": b"\n" * 100000 + b"END",
        "empty": b"",
    }

    def test_output_is_lossless(self):
        for name, log in self.VECTORS.items():
            with self.subTest(name):
                r = self.run_exec(FakeExec(log))
                self.assertEqual(r.output_bytes, log)
                self.assertEqual(r.output, log.decode("utf-8", "replace"))
                self.assertTrue(r.ok)

    def test_callbacks_get_whole_characters_and_raw_bytes(self):
        log = b"a" + "\u00e9\U0001f600".encode() * 50
        text, raw = [], []
        self.run_exec(FakeExec(log, chunk=7), on_output=text.append, on_output_bytes=raw.append)
        self.assertEqual("".join(text), log.decode())
        self.assertEqual(b"".join(raw), log)

    def test_cut_at_every_byte_loses_and_repeats_nothing(self):
        log = b"first\nsecond \xff\\n"
        size = 240  # longer than the whole stream
        for cut in range(size):
            r = self.run_exec(FakeExec(log, exit_code=3, chunk=9, cuts=[cut]))
            self.assertEqual((cut, r.output_bytes, r.exit_code), (cut, log, 3))

    def test_exit_code_and_state(self):
        r = self.run_exec(FakeExec(exit_code=3))
        self.assertEqual((r.exit_code, r.ok, r.killed), (3, False, False))
        r = self.run_exec(FakeExec(exit_code=0, state="killed"))
        self.assertEqual((r.ok, r.killed), (False, True))

    def test_servers_without_base64_still_work(self):
        self.srv.legacy_stream = True
        self.assertEqual(self.run_exec(FakeExec(b"hi\r\nthere\n")).output, "hi\r\nthere\n")

    def test_timeout_is_enforced_and_kills(self):
        fake = FakeExec(b"partial", finish_after=20)
        started = time.monotonic()
        with self.assertRaises(substrate.ExecTimeoutError) as cm:
            self.run_exec(fake, timeout=0.4)
        self.assertLess(time.monotonic() - started, 3)
        e = cm.exception
        self.assertEqual((e.output, e.offset, e.killed), ("partial", 7, True))
        self.assertTrue(e.exec_id.startswith("ex_"))
        self.assertEqual(fake.state, "killed")
        self.assertIsInstance(e, TimeoutError)

    def test_timeout_can_leave_the_process_running(self):
        fake = FakeExec(finish_after=20)
        with self.assertRaises(substrate.ExecTimeoutError) as cm:
            self.run_exec(fake, timeout=0.2, kill_on_timeout=False)
        self.assertFalse(cm.exception.killed)
        self.assertEqual(fake.state, "exited")
        fake.done.set()

    def test_silence_longer_than_the_read_timeout_is_not_an_error(self):
        self.c._http.timeout = 0.2
        r = self.run_exec(FakeExec(b"x\n", finish_after=0.9), timeout=10)
        self.assertEqual((r.output, r.exit_code), ("x\n", 0))

    def test_refused_stream_reports_the_real_error_once(self):
        with self.assertRaises(substrate.AuthenticationError) as cm:
            self.run_exec(FakeExec(statuses=[(401, ())] * 5), timeout=5)
        self.assertEqual(cm.exception.exec_id, "ex_1")
        self.assertEqual(len(self.srv.calls("GET", "/v1/execs/ex_1/stream")), 1)

    def test_busy_stream_backs_off_as_told(self):
        started = time.monotonic()
        r = self.run_exec(FakeExec(b"ok", statuses=[(429, [("Retry-After", "1")]), (503, ())]))
        self.assertEqual(r.output, "ok")
        self.assertGreaterEqual(time.monotonic() - started, 1)

    def test_stdin_is_sent_whole_and_closed(self):
        data = b"z" * ((1 << 20) + 5)
        r = self.run_exec(FakeExec(wants_stdin=True), stdin=data)
        self.assertEqual(r.output, f"{len(data)}\n")

    def test_stdin_to_a_finished_process_is_ignored(self):
        self.assertTrue(self.run_exec(FakeExec(), stdin="unread").ok)

    def test_exec_handle(self):
        self.srv.exec_factory = lambda argv: FakeExec(wants_stdin=True)
        p = self.sb.exec_start(["wc", "-c"], tty=True)
        self.assertEqual(p.status()["state"], "running")
        p.write_stdin("hello")
        p.close_stdin()
        self.assertEqual(b"".join(p.stream()), b"5\n")
        self.assertEqual(self.c.exec(p.id).wait(timeout=5).output, "5\n")
        p.kill()  # already finished: not an error
        with self.assertRaises(TypeError):
            self.sb.exec("ls -l")


class HTTPTests(SDKTest):
    def test_every_mutation_sends_a_key_and_works(self):
        sb = self.sb
        sb.write("/tmp/x", "ab")
        sb.write("/tmp/x", b"c", append=True)
        self.assertEqual(sb.read("/tmp/x"), b"abc")
        self.assertEqual(sb.read("/tmp/x", offset=1, length=1), b"b")
        sb.remove("/tmp/x")
        self.assertEqual(sb.expose_port(8000)["token"], "pt_1")
        sb.close_port(8000)
        self.assertEqual(sb.mint_token(["exec"]), "tok_1")
        self.assertIsNone(sb.revoke_tokens())
        sb.pause()
        self.assertEqual(sb.state, "paused")
        sb.resume()
        self.assertEqual(sb.snapshot()["id"], "snap_1")
        self.assertEqual(self.c.templates.create("t", image="base")["image"], "base")
        with self.assertRaises(substrate.PermissionDeniedError):
            self.c.templates.create("t", rootfs_path="/etc")
        self.assertIsNone(self.c.templates.delete("tpl_1"))
        with self.assertRaises(substrate.NotFoundError):
            self.c.templates.delete("tpl_9")
        sb.destroy()
        with self.assertRaises(substrate.SandboxStartError):
            sb.wait(timeout=5)

    def test_lost_response_is_retried_with_the_same_key(self):
        def commit_then_drop(h):
            n = len(self.srv.requests)
            key, body = h.headers["Idempotency-Key"], self.srv.requests[n - 1][4]
            self.srv.replays[key, "/v1/sandboxes"] = (body, self.srv.mutate("POST", "/v1/sandboxes", {}, body))
            self.srv.drop(h)
            return True
        self.fault_once("POST", "/v1/sandboxes", commit_then_drop)
        before = len(self.srv.sandboxes)
        self.c.sandboxes.create(template_name="demo")
        self.assertEqual(len(self.srv.sandboxes), before + 1)
        keys = [r[3]["Idempotency-Key"] for r in self.srv.calls("POST", "/v1/sandboxes")[1:]]
        self.assertEqual(len(keys), 2)
        self.assertEqual(keys[0], keys[1])

    def test_separate_calls_use_separate_keys(self):
        self.c.sandboxes.create(template_name="demo")
        self.assertEqual(len(self.srv.sandboxes), 2)
        self.c.sandboxes.create(template_name="demo", idempotency_key="mine")
        self.c.sandboxes.create(template_name="demo", idempotency_key="mine")
        self.assertEqual(len(self.srv.sandboxes), 3)

    def test_retry_after_is_honoured(self):
        def busy(h):
            self.srv.error(h, 429, "rate_limited", "slow down", [("Retry-After", "1")])
            return True
        self.fault_once("POST", "/v1/sandboxes", busy)
        started = time.monotonic()
        self.c.sandboxes.create(template_name="demo")
        self.assertGreaterEqual(time.monotonic() - started, 1)

    def test_in_progress_waits_beyond_max_retries(self):
        left = [5]

        def in_progress(h, m, p):
            if (m, p) == ("POST", "/v1/sandboxes") and left[0]:
                left[0] -= 1
                self.srv.error(h, 409, "idempotency_in_progress", "wait", [("Retry-After", "0")])
                return True
            return False
        self.srv.faults.append(in_progress)
        self.c.sandboxes.create(template_name="demo")
        self.assertEqual(left[0], 0)

    def test_append_is_not_repeated_after_an_ambiguous_failure(self):
        def drop(h):
            self.srv.drop(h)
            return True
        self.fault_once("PUT", "/v1/sandboxes/sb_1/fs/log", drop)
        with self.assertRaises(substrate.SubstrateConnectionError):
            self.sb.write("/log", "x", append=True)
        self.assertEqual(len(self.srv.calls("PUT", "/v1/sandboxes/sb_1/fs/log")), 1)

    def test_error_types(self):
        cases = [(401, "unauthorized", substrate.AuthenticationError), (402, "quota_exceeded", substrate.QuotaExceededError),
                 (403, "forbidden", substrate.PermissionDeniedError), (404, "not_found", substrate.NotFoundError),
                 (409, "conflict", substrate.ConflictError), (429, "rate_limited", substrate.RateLimitError),
                 (429, "quota_exceeded", substrate.QuotaExceededError), (500, "internal", substrate.APIError)]
        self.c._http.max_retries = 0
        for status, code, want in cases:
            with self.subTest(status=status, code=code):
                self.fault_once("GET", "/v1/templates", lambda h: self.srv.send(
                    h, status, {"code": code, "message": "m", "fix": "f"}, [("X-Request-Id", "req_1")]) or True)
                with self.assertRaises(want) as cm:
                    self.c.templates.list()
                e = cm.exception
                self.assertEqual((type(e), e.status, e.code, e.message, e.fix, e.request_id),
                                 (want, status, code, "m", "f", "req_1"))

    def test_unusual_error_bodies(self):
        for body in (b"<html>bad gateway</html>", b"[1]", b"\xff\xfe", b""):
            with self.subTest(body):
                self.fault_once("GET", "/v1/templates", lambda h: self.srv.send(h, 500, body) or True)
                with self.assertRaises(substrate.APIError) as cm:
                    self.c.templates.list()
                self.assertTrue(cm.exception.message)

    def test_redirects_do_not_leak_the_key(self):
        other = FakeSubstrate()
        self.addCleanup(other.close)
        self.fault_once("GET", "/v1/templates", lambda h: self.srv.send(
            h, 302, b"", [("Location", other.url + "/v1/templates")]) or True)
        with self.assertRaises(substrate.APIError):
            self.c.templates.list()
        self.assertEqual(other.requests, [])

    def test_connection_refused(self):
        self.srv.close()
        with self.assertRaises(ConnectionError):
            self.c.templates.list()

    def test_user_agent(self):
        self.assertEqual(self.srv.requests[0][3]["User-Agent"], f"substrate-python/{substrate.__version__}")


class SandboxTests(SDKTest):
    def test_create_passes_everything_through(self):
        self.srv.isolation = "hv"
        self.c.sandboxes.create(template_id="tpl_1", isolation="hv", project_id="p", ttl_absolute_secs=60,
                                region="eu", ttl_idle_secs=5, mem_mib=256, vcpus=2, env={"A": "b"})
        self.assertEqual(json.loads(self.srv.calls("POST", "/v1/sandboxes")[-1][4]), {
            "template_id": "tpl_1", "isolation": "hv", "project_id": "p", "ttl_absolute_secs": 60,
            "region": "eu", "ttl_idle_secs": 5, "mem_mib": 256, "vcpus": 2, "env": {"A": "b"}})
        with self.assertRaises(TypeError):
            self.c.sandboxes.create(template_name="demo", isolatoin="hv")

    def test_downgraded_isolation_is_refused_and_cleaned_up(self):
        with self.assertRaisesRegex(substrate.SandboxError, "isolation 'hv'"):
            self.c.sandboxes.create(template_name="demo", isolation="hv")
        self.assertEqual(self.srv.sandboxes["sb_2"]["state"], "destroyed")

    def test_failed_start_is_reported_at_once(self):
        self.srv.new_state, self.srv.new_error = "error", "shim socket never appeared"
        started = time.monotonic()
        with self.assertRaises(substrate.SandboxStartError) as cm:
            self.c.sandboxes.create(template_name="demo")
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(cm.exception.server_error, "shim socket never appeared")
        self.assertEqual(cm.exception.sandbox.id, "sb_2")

    def test_wait_follows_a_slow_start(self):
        self.srv.new_state = "creating"
        sb = self.c.sandboxes.create(template_name="demo", wait=False)
        with self.assertRaises(substrate.WaitTimeoutError):
            sb.wait(timeout=0.2)
        threading.Timer(0.2, lambda: self.srv.sandboxes[sb.id].update(state="running")).start()
        self.assertEqual(sb.wait(timeout=5).state, "running")

    def test_wait_stops_on_auth_errors(self):
        self.fault_once("GET", "/v1/sandboxes/sb_1", lambda h: self.srv.error(h, 401, "unauthorized", "no") or True)
        with self.assertRaises(substrate.AuthenticationError):
            self.sb.wait(timeout=5)

    def test_lists_follow_cursors(self):
        self.srv.page_cap = 2
        for _ in range(4):
            self.c.sandboxes.create(template_name="demo")
        self.assertEqual([s.id for s in self.c.sandboxes.list()], [f"sb_{i}" for i in range(1, 6)])
        self.assertEqual(len(self.c.events(limit=None)), 7)
        self.assertEqual(len(self.c.events(limit=3)), 3)
        self.assertEqual(len(self.c.usage()), 3)
        self.assertEqual(self.c.templates.list()[0]["name"], "demo")

    def test_directory_listing(self):
        for i in range(7):
            self.sb.write(f"/d/f{i}", "x")
        self.srv.page_cap = 3
        listing = self.sb.list("/d")
        self.assertEqual([e["name"] for e in listing], [f"f{i}" for i in range(7)])
        self.assertEqual((listing.truncated, listing.total), (False, 7))
        self.srv.fs_paging = False  # an older server repeats page one forever
        listing = self.sb.list("/d/")
        self.assertEqual((len(listing), listing.truncated, listing.total), (3, True, 7))

    def test_values_are_escaped(self):
        for user in ("a+b@x.io", "bob smith", "x&state=running", "\u00e9"):
            self.c.sandboxes.create(template_name="demo", external_user_id=user)
            self.assertEqual(len(self.c.sandboxes.list(external_user_id=user)), 1, user)
        self.sb.write("/tmp/d#1/what?.txt", "x")
        self.assertEqual(self.sb.list("/tmp/d#1")[0]["name"], "what?.txt")

    def test_bad_paths_and_ids_never_reach_the_server(self):
        before = len(self.srv.requests)
        for path in ("relative", "", "/a/../b", "/..", "/dir/"):
            with self.assertRaises(ValueError):
                self.sb.remove(path)
        with self.assertRaises(ValueError):
            self.c.sandboxes.get("..")
        self.assertEqual(len(self.srv.requests), before)

    def test_reporting_parameters(self):
        when = datetime.datetime(2026, 1, 2, tzinfo=datetime.timezone.utc)
        self.c.usage(from_=when, to=5)
        self.assertEqual(self.srv.requests[-1][2]["from"], "1767312000000")
        self.assertEqual(self.c.invoice(from_=when)["period_start"], "2026-01-02T00:00:00Z")
        self.c.events(type="created", after=when, sandbox_id="a&b")
        self.assertEqual(self.srv.requests[-1][2]["sandbox_id"], "a&b")
        with self.assertRaises(ValueError):
            self.c.usage(from_=datetime.datetime(2026, 1, 2))

    def test_sandbox_token_client(self):
        c = Substrate.for_sandbox(self.srv.url, "tok_1")
        self.assertTrue(c.sandbox("sb_1").exec(["x"]).ok)
        self.assertEqual(self.srv.requests[-1][3]["Authorization"], "Bearer tok_1")


class ParityTest(unittest.TestCase):
    """Every tenant route in openapi.yaml must have a method in this SDK."""

    def test_openapi_coverage(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        spec = root / "docs" / "openapi.yaml"
        if not spec.exists():
            self.skipTest("not running inside the repository")
        mapping = json.loads((root / "sdk" / "parity.json").read_text())
        path = None
        for line in spec.read_text().splitlines():
            m = re.match(r"^  (/\S*):", line)
            if m:
                path = m.group(1)
            elif not line.startswith(" "):
                path = None
            m = re.match(r"^    (get|post|put|delete|patch):", line)
            if m and path and not re.match(r"/v1/(admin|nodes?)\b|(?!/v1/)", path):
                self.assertIn(f"{m.group(1).upper()} {path}", mapping)
        for route, langs in mapping.items():
            cls, name = langs["python"].split(".")
            self.assertTrue(callable(getattr(getattr(substrate, cls), name, None)), f"{route}: {langs['python']}")


if __name__ == "__main__":
    unittest.main()

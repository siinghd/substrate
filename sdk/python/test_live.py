"""Conformance test against a real server. Opt-in:

    SUBSTRATE_URL=http://localhost:8080 SUBSTRATE_KEY=sk_... python3 test_live.py
"""

import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from substrate import NotFoundError, Substrate, SandboxStartError  # noqa: E402

URL, KEY = os.environ.get("SUBSTRATE_URL"), os.environ.get("SUBSTRATE_KEY")
TEMPLATE = os.environ.get("SUBSTRATE_TEMPLATE", "demo")


@unittest.skipUnless(URL and KEY, "set SUBSTRATE_URL and SUBSTRATE_KEY")
class LiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = Substrate(URL, KEY)
        cls.user = f"conformance+{uuid.uuid4()}"
        cls.sb = cls.client.sandboxes.create(template_name=TEMPLATE, external_user_id=cls.user)
        cls.addClassCleanup(cls.sb.destroy)

    def test_binary_output_and_exit_code(self):
        script = r"printf '\000\377\376\r\n'; printf '%s' 'C:\new\readme'; exit 3"
        r = self.sb.exec(["sh", "-c", script])
        self.assertEqual(r.output_bytes, b"\0\xff\xfe\r\n" + rb"C:\new\readme")
        self.assertEqual(r.exit_code, 3)

    def test_large_output(self):
        r = self.sb.exec(["sh", "-c", "head -c 200000 /dev/zero | tr '\\0' '\\n'; printf END"])
        self.assertEqual(r.output_bytes, b"\n" * 200000 + b"END")

    def test_stdin_close(self):
        self.assertEqual(self.sb.exec(["wc", "-c"], stdin="hello", timeout=20).output.strip(), "5")

    def test_kill(self):
        p = self.sb.exec_start(["sleep", "60"])
        p.kill()
        self.assertTrue(p.wait(timeout=20).killed)

    def test_files(self):
        data = bytes(range(256))
        base = f"/tmp/conf-{uuid.uuid4().hex}"
        self.sb.write(f"{base}/a b#1.bin", data)
        self.sb.write(f"{base}/a b#1.bin", b"!", append=True)
        self.assertEqual(self.sb.read(f"{base}/a b#1.bin"), data + b"!")
        self.assertEqual([e["name"] for e in self.sb.list(base)], ["a b#1.bin"])
        self.sb.remove(f"{base}/a b#1.bin")
        with self.assertRaises(NotFoundError):
            self.sb.read(f"{base}/a b#1.bin")

    def test_ports(self):
        self.assertTrue(self.sb.expose_port(8000)["url"])
        self.sb.close_port(8000)

    def test_token(self):
        scoped = Substrate.for_sandbox(URL, self.sb.mint_token(["exec"], 60)).sandbox(self.sb.id)
        self.assertEqual(scoped.exec(["echo", "hi"]).output, "hi\n")

    def test_pagination_and_destroy(self):
        other = self.client.sandboxes.create(template_name=TEMPLATE, external_user_id=self.user)
        try:
            found = {s.id for s in self.client.sandboxes.iter(external_user_id=self.user, page_size=1)}
            self.assertEqual(found, {self.sb.id, other.id})
        finally:
            other.destroy()
        try:
            other.wait(["destroyed"], timeout=30)
        except (NotFoundError, SandboxStartError) as e:
            self.assertIsInstance(e, NotFoundError, e)


if __name__ == "__main__":
    unittest.main()

"""Python SDK against the node at SUBSTRATE_URL."""
import os

from substrate import APIError, Substrate

client = Substrate(os.environ["SUBSTRATE_URL"], os.environ["SUBSTRATE_KEY"])
sb = client.sandboxes.create(template_name="demo", external_user_id="conformance")
try:
    r = sb.exec(["sh", "-c", r"printf 'one\n\ntwo\\n'; exit 3"])
    assert r.exit_code == 3, r.exit_code
    assert r.output == "one\n\ntwo\\n", repr(r.output)

    path, data = "/workspace/a b?#.bin", bytes(range(256))
    sb.write(path, data)
    assert sb.read(path) == data
    assert "a b?#.bin" in [e["name"] for e in sb.list("/workspace")]
    sb.remove(path)
    try:
        sb.read(path)
    except APIError as e:
        assert e.status == 404, e
    else:
        raise AssertionError("the file is still there after remove()")
    assert sb.id in [s.id for s in client.sandboxes.list(external_user_id="conformance")]
finally:
    sb.destroy()

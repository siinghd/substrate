# Substrate Python SDK

Create sandboxes, run commands in them and move files, from Python 3.9 or
newer. No dependencies.

```sh
pip install ./sdk/python      # from a checkout
```

The distribution is called `substrate-sdk`; the module is `substrate`.

```python
from substrate import Substrate

client = Substrate("http://localhost:8080", "sk_...")
sb = client.sandboxes.create(template_name="demo", external_user_id="user-42")

r = sb.exec(["bash", "-lc", "make test"], timeout=600, on_output=print)
print(r.exit_code, r.ok)

sb.exec(["tar", "x", "-C", "/work"], stdin=open("src.tar", "rb").read())
sb.write("/work/config.json", "{}")
data = sb.read("/work/result.bin")
print(sb.expose_port(8000)["url"])
sb.destroy()
```

## Running commands

- `exec()` waits for the command. `r.output_bytes` holds exactly what it
  wrote (stdout and stderr together); `r.output` is the same as text.
- After `timeout` seconds (default 120, `None` for no limit) the command is
  killed and `ExecTimeoutError` raised, with the partial output attached. Pass
  `kill_on_timeout=False` to let it run on.
- `stdin=` sends input and closes it. Without it stdin stays open, so a
  command that reads to end of input will wait.
- `exec_start()` returns a handle at once: `stream()`, `wait()`, `status()`,
  `write_stdin()`, `close_stdin()`, `kill()`. Use `client.exec(exec_id)` to
  pick one up later.

## Errors and retries

Everything raised derives from `SubstrateError`. `APIError` carries `status`,
`code`, `message`, `fix` and `request_id`, with subclasses such as
`NotFoundError`, `RateLimitError` and `QuotaExceededError`.

Connection errors, 429, 502, 503 and 504 are retried twice (`max_retries`),
honouring `Retry-After`. All attempts of one call share an idempotency key, so
a retry cannot create a second sandbox. To make a call repeatable across
processes, pass your own `idempotency_key`. Appending to a file is not retried
after an ambiguous failure.

`create(isolation="hv")` raises `SandboxError` rather than hand you a sandbox
with a weaker tier.

## Tokens for end users

```python
token = sb.mint_token(scopes=["exec", "fs"], ttl_secs=3600)
Substrate.for_sandbox(url, token).sandbox(sb.id).exec(["ls"])
sb.revoke_tokens()  # every token of this sandbox stops working
```

## Tests

```sh
python3 test_sdk.py                  # against an in-process fake
python3 test_package.py              # build the wheel, install it, import it
SUBSTRATE_URL=... SUBSTRATE_KEY=... python3 test_live.py
```

`test_live.py` creates and destroys real sandboxes from the template named by
`SUBSTRATE_TEMPLATE` (default `demo`).

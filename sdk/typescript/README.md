# Substrate TypeScript SDK

Create sandboxes, run commands in them and move files, from Node 18 or newer.
No dependencies; types included.

```sh
npm install ./sdk/typescript      # from a checkout
```

```ts
import Substrate from "@substrate-sh/sdk";

const client = new Substrate("http://localhost:8080", "sk_...");
const sb = await client.sandboxes.create({ templateName: "demo", externalUserId: "user-42" });

const r = await sb.exec(["bash", "-lc", "make test"], {
  timeoutMs: 600_000,
  onOutput: (text) => process.stdout.write(text),
});
console.log(r.exitCode, r.ok);

await sb.exec(["tar", "x", "-C", "/work"], { stdin: tarball });
await sb.write("/work/config.json", "{}");
const data = await sb.read("/work/result.bin");
console.log((await sb.exposePort(8000)).url);
await sb.destroy();
```

## Running commands

- `exec()` waits for the command. `r.outputBytes` holds exactly what it wrote
  (stdout and stderr together); `r.output` is the same as text.
- After `timeoutMs` (default 120000, `Infinity` for no limit) the command is
  killed and `ExecTimeoutError` thrown, with the partial output attached. Pass
  `killOnTimeout: false` to let it run on.
- `stdin` sends input and closes it. Without it stdin stays open, so a command
  that reads to end of input will wait.
- `execStart()` returns a handle at once: `stream()`, `wait()`, `status()`,
  `writeStdin()`, `closeStdin()`, `kill()`. Use `client.exec(execId)` to pick
  one up later.

## Errors and retries

Everything thrown on purpose derives from `SubstrateError`. `APIError` carries
`status`, `code`, `serverMessage`, `fix` and `requestId`, with subclasses such
as `NotFoundError`, `RateLimitError` and `QuotaExceededError`.

Connection errors, 429, 502, 503 and 504 are retried twice (`maxRetries`),
honouring `Retry-After`. All attempts of one call share an idempotency key, so
a retry cannot create a second sandbox. To make a call repeatable across
processes, pass your own `idempotencyKey`. Appending to a file is not retried
after an ambiguous failure.

`create({ isolation: "hv" })` throws `SandboxError` rather than hand you a
sandbox with a weaker tier. Unknown options throw `TypeError`.

## Tokens for end users

```ts
const token = await sb.mintToken(["exec", "fs"], 3600);
await Substrate.forSandbox(url, token).sandbox(sb.id).exec(["ls"]);
await sb.revokeTokens(); // every token of this sandbox stops working
```

## Tests

```sh
npm test                    # against an in-process fake, nothing to install
npm run test:package        # pack, install the tarball, import it
npm install && npm run typecheck
SUBSTRATE_URL=... SUBSTRATE_KEY=... npm run test:live
```

`test:live` creates and destroys real sandboxes from the template named by
`SUBSTRATE_TEMPLATE` (default `demo`).

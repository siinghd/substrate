# Substrate Go SDK

Create sandboxes, run commands in them and move files. Standard library only.

```sh
go get github.com/substrate-sh/substrate/sdk/go
```

```go
c, err := substrate.New("http://localhost:8080", os.Getenv("SUBSTRATE_KEY"))
sb, err := c.Sandboxes().Create(ctx, substrate.CreateOptions{TemplateName: "demo"})

res, err := c.Run(ctx, sb.ID, []string{"bash", "-lc", "make test"}, substrate.ExecOptions{
	Timeout:  10 * time.Minute,
	OnOutput: func(b []byte) error { _, err := os.Stdout.Write(b); return err },
})
fmt.Println(res.ExitCode, res.OK())

err = c.FsWrite(ctx, sb.ID, "/work/config.json", []byte("{}"))
port, err := c.ExposePort(ctx, sb.ID, 8000, false)
err = c.Sandboxes().Delete(ctx, sb.ID)
```

`example_test.go` holds a complete program that is compiled with the tests.

## Running commands

- `Run` waits for the command. `res.Output` holds exactly the bytes it wrote,
  stdout and stderr together.
- `Timeout` kills the command and returns `*ExecTimeoutError` with the partial
  output. `LeaveRunning` lets it run on. Without a timeout only `ctx` limits
  the wait; cancelling `ctx` stops waiting but does not kill the command.
- `Stdin` is copied to the command and then closed. When it is nil, stdin stays
  open and a command that reads to end of input will wait.
- `StartExec` returns a handle at once: `Stream`, `Wait`, `Status`,
  `WriteStdin`, `Kill`. Use `c.ExecByID` to pick one up later.

## Tokens for end users

`MintToken` returns a token that reaches one sandbox only. `RevokeTokens` ends
every token of a sandbox before they expire; it needs an API key.

## Errors and retries

`*APIError` carries `Status`, `Code`, `Message`, `Fix` and `RequestID`. Use
`errors.Is` with `ErrNotFound`, `ErrRateLimited`, `ErrQuotaExceeded`,
`ErrTimeout`, `ErrConnection` and so on.

Connection errors, timeouts, 429, 502, 503 and 504 are retried twice
(`MaxRetries`), honouring `Retry-After`. All attempts of one call share an
idempotency key, so a retry cannot create a second sandbox. To make a call
repeatable across processes, set `IdempotencyKey`. `FsAppend` is not retried
after an ambiguous failure.

`CreateOptions.Isolation` is a requirement: `Create` returns an error rather
than a sandbox with a weaker tier.

## Tests

```sh
go test ./...
SUBSTRATE_URL=... SUBSTRATE_KEY=... go test -run Live ./...
```

The live test creates and destroys real sandboxes from the template named by
`SUBSTRATE_TEMPLATE` (default `demo`).

`cmd/subctl/internal/substrate` is a copy of this package. After a change, run
`go generate ./cmd/subctl` from the repository root.

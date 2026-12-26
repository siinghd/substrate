# subctl

Command line client for Substrate.

```sh
go install ./cmd/subctl
export SUBSTRATE_URL=http://localhost:8080 SUBSTRATE_KEY=sk_...
subctl help
```

`subctl admin ...` is for operators. It takes the admin key from
`SUBSTRATE_ADMIN_KEY` only, never from a flag, and does not use `SUBSTRATE_KEY`.
Commands that create a key or token print the secret once; `--quiet` prints nothing
else.

A node of a fleet has a certificate from its cell's private CA. Name that CA's
certificate, `node-ca.crt`, in `SUBSTRATE_CA_CERT` to talk to such a node directly.
It is trusted in addition to the system's CAs.

`subctl exec` exits with the remote command's own exit code. Other codes:

| Code | Meaning |
|---|---|
| 1 | A command other than `exec` failed |
| 2 | Unknown command, flag or argument |
| 124 | `exec` timed out; the remote command was killed |
| 125 | `exec` could not run or follow the command |
| 130 | Interrupted; the remote command was killed |
| 137 | The remote command was killed |

`internal/substrate` is a copy of the Go SDK. After changing `sdk/go`, run
`go generate ./cmd/subctl`; a test fails when they differ.

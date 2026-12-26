# Substrate MCP server

Gives any MCP client sandboxes to run commands in, edit files and open preview
ports. It is a stateless layer over the Substrate REST API and needs Node 20 or
newer.

## Desktop clients (stdio)

```sh
npm install -g --install-links ./mcp      # from a checkout
```

Without `--install-links` npm only links to the checkout and leaves out the
dependencies, and the server does not start.

```json
{
  "mcpServers": {
    "substrate": {
      "command": "substrate-mcp",
      "env": { "SUBSTRATE_URL": "http://localhost:8080", "SUBSTRATE_TOKEN": "<sandbox token or API key>" }
    }
  }
}
```

## Shared server (HTTP)

```sh
SUBSTRATE_URL=http://localhost:8080 substrate-mcp serve
```

| Path | |
|---|---|
| `/mcp` | MCP over Streamable HTTP, `POST` only, with a bearer token |
| `/healthz` | Health check, no token |
| `/.well-known/oauth-protected-resource` | OAuth protected-resource metadata |

The server stores no credentials: each request's bearer token goes to the API,
which decides what it may do. There are no protocol sessions, so replicas need
no sticky routing. It speaks plain HTTP; put TLS in front of it before you
listen on anything but loopback. On `SIGTERM` it stops accepting requests and
gives running calls 25 seconds to finish.

| Variable | Default | |
|---|---|---|
| `SUBSTRATE_URL` | `http://localhost:8080` | API base URL |
| `SUBSTRATE_TIMEOUT_MS` | `30000` | Limit for one API call |
| `SUBSTRATE_TOKEN` | | Credential in stdio mode |
| `MCP_HOST` | `127.0.0.1` | Address to listen on |
| `MCP_PORT` | `8420` | Port to listen on |
| `MCP_PUBLIC_URL` | the listening address | URL clients use, for the metadata |
| `MCP_AUTHORIZATION_SERVERS` | | OAuth issuers to advertise, comma-separated |

This server does not issue or check OAuth tokens. Set
`MCP_AUTHORIZATION_SERVERS` only if your API accepts tokens from those issuers.

## Tools

| Tool | Token scope |
|---|---|
| `sandbox_exec`, `sandbox_exec_status`, `sandbox_exec_stdin`, `sandbox_exec_kill` | `exec` |
| `sandbox_fs_read`, `sandbox_fs_write` | `fs` |
| `sandbox_port_expose`, `sandbox_port_close` | `ports` |
| `sandbox_create`, `sandbox_pause`, `sandbox_resume`, `sandbox_destroy` | API key only |

A client connected with a sandbox token is shown only the tools its scopes
allow. For an agent working for one end user, prefer such a token to an API
key.

- `sandbox_exec` answers within about 10 seconds. A command that takes longer
  comes back as `state: running` with an `exec_id` and a `next_offset` for
  `sandbox_exec_status`.
- Output and files are cut at a stated size, and the answer says how to get the
  rest. Offsets count bytes.
- `request_id` on `sandbox_create` and `sandbox_exec` makes a repeated call
  return the first one's sandbox or command.

## Development

```sh
npm ci
npm test                 # against an in-process fake API
npm run test:package     # pack, install and run
SUBSTRATE_URL=... SUBSTRATE_KEY=... npm run test:live
```

`src/http.mjs` and `src/sse.mjs` are copies of the TypeScript SDK's files; a
test fails when they differ.

Apache-2.0.

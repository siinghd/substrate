# Substrate — multi-tenant micro-VM sandbox platform

A platform that lets customers programmatically create, run, pause, and destroy
isolated compute sandboxes for their end users: a node agent, a control plane for
several nodes, guest agents, SDKs, a CLI and an MCP server. Open-core + hosted
service; the hosted part does not exist yet.

> [!WARNING]
> **Not production-proven.** No production use is known, no outsider has
> reviewed its security, and before 1.0 any release may break compatibility. How
> far each isolation tier has been tested differs a lot:
>
> | tier | status |
> |---|---|
> | `kernel` (gVisor) | The one to use. Its driver and network rules pass their tests with real sandboxes on one arm64 Linux machine. A complete node, installed as documented, ran **once**, by hand on that machine and without systemd. It has not been tested under its systemd unit, nor on amd64. |
> | `hv` (Firecracker) | **Experimental. Has never started a real microVM**, only test doubles. `noded` refuses it unless you acknowledge that in the config. |
> | `process` | Development only. **No isolation at all.** The whole stack is tested end to end on it. |
>
> [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) lists everything that is untested or
> missing. Read it before you run code from strangers.

> "Substrate" is a working codename only.

## Status

- **Isolation**: a `VMDriver` interface with three drivers, and no silent fallback
  from one to another. gVisor needs no KVM; it
  pauses sandboxes to disk and resumes them with their processes, also over a restart
  of the node, but takes no snapshots. The
  Firecracker driver has jailer, pause, snapshots, and a protocol that gives every
  restored guest a new identity, all of it unvalidated.
- **Networking**: a namespace, a /30 and nftables rules per sandbox. Cloud metadata,
  private networks, the host and outbound mail are blocked. Bandwidth limits, egress
  allowlist by address, monthly egress quotas.
- **Node**: one binary with a REST API, preview URLs, SQLite, verified backups with
  a restore command, usage metering, plans and invoices. No payment processor.
- **Control plane**: the cell, on Postgres. Nodes join with one-time tokens and
  mutual TLS. It fills one node before it uses the next, and keeps the machines of one
  customer apart. One region; nodes behind NAT are not supported.
- **API**: idempotent mutations, resumable output streams, tokens limited to one
  sandbox, an audit log. [`docs/openapi.yaml`](docs/openapi.yaml) is checked against
  the code.
- **Console and dashboard**: a web page for the operator, served by the node and the
  cell on loopback, and a Grafana dashboard.
- **Clients**: Python, TypeScript and Go SDKs, `subctl`, and an MCP server with 12
  tools. All five run against a real node in `make conformance`.

## Contents

| File | What it is |
|---|---|
| [`substrate-plan.md`](substrate-plan.md) | The architecture plan (~13k words): decisions, prior art, isolation, density/cold-start, networking, control plane, agent API, security, open-core split, build sequence, risk register, bibliography. |
| [`docs/GETTING-STARTED.md`](docs/GETTING-STARTED.md) | **Start here as an operator**: install, image, tenant, sandbox, preview, backup, restore, upgrade, rollback. |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | What was never tested, what does not work, what is missing. |
| [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) | What is built, repo layout, development quickstart, tests, deviations from the plan. |
| [`docs/INSTALL.md`](docs/INSTALL.md) | Installing a node in detail: installer, firewall, DNS, TLS, smoke test, `hv` tier. |
| [`docs/TEMPLATES.md`](docs/TEMPLATES.md) | Turning a container image into something sandboxes can run. |
| [`docs/CELL.md`](docs/CELL.md) | Several nodes behind one control plane. |
| [`docs/OPERATING.md`](docs/OPERATING.md) | Running it as a service: tenants, abuse, quotas, previews, backups, restore, upgrades, billing, and what is still your decision. |
| [`docs/CONSOLE.md`](docs/CONSOLE.md) | The operator's web page: how to open it, what it does and does not do. |
| [`docs/ACCEPTABLE-USE.md`](docs/ACCEPTABLE-USE.md) | AUP draft — a starting point for legal review, not legal advice. |
| [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) | Every config key, its default, what it does, and the environment overrides. |
| [`docs/OBSERVABILITY.md`](docs/OBSERVABILITY.md) | Every metric, what it answers, and what to do about each alert. |
| [`docs/protocol.md`](docs/protocol.md) | SGP/1 — the host↔agent wire protocol, both transports, and agent authentication. |
| [`docs/KVM-AVAILABILITY.md`](docs/KVM-AVAILABILITY.md) | How to tell whether a host can do hardware virt, and what to run when it cannot. |
| [`docs/openapi.yaml`](docs/openapi.yaml) | OpenAPI 3.1 spec of the public v1 surface. |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability, and what counts as one. |
| [`CHANGELOG.md`](CHANGELOG.md) | What changed, and what an upgrade needs. |
| [`research/`](research/) | Six research passes behind the plan (Firecracker, runtimes, economics, competitors, snapshots/side-channels, agent APIs). |

## Design goals

From the plan. **These are targets, not measurements**, unless it says otherwise.

- **Isolation:** Firecracker first, gVisor for hosts without `/dev/kvm`; the tier is
  never silently downgraded.
- **Cold start:** median at most 300 ms, 99th percentile at most 1 s. Measured in
  development, for the gVisor driver alone, over 15 starts on a shared machine: median
  84 ms, 95th percentile 93 ms. `bench/phase0` measures Firecracker, and needs KVM.
- **Density:** 2,000 resident sandboxes per 1 TB host. Never measured. Paused sandboxes
  use no memory.
- **Security:** no path to cloud metadata; snapshot hygiene as a security control
  (§7.4 of the plan). Core scheduling is planned and not built.
- **Open-core:** Apache-2.0 engine (`noded`, the cell, `guestd`, SDKs, MCP server);
  a hosted service on top would add several cells, a gateway fleet and a build farm.

## Quickstart

In a checkout; a release archive holds only what a node or cell needs.
Go 1.26.12 and `jq`, no root, no KVM. **No isolation either**: sandboxes are ordinary
processes of your user.

```sh
make dev                                      # a node on 127.0.0.1:8080
```

In another terminal:

```sh
export SUBSTRATE_URL=http://127.0.0.1:8080 SUBSTRATE_KEY=sk_dev
SB=$(./bin/subctl sandboxes create --template demo | jq -r .id)
./bin/subctl exec "$SB" -- sh -c 'echo hello from $(pwd)'
```

To run code you do not trust, follow
[`docs/GETTING-STARTED.md`](docs/GETTING-STARTED.md) instead.

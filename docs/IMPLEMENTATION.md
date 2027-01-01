# Substrate - implementation

This repository implements the architecture in [`substrate-plan.md`](../substrate-plan.md),
as far as a single region goes. The whole stack runs end to end on the `process`
tier, the driver of the `kernel` tier has been tested with real `runsc`
sandboxes, and the Firecracker driver of the `hv` tier only against test doubles.
[`LIMITATIONS.md`](LIMITATIONS.md) has the details, and what is missing.

## Layout

| Path | What it is |
|---|---|
| `cmd/noded` | Node agent: supervision of machines, REST API, preview gateway, backups, metering, `noded restore`. Modes: `standalone`, and `node`, which joins a cell. State is in SQLite in both. |
| `cmd/cell` | Control plane, installed as `substrate-cell`: tenants, keys, enrolment of nodes, placement, previews of all nodes, invoices. State is in Postgres. |
| `cmd/subctl` | CLI for tenants and operators. |
| `cmd/shim` | Guest agent of the `process` and `kernel` tiers, installed as `substrate-shim`: the Go twin of `guestd`. It listens on a unix socket for `process` and **dials out** for `kernel`, where a socket bound inside the sandbox is invisible to the host. Must be built with `CGO_ENABLED=0`, because it runs inside a tenant's root filesystem. |
| `cmd/templates-build` | Turns a directory or a `docker export` into an image for sandboxes; see [`TEMPLATES.md`](TEMPLATES.md). |
| `guestd/` | Guest agent in Rust, for `hv`: commands (terminal and pipes), files, port announcements, a new identity after a restore. vsock only. |
| `internal/proto` | SGP/1, the framed protocol between host and guest agent ([`protocol.md`](protocol.md)). |
| `internal/vmm` | The `VMDriver` interface; `conformance` runs one suite against both guest agents. |
| `internal/vmm/firecracker` | `hv` driver: jailer, pause, snapshots, identity after a restore; test doubles of both programs. |
| `internal/vmm/gvisor` | `kernel` driver: hand-written OCI bundles over `runsc`, shared read-only images with a persistent, size-capped disk per sandbox, authenticated dial-out agent. |
| `internal/vmm/process` | `process` driver, without isolation. |
| `internal/netns` | A namespace and a /30 per sandbox, nftables policy with the IMDS drop as rule #1, bandwidth limits, traffic counters. |
| `internal/reconcile` | Supervisor: brings what runs in line with what the database wants. Restarts, idle pause, TTLs, admission by memory and disk, suspension, shutdown. |
| `internal/api` | The REST API, for tenants and operators: idempotency, output streams, files, ports, tokens, events, usage, audit log. |
| `internal/console` | The operator console: static pages built into the binaries, on a listener of their own, with only the operator routes behind them. |
| `internal/auth`, `internal/pathguard` | Keys and tokens; keeping image paths inside the allowed directories. |
| `internal/gateway` | Preview URLs `{port}-{sandbox}.domain`, private by default; WebSockets, browser sessions, waking of paused sandboxes. Routes are cached for at most 30 s and dropped at once when a port or sandbox changes. |
| `internal/cell` | Registry of nodes, enrolment, mutual TLS, placement, proxy to the nodes, handling of lost nodes. `inttest` runs real nodes against it. |
| `internal/abuse` | Egress quotas and abuse alarms. |
| `internal/billing` | Plans, prices, invoices. Charges nobody. |
| `internal/store` | One schema with migrations for SQLite and Postgres; verified backups. |
| `internal/metrics`, `internal/logging`, `internal/version`, `internal/config`, `internal/ids` | What their names say. |
| `internal/snapstore` | Content-addressed chunks of 512 KiB with an index. **No driver uses it**; only `templates-build --out` writes it. |
| `sdk/python`, `sdk/typescript`, `sdk/go` | Client SDKs. |
| `mcp/` | MCP server without state of its own: 12 tools, on standard input or over HTTP. |
| `deploy/` | Installer, systemd units, container files, Prometheus rules, Grafana dashboard, and tests of all of them and of these documents. |
| `tools/` | Development node, conformance run, images, kernel, `runsc`, release archives, CI helpers. |
| `bench/phase0` | Density and restore measurements. Needs KVM and refuses to produce numbers without it. |

## Isolation tiers

`driver.name` decides what a sandbox is. Full key reference in
[`CONFIGURATION.md`](CONFIGURATION.md); how to tell whether a host can do
hardware virtualisation is in [`KVM-AVAILABILITY.md`](KVM-AVAILABILITY.md).

| tier | `driver.name` | boundary | needs | pause and snapshot |
|---|---|---|---|---|
| `hv` | `firecracker` | hardware virtualisation | `/dev/kvm`, root | yes, unvalidated |
| `kernel` | `gvisor` | userspace kernel (sentry) | `runsc`, root, cgroup v2, loop devices, overlayfs | pause yes, snapshots no |
| `process` | `process` | **none, dev only** | nothing | no |

### The `kernel` tier

It exists for the many servers without `/dev/kvm`. On such a host the only
alternative was `process`, which is not a boundary at all.

Design points worth knowing before operating it:

- **The rootfs is not a per-sandbox writable directory.** One node-owned
  template tree is shared read-only by every sandbox using it, as the lower layer
  of an overlayfs of the host. The upper layer is a disk of the sandbox's own.
  `runsc` runs with `--overlay2=none` on the result. Prepared templates live in
  `{data_dir}/gvisor-templates` and are never changed or deleted.
- **The disk is a sparse ext4 image**, `{data_dir}/gvisor-disks/ID/disk.img`, of
  `driver.gvisor_overlay_size_mib`. It is the cap on what a guest writes, and it
  stays until the sandbox is destroyed. A file next to it names the template, and
  the sandbox keeps that one for life: another tree under the same upper layer would
  mix two versions of an image. That file is written last, so a disk without it was
  never used and is made again; with it, a missing or damaged image is an error and
  never replaced by an empty one.
- **Only the sandbox has its disk mounted.** `noded` mounts it, starts `runsc`, which
  takes the mount into a namespace of its own, and unmounts it again. When the last
  process of the sandbox dies the kernel unmounts the filesystem and frees the loop
  device by itself, also if `noded` was killed first.
- **An image is never mounted twice**, which would destroy it. `noded` locks the file
  (`flock`) and gives the locked descriptor to the loop device, so the lock lasts as
  long as the device does, whoever still uses it.
- **Writing fast must not get a sandbox killed.** What waits to be written counts as its
  memory. So the loop device uses direct I/O, without a second copy of each page in the
  cache of the image, and `strict_limit`, which makes writers wait for this one disk and
  not only once the whole machine has too much unwritten data. Without them one `dd` of
  400 MiB killed a sandbox of 256 MiB every time on Linux 7.0, and never on 6.8. A
  `memory.high` below the limit helps as well, but a sandbox that really runs out of
  memory then crawls for a minute before it ends.
- **`e2fsck -p` runs before every start but the first.** After a crash of the host it
  replays the journal. A few files outside the guest's reach are deleted before the
  mount and made again after it, so that a sandbox with a full disk can still start.
- **What a guest leaves is hostile.** Before each start the mount points and the place
  of the agent are put back, without following links. The host mounts everything
  `nosuid,nodev`. It cannot be `noexec`: gVisor maps the guest's programs from there.
- **Sandboxes outlive a `noded` that crashes.** `{BundleDir}/live/ID`, readable by root
  only, holds what the next one needs: the agent's token, the process and its start time,
  the boot id and the limits. At boot the driver checks them, puts a new socket where the
  sandbox sees it, and waits for the agent. It waits for all agents at the same time and
  not without end, because guests decide when they answer. Under systemd that directory is only mounted
  in the sandbox by then, so it is reached through one of the sandbox's processes, without
  following links and only if it is the recorded filesystem. What cannot be taken over is
  stopped and starts from its disk. Only disks of sandboxes that the database does not
  know or that are destroyed are removed.
- **The agent is bind-mounted read-only**, not copied in, so guest code cannot
  replace or relink it.
- **The host listens and the agent dials out**, because a unix socket bound
  inside a gVisor sandbox lives in the sentry's VFS and the gofer does not
  propagate it. The agent authenticates with a token it reads and unlinks before
  any guest code can exist - see [`protocol.md`](protocol.md).
- **The agent reconnects.** The sandbox and its filesystem survive a transport
  error; running commands do not.
- **A pause is `runsc pause`, then `runsc checkpoint --leave-running`, then a kill.**
  Frozen, the guest cannot change its disk after its memory was saved, and it can be
  woken if saving fails; a plain checkpoint would end it either way.
- **A pause image is loaded once.** It fits the disk only as it was at the pause. So it
  is renamed, on stable storage, before `runsc restore` may start the guest. If the
  restore fails, the sandbox boots from its disk and its event says `memory_lost`. The
  image also gets the name it is loaded by only once the sandbox is dead, and is removed
  before a sandbox boots from its disk.
- **A resumed sandbox gets a new network namespace**, usually with another address.
  The agent keeps its token, which is stored in the image. Other guest code runs beside
  it by then, so a connection without the token is turned away and the wait goes on.
- **Sandboxes run on copies of the agent and of `runsc`**, named by their hashes, in
  `{BundleDir}/agents` and `{BundleDir}/runsc`. `runsc` restores neither a program whose
  file has changed nor an image of another version, and upgrades replace the originals.
  `{BundleDir}/uses/ID` says which copies a sandbox needs, running or paused; the others
  are deleted.
- **A node wakes what its stop paused.** Such a pause leaves a file,
  `{data_dir}/wake-records/ID.json`, written after the row says paused, so a crash in
  between costs only the wake-up. It is valid for that one run of the sandbox, and any
  start or a pause request removes it. The idle clock stands still while the node is down.
- No snapshots: a copy would share its token and identity with the original.

One measurement of the driver alone, in December 2026 with `runsc` 20261214: 15 sandboxes
started one after the other on a shared arm64 machine while other tests ran. It
includes their disks and limits, but not the API or the database.

```
create  p50=84ms  p95=93ms  max=685ms   (goal: p50 <= 300ms, p99 <= 1s)
  mean by stage
  stage_rootfs       4ms
  attach_disk       19ms
  vmm_spawn         41ms
  agent_connect      5ms
  guest_handshake    1ms
```

The slow one is the first: it also unpacks the image and copies `runsc`.

The same steps with two releases of `runsc`, medians of 10, on the machine without
other tests:

| `runsc` | create | pause | resume | delete | idle CPU | idle memory |
|---|---|---|---|---|---|---|
| 20260525 | 215 ms | 230 ms | 242 ms | 147 ms | 4.5 % of a core | 15 MiB |
| 20261214 | 78 ms | 73 ms | 79 ms | 33 ms | 0.2 % of a core | 10 MiB |

The older release wakes up every 400 µs, also when nothing runs in the sandbox.

## Quickstart (no KVM needed)

```sh
# terminal 1: builds, starts a node on 127.0.0.1:8080, creates a demo template
make dev

# terminal 2
export SUBSTRATE_URL=http://127.0.0.1:8080 SUBSTRATE_KEY=sk_dev
SB=$(./bin/subctl sandboxes create --template demo | jq -r .id)
./bin/subctl exec "$SB" -- sh -c 'echo hello from $(pwd)'
```

This uses the `process` tier: sandboxes are ordinary processes of your user, with
no isolation at all. State is in `.substrate/`. `SUBSTRATE_DEV_API` and
`SUBSTRATE_DEV_GATEWAY` choose other addresses. For real isolation follow
[`GETTING-STARTED.md`](GETTING-STARTED.md).

## Tests

| command | what | needs |
|---|---|---|
| `make test` | Go unit and integration tests, `noded` as a real process, [`GETTING-STARTED.md`](GETTING-STARTED.md) from start to end, documents against code | `jq` |
| `make test-race` | the same with the race detector | a C compiler |
| `make e2e` | the API with real processes, and a soak test | |
| `make pg-test` | the store and the cell on Postgres, backups included | Docker, `pg_dump` 17 |
| `make cell-test` | a cell with several real nodes: enrolment, placement, lost nodes | Docker |
| `make guestd-test` | the Rust agent | Rust |
| `make guest-conformance` | one suite against both guest agents | Rust |
| `make sdk-test`, `make mcp-test` | the clients, against fakes, and their packages | Node, Python |
| `make conformance` | every client against a real node | `npm ci` in `mcp/` |
| `make gvisor-test` | 50 tests with real gVisor sandboxes, among them attacks: overwriting the agent, exceeding limits, reading another tenant's files, posing as the agent. 8 are about disks: restarts, crashes, full disks, leftover mounts. 6 are about pausing and 3 about crashes of `noded`. Two more need a second release of `runsc`, named by `SUBSTRATE_TEST_OTHER_RUNSC`, and are left out without it | root, `runsc`, Docker, loop devices |
| `make live-netns` | 14 tests of namespaces, nftables and traffic control in the kernel | root |
| `make kvm-test` | the `hv` tier with real Firecracker. **Never run yet** | root, `/dev/kvm` |
| `make lint`, `make vuln` | vet, staticcheck, formatting; known vulnerabilities | |

`make spec-test` runs only the comparison of the API with `openapi.yaml`, which is
part of `make test`. The three commands that need root fail instead of skipping
when something is missing. `make gvisor-test` and `make live-netns` change the
firewall of the machine they run on, so use one that serves nobody.

## Deviations from the plan

- **HTTPS instead of gRPC between cell and nodes.** The cell forwards REST requests
  over mutual TLS with a CA of its own, with a signed statement of who is asking.
  Nodes report heartbeats, usage and events the same way. This needs no protobuf
  toolchain, but the cell must be able to reach its nodes.
- **The cell is in the data path.** Output, files and previews of a fleet pass
  through it. In the plan, gateways talk to nodes directly.
- **No object storage.** Snapshots stay on the node that made them, and nothing
  demotes them to a cheaper tier.
- **No lazy restore of memory (UFFD).** The Firecracker driver can name a handler,
  but there is none and no setting for it. Memory is restored from a file.
- **No core scheduling**, no hosted control plane over several cells, no build farm.

# Configuration reference

Every key `substrate` reads, its default from `config.Defaults()`, and what it
does. `internal/config` has a test that compares these tables with the code.

```sh
noded --config /etc/substrate/noded.yaml                  # run
noded --config /etc/substrate/noded.yaml --check-config   # validate and exit
noded --config - < noded.yaml                             # read standard input
noded --version
noded backup --config /etc/substrate/noded.yaml DEST      # see OPERATING.md
noded restore --config /etc/substrate/noded.yaml SNAPSHOT # see OPERATING.md
```

`--check-config` needs the [secrets](#secrets) in its environment. It does not check
whether the isolation tier works; `readyz` of the running node does.
`--allow-newer-schema` lets `noded` run on a database that a later version has
upgraded; see [Rolling back](OPERATING.md#rolling-back). The cell has `--config`,
`--check-config`, `--version` and `generate-ca DIRECTORY`.

## Loading is strict

These are errors at startup, never warnings:

- an unknown or misspelled key, or a second YAML document in the file
- an unknown command-line flag or a stray argument
- a value outside its allowed set, a negative number, or a bad address or CIDR
- an environment variable that should be a number and is not
- half of a certificate and key pair

A misspelled `driver` section used to boot the tier that isolates nothing.
All problems are reported together, so one `--check-config` shows the full list.

**Secrets never go in the file.** They are environment variables, listed under
[Secrets](#secrets).

---

## `mode`

| key | default | meaning |
|---|---|---|
| `mode` | `standalone` | `standalone` (API and node in one process) or `node` (also joins a cell). `cell` belongs to the separate `cell` binary; `noded` refuses it. See [`CELL.md`](CELL.md). |

## `node`

| key | default | meaning |
|---|---|---|
| `node.id` | *empty* | Stable node id. Empty means `nd_{hostname}`; in mode `node` one is generated when the node joins, and kept in the data directory. If set there, it must be `nd_` and 13 characters of `0-9a-z`. |
| `node.name` | *hostname* | Display name. |
| `node.region` | `local` | Placement label the cell scheduler reads. |
| `node.data_dir` | `/var/lib/substrate` | Everything durable: the database, images, sandboxes. Must be absolute, a directory of its own, and closed to other users (mode 0700). A lock in it keeps a second `noded` out. |
| `node.jail_dir` | `/srv/jail` | Firecracker jailer chroot root. `hv` tier only. |
| `node.advertise_addr` | *empty* | `host:port` the cell reaches this node on. Required in mode `node`. |
| `node.mem_total_mib` | `0` | Memory for sandboxes. More are refused with `node_full`. `0` means the memory of the machine less a reserve of 10%, at least 512 MiB and at most half. |

## `api`

| key | default | meaning |
|---|---|---|
| `api.listen` | `:8080` | API listener. Bind loopback and put a TLS proxy in front. |
| `api.trusted_proxies` | *empty* | CIDRs of proxies whose `X-Forwarded-For` is believed. Empty means the peer address is used. List only your own proxy: anyone else could forge the header. These addresses are also exempt from the [connection limit](#connection-limits) per address. |
| `api.metrics_listen` | `127.0.0.1:9090` | Separate listener for `/metrics`, which has no authentication. Empty turns it off. |
| `api.console_listen` | *empty* | Listener of the [operator console](CONSOLE.md). Empty turns it off; the example configs use `127.0.0.1:8082` on a node and `127.0.0.1:8092` on a cell. The admin key crosses it without TLS, so only loopback and private addresses are accepted (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`), not `0.0.0.0`. |
| `api.shutdown_grace_secs` | `25` | How long in-flight requests may take after SIGTERM. Capped at 60 on a node and 30 on a cell, so that the sandboxes can be stopped before `TimeoutStopSec` (120) of the unit is over. |

### Connection limits

These are fixed. Connections above them are closed as soon as they are made, and the
log says `refusing connections`.

| open at a time | API | gateway |
|---|---|---|
| connections from one address (IPv6: one /64) | 4096 | 256 |
| connections in all | 8192 | 8192 |
| requests of one visitor | | 256, then `429` |
| requests to one sandbox | | 1024, then `503` |

A reverse proxy brings everybody from its own address. List it in
`api.trusted_proxies`, or all your visitors together get the share of one. The limit in
all applies to it too. An HTTP/1.1 client needs one connection for each output stream
that it follows.

## `gateway`

Public ingress that routes `{port}-{sandbox}.{base_domain}` to a sandbox port.

| key | default | meaning |
|---|---|---|
| `gateway.enabled` | `true` | On a cell the default is `false`. |
| `gateway.listen` | `:8081` | |
| `gateway.base_domain` | `run.localhost` | e.g. `run.example.com`. |
| `gateway.public_url` | *empty* | Scheme and port tenants use, such as `https://run.example.com`, when a proxy in front differs from what the gateway listens on. It only shapes the URLs that the API returns. |
| `gateway.allow_process_tier_previews` | `false` | **Leave false in production.** The `process` tier is not an isolation boundary; serving public previews from it exposes the host. |
| `gateway.tls_cert` | *empty* | Serve TLS directly instead of behind a proxy. |
| `gateway.tls_key` | *empty* | Set together with `gateway.tls_cert`. |

## `driver`

Which isolation tier this node runs. See [Isolation tiers](#isolation-tiers).

| key | default | meaning |
|---|---|---|
| `driver.name` | `process` | `firecracker` \| `gvisor` \| `process`. The default does not start outside development, because it also needs `allow_process`. |
| `driver.allow_process` | `false` | Permits the tier without isolation. `SUBSTRATE_INSECURE_DEV=1` turns it on. |
| `driver.experimental_firecracker` | `false` | Required for `name: firecracker`. It acknowledges that the `hv` tier has not been validated on real hardware. Set it only after `make kvm-test` passes on that host. |
| `driver.template_roots` | *empty* | The only directories template images may come from. Unset means `{node.data_dir}/artifacts/templates`. An explicit `[]` refuses every image. |
| `driver.agent_bin` | `/usr/local/lib/substrate/substrate-shim` | Prebuilt static guest agent for the `gvisor` and `process` tiers. `noded` does not start without it. |
| `driver.firecracker_bin` | `/usr/local/bin/firecracker` | `hv` tier. |
| `driver.jailer_bin` | `/usr/local/bin/jailer` | `hv` tier. |
| `driver.kernel_image` | `/var/lib/substrate/artifacts/vmlinux` | `hv` tier: guest kernel for images that name none. |
| `driver.runsc_bin` | `runsc` | gVisor runtime, resolved on `PATH` by default. |
| `driver.gvisor_platform` | *empty* | `systrap` \| `kvm` \| `ptrace`. Empty means `systrap`, which needs no `/dev/kvm`. |
| `driver.gvisor_sock_dir` | `/run/substrate-gvisor/sock` | Per-sandbox agent sockets. Keep it **short**: a unix socket path is capped near 108 bytes, and a long path fails with a bare `bind: invalid argument`. |
| `driver.gvisor_overlay_size_mib` | `2048` | **The size of a sandbox's disk**, at least 64. It caps how much a sandbox may write, less about 5% for the filesystem itself, and allows one file per 8 KiB. A change applies to new sandboxes; the others keep the disk they have. |
| `driver.gvisor_disk_overcommit_ratio` | `1` | How many times over the data volume may be promised to these disks. They take up only what is written, so with `1` most of the volume stays empty, but every sandbox can fill its disk. Above `1` more sandboxes fit, and if they do fill the volume, **all of them and the database get write errors**. |
| `driver.gvisor_keep_old_runsc` | `true` | Whether sandboxes may stay on an older `runsc` after an upgrade of it. Only the version that saved a sandbox's memory can load it, so `noded` keeps a copy for as long as a sandbox needs it. **That also keeps the security bugs of the old version**; `noded` logs a warning at its start that counts such sandboxes. With `false`, sandboxes that another version paused start from their disk, without their memory, and so do those that were running when `noded` crashed. |

## `network`

| key | default | meaning |
|---|---|---|
| `network.enabled` | `true` | Per-sandbox namespaces, NAT and egress policy. Off means sandboxes have **no network**. Ignored on the `process` tier, which shares the host stack. |
| `network.node_block_cidr` | `100.64.0.0/19` | Block this node hands out, a /30 per sandbox. `/19` holds 2,046 sandboxes. |
| `network.mtu` | `1500` | MTU of the sandboxes' interfaces. |
| `network.uplink_interface` | *empty* | Host NIC egress is masqueraded out of. Empty means the default route's interface. |
| `network.egress_policy` | `open` | `open`, or `allowlist` to permit only `network.egress_allow`. Metadata and private ranges are unreachable under both. |
| `network.egress_allow` | *empty* | List of `{cidr, proto, port}`. IPv4 only, no domain names. Empty `proto` means any, and port `0` means any. Refused under `open`, where it would do nothing. |
| `network.dns_servers` | *empty* | IPv4 resolvers for sandboxes. Use public ones: private ranges are unreachable from a sandbox. |
| `network.bandwidth_mbit` | `100` | Limit per sandbox in each direction, enforced with `tc`. `0` means unlimited. |
| `network.abuse_pps` | `0` | Packets per second from one sandbox, for 5 minutes, that raise an [alarm](OPERATING.md#what-raises-an-alarm). Nothing is blocked. `0` turns the check off. |

## `cell`

Read by the `cell` binary, apart from `cell.allow_plaintext_dev` and
`cell.node_ca_cert`, which nodes read too. See [`CELL.md`](CELL.md).

| key | default | meaning |
|---|---|---|
| `cell.database_url` | *empty* | `postgres://...`, required. It contains a password, so prefer `SUBSTRATE_DB_URL`. |
| `cell.listen_http` | *empty* | Control-plane listener, required. |
| `cell.listen_nodes` | *empty* | Reserved. Setting it is an error: no node tunnel listener exists. |
| `cell.tls_cert` | *empty* | Certificate for `cell.listen_http`. |
| `cell.tls_key` | *empty* | Set together with `cell.tls_cert`. |
| `cell.node_ca_cert` | *empty* | On the cell, required: the CA of the certificates of cell and nodes, made with `substrate-cell generate-ca <directory>`. On a node, optional: more CAs to check the certificate of `SUBSTRATE_CELL_URL` with. |
| `cell.node_ca_key` | *empty* | CA key, on the cell only. Required there. |
| `cell.default_isolation` | `hv` | Tier of sandboxes whose create request names none: `hv`, `kernel` or `process`. |
| `cell.node_lost_after_mins` | `60` | A node silent for this long is given up, and the sandboxes on it are reported as lost. At least 5. |
| `cell.db_max_conns` | `32` | Connections to Postgres per cell process. At least 4. |
| `cell.allow_plaintext_dev` | `false` | Permits cell and node traffic without TLS. It carries credentials: one-machine development only. |
| `cell.backup_enabled` | `true` | As `backup.enabled`, for the cell database. |
| `cell.backup_dir` | `/var/backups/substrate` | |
| `cell.backup_interval_mins` | `60` | |
| `cell.backup_keep` | `48` | |

## `limits`

These are the ceilings a tenant request is checked against. **A limit of `0`
means unlimited**, unless the table says otherwise. Negative values are refused.

| key | default | meaning |
|---|---|---|
| `limits.max_sandboxes_per_project` | `1000` | Ceiling for every project, and what a new one gets if its creator names no maximum. Lowering it applies to existing projects too; sandboxes that are running stay. Raising it does not raise a project's own maximum, which is 1000 for `prj_default` and `prj_cell`. |
| `limits.max_sandboxes_per_user` | `20` | Per `external_user_id`, i.e. per *your* end user. |
| `limits.max_mem_mib` | `16384` | Ceiling on `mem_mib`. Without it one request can declare more RAM than the host has and stop the scheduler placing anything else there. |
| `limits.max_vcpus` | `16` | Ceiling on `vcpus`. |
| `limits.max_ttl_absolute_secs` | `2592000` | 30 days. Ceiling on **both** `ttl_absolute_secs` and `ttl_idle_secs`, so a sandbox cannot pin resources forever. On a tier that cannot pause, a sandbox created without `ttl_absolute_secs` gets this one. |
| `limits.default_idle_pause_secs` | `86400` | Applied when a request sends `ttl_idle_secs: 0`, so a tenant cannot disable reclaim by omitting it. Idle means no API call, running command or preview visit; what a sandbox does in the background does not count, nor does time when `noded` is stopped. The `process` tier cannot pause: there this does nothing, and only the absolute TTL reclaims memory. |
| `limits.max_exec_log_mib` | `64` | Recorded output kept for one exec. `0` means the default, not unlimited. |
| `limits.max_rate_rps` | `50` | Sustained API requests per second for one key. |
| `limits.memory_overcommit_ratio` | `1` | Node memory is multiplied by this for placement. `1` means no overcommit; less leaves more to the host. Above `1` it only counts on the `kernel` and `hv` tiers, which pause idle sandboxes when memory runs out. If all are busy, nothing can be paused, and the kernel kills processes in one of them. |
| `limits.retention_days` | `30` | Days to keep lifecycle events. `0` keeps them forever. The audit log of the admin API is always kept. |
| `limits.usage_retention_days` | `400` | Days to keep the usage that invoices are computed from. `0` keeps it forever; otherwise at least 93, except in mode `node`: three months, so that the next invoice can still charge usage that arrived late. |
| `limits.raw_usage_retention_days` | `7` | Days to keep raw usage samples. `0` keeps them forever. In mode `cell`, `1` to `6` are refused: a node that was cut off delivers up to 7 days of usage late, and what is older than this setting would be dropped and never billed. |
| `limits.suspend_grace_hours` | `72` | How long the disks of a suspended organisation are kept. `0` deletes them at once. |

## `backup`

| key | default | meaning |
|---|---|---|
| `backup.enabled` | `true` | Scheduled, **verified** store snapshots. |
| `backup.dir` | `/var/backups/substrate` | Put it on a **different volume** from `node.data_dir`: a backup on the disk that failed is not a backup. |
| `backup.interval_mins` | `60` | |
| `backup.keep` | `48` | Retention count. Unbounded backups fill the disk the node also runs sandboxes on. |

## `billing`

Prices are **nano-cents** per unit (1e-9 of a cent), so a per-second price does
not round to zero. All default to 0: an unpriced deployment invoices zero
rather than guessing.

| key | default | meaning |
|---|---|---|
| `billing.plan_id` | `default` | Name of the plan in this file. It applies to every organisation without a [plan of its own](OPERATING.md#billing). |
| `billing.currency` | `usd` | |
| `billing.sandbox_second_nano_cents` | `0` | Residency: the sandbox existed and held resources. |
| `billing.cpu_second_nano_cents` | `0` | CPU actually consumed. |
| `billing.gib_hour_nano_cents` | `0` | Memory held over time: `mem_kb_seconds / (1024 * 1024 * 3600)`, summed over sandboxes. |
| `billing.egress_gb_nano_cents` | `0` | **Outbound only.** Billing inbound bytes would let anyone on the internet run up a tenant's bill. Refused on the `process` tier, where traffic cannot be measured. |
| `billing.included_cents` | `0` | Free-tier credit; cannot make a total negative. |
| `billing.minimum_cents` | `0` | Floors a **non-zero** invoice only; never charges an idle org. |

## `log`

| key | default | meaning |
|---|---|---|
| `log.level` | `info` | `debug` \| `info` \| `warn` \| `error` |
| `log.json` | `true` | Logs are always JSON lines on standard error. `false` is refused. |

---

## Secrets

Environment only. Under systemd they live in `/etc/substrate/*.env`, mode 0600.
A key without its prefix would be stored and then never accepted, so it is
refused at startup. Outside development every one of these needs at least 32
characters.

| variable | default | meaning |
|---|---|---|
| `SUBSTRATE_JWT_SECRET` | **required** | Signs sandbox tokens. |
| `SUBSTRATE_ADMIN_KEY` | *empty* | Starts with `ak_`. Gates `/v1/admin/*`. **Empty disables the admin API.** It is never stored in the database, so a database compromise cannot mint tenants. |
| `SUBSTRATE_API_KEY` | *required on first boot* | Starts with `sk_` or `pk_`. Becomes the first tenant key when the database is empty and is ignored afterwards: changing it later does **not** rotate the key. Use the [admin API](OPERATING.md#onboarding-a-tenant) for that. |

Generate a key with `printf 'sk_%s\n' "$(openssl rand -hex 24)"`.

Read by the `cell` binary, by a node in mode `node`, or by both:

| variable | read by | meaning |
|---|---|---|
| `SUBSTRATE_CELL_URL` | node | The cell to join. Must be `https://` unless `cell.allow_plaintext_dev` is set. |
| `SUBSTRATE_ENROLL_TOKEN` | node | Token from `POST /v1/admin/enroll-tokens`, used once to join. Not needed afterwards. |
| `SUBSTRATE_NODE_SECRET` | cell | The credentials of every node are derived from it. Changing it means enrolling every node again. At least 32 characters. Falls back to `SUBSTRATE_JWT_SECRET`. |

`SUBSTRATE_INSECURE_DEV=1` relaxes these checks, permits the `process` tier and
invents a JWT secret at each boot. Never set it on a machine others can reach.

## Environment overrides

Applied **after** the YAML file, so they win. Only these keys have one.

| variable | overrides |
|---|---|
| `SUBSTRATE_MODE` | `mode` |
| `SUBSTRATE_NODE_ID` | `node.id` |
| `SUBSTRATE_ADVERTISE_ADDR` | `node.advertise_addr` |
| `SUBSTRATE_REGION` | `node.region` |
| `SUBSTRATE_DATA_DIR` | `node.data_dir` |
| `SUBSTRATE_LISTEN` | `api.listen` |
| `SUBSTRATE_DRIVER` | `driver.name` |
| `SUBSTRATE_FIRECRACKER_BIN` | `driver.firecracker_bin` |
| `SUBSTRATE_JAILER_BIN` | `driver.jailer_bin` |
| `SUBSTRATE_KERNEL_IMAGE` | `driver.kernel_image` |
| `SUBSTRATE_NODE_BLOCK` | `network.node_block_cidr` |
| `SUBSTRATE_GATEWAY_LISTEN` | `gateway.listen` |
| `SUBSTRATE_GATEWAY_DOMAIN` | `gateway.base_domain` |
| `SUBSTRATE_DB_URL` | `cell.database_url` |
| `SUBSTRATE_CELL_HTTP` | `cell.listen_http` |
| `SUBSTRATE_CELL_NODES` | `cell.listen_nodes` |
| `SUBSTRATE_IDLE_PAUSE_SECS` | `limits.default_idle_pause_secs` |
| `SUBSTRATE_MAX_SB_PER_PROJECT` | `limits.max_sandboxes_per_project` |

## Removed keys

Nothing ever read these. They are refused now instead of looking like controls:
`node.cache_dir`, `api.public_base_url`, the whole `snapshots` section,
`SUBSTRATE_PUBLIC_BASE_URL` and `SUBSTRATE_CACHE_GB`.

Two variables of older fleets are refused too: `SUBSTRATE_NODE_API_KEY`, because
nodes now trust the cell by certificate, and `SUBSTRATE_BYO`, because the enrolment
token decides whom a node belongs to.

These are fixed for now, and have no key: the thresholds for CPU and traffic
[alarms](OPERATING.md#what-raises-an-alarm), and the 1 GiB of free disk below which
a node takes no new sandboxes.

---

## Isolation tiers

`driver.name` decides what a sandbox actually is. This is the most consequential
setting in the file.

| tier | `driver.name` | boundary | needs | pause/snapshot |
|---|---|---|---|---|
| `hv` | `firecracker` | hardware virtualisation; **not yet validated on real hardware** | `/dev/kvm`, root | yes, unvalidated |
| `kernel` | `gvisor` | userspace kernel (sentry) | `runsc`, root, cgroup v2, Linux 5.8, loop devices, overlayfs, `e2fsprogs` | pause yes, snapshot no |
| `process` | `process` | **none** | nothing | no |

**`process` is not an isolation boundary.** It exists so the stack runs on
KVM-less dev boxes and CI. Guest code runs as the node agent's user on the host;
on a machine with passwordless sudo that is host root in one command. It needs
`driver.allow_process: true` outside development.

**`hv` (Firecracker) has only been tested against a fake VMM.** It needs
`driver.experimental_firecracker: true`. Run `make kvm-test` on the host first;
[`TEMPLATES.md`](TEMPLATES.md#hv-tier) covers the kernel and image it needs.

**`kernel` (gVisor) is the tier for hosts without `/dev/kvm`** — nested VPS
instances, most shared cloud hardware. See
[`KVM-AVAILABILITY.md`](KVM-AVAILABILITY.md) for how to tell
whether a given host can do hardware virt at all.

### What the `kernel` tier gives a sandbox

- Its own kernel: the guest sees `4.19.0-gvisor`, not the host's.
- Empty capability sets across all five, `noNewPrivileges`, no privileged
  devices, and exactly **one** reachable host path — the sandbox's own agent
  socket directory.
- A process ceiling (`RLIMIT_NPROC` + `pids.limit`, 512) so a fork bomb inside
  cannot exhaust host memory through sentry tasks.
- A **shared, read-only template** with a private, size-capped disk per
  sandbox on top. The template is copied once per node, not once per sandbox, and the
  guest agent is bind-mounted read-only rather than copied into a directory the
  guest can write.
- Writes bounded by `driver.gvisor_overlay_size_mib`; `df` inside reports the
  size of that disk, not of the node's volume.
- Files that last until the sandbox is destroyed. They survive a crash of the
  sandbox, a restart or crash of `noded`, a reboot and a suspension.
- Processes and memory that survive a restart of `noded`, by pausing, and a crash of
  it, if it is back within 10 minutes. They do not survive a crash of the sandbox or
  a reboot without a pause before it.

### Preparing a node for the `kernel` tier

```yaml
driver:
  name: gvisor
  runsc_bin: /usr/local/bin/runsc
  gvisor_sock_dir: /run/substrate-gvisor/sock   # keep it short
  gvisor_overlay_size_mib: 2048
  gvisor_disk_overcommit_ratio: 1
  gvisor_keep_old_runsc: true
```

The guest agent must be **statically linked** — it runs inside a
tenant-supplied rootfs, and a dynamically linked binary needs a loader and libc
that a musl/distroless/scratch image does not have. `make bin` sets
`CGO_ENABLED=0`; the driver also refuses to stage a binary carrying a
`PT_INTERP` header rather than letting it fail 30 seconds later as a spurious
"guest agent never connected".

Prepared templates live under `{node.data_dir}/gvisor-templates`, keyed by
template path and mtime. Templates are expected to be **immutable trees**;
editing one in place without touching its top directory keeps the old key.

Sandboxes run in the cgroup `substrate.slice`. Do not put the unit of `noded` in
it.

Each sandbox has a sparse ext4 image, `{node.data_dir}/gvisor-disks/ID/disk.img`.
A new sandbox is refused with `node_full` when the volume could not hold its disk
next to all others at their full size, times `driver.gvisor_disk_overcommit_ratio`;
1 GiB is always left for `noded`. Existing sandboxes always start.

Sandboxes run on copies of `runsc` and the guest agent, in `runsc` and `agents` below
`{node.data_dir}/gvisor`, so that an upgrade does not cost them their memory. That is
120 to 180 MB per version of `runsc`. Copies that no sandbox needs any more are
deleted. A `runsc` with a `gvisor-bin` directory needs it next to itself, as its
release packages have it. The volume must not be mounted `noexec`.

The memory of a paused sandbox is in `{node.data_dir}/sandboxes/ID/pause`, readable
by root only and not encrypted. It takes as much space as the sandbox used memory. A
sandbox is not paused if that would take space promised to the disks. The files in
`{node.data_dir}/wake-records` name the sandboxes to wake at the next start.

A sandbox keeps the template it was made from, also after the image was replaced
or deleted. So never delete anything in `gvisor-templates` yourself. The path of
`node.data_dir` must not contain a comma, colon or backslash.

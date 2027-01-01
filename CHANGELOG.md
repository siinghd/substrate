# Changelog

Follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions
follow [Semantic Versioning](https://semver.org/); before 1.0 any release may
break compatibility.

## [Unreleased]

## [0.1.1] - 2027-01-01

The first release. 0.1.0 was tagged but never published: its release checks found the
first entry under "Fixed". "Upgrade" below means from a checkout of the initial commit.

### Changed: action needed on upgrade

- **The config is strict.** Unknown keys, extra YAML documents, bad values,
  unparseable environment numbers and unknown command-line flags now stop the
  start. Run `noded --check-config` before restarting.
- **Back up first.** The database gets a versioned schema and is migrated at the
  first start. A node keeps a copy, `substrate.db.pre-upgrade-v0`. A cell does not:
  back Postgres up yourself. The previous version does not notice the newer
  database, so to go back, restore the copy *before* you start it;
  [`docs/OPERATING.md`](docs/OPERATING.md#rolling-back) shows how.
- **`noded` needs the guest agent**, `substrate-shim`, at `driver.agent_bin` and no
  longer builds it from source. The installer puts it there. Build images for the
  `hv` tier again: the agent in them has changed.
- **cgroup v2 is required** by the `kernel` tier.
- **Update `runsc`** with `sudo tools/gvisor/fetch.sh /usr/local/bin/runsc`, which needs
  `zstd` now. Older releases of gVisor keep about 5 % of a CPU core busy for each
  sandbox that does nothing. With this one it is 0.2 %, and starting, pausing, resuming
  and deleting a sandbox takes a third of the time. Without the update everything
  works as before. `/usr/local/bin/runsc` becomes a link to
  `runsc-20261214/runsc` beside it.
- **The `kernel` tier needs disk space, loop devices, overlayfs, `e2fsprogs` and Linux
  5.8.** Every sandbox gets a disk of `driver.gvisor_overlay_size_mib`, now at least
  64. A node accepts no more sandboxes than its volume can hold when all disks are
  full, and after the upgrade that includes those it already has: check the size, or
  set `driver.gvisor_disk_overcommit_ratio`. The upgrade itself still loses the files
  in running sandboxes, for the last time.
- **The `kernel` tier pauses sandboxes now**: when they are idle for
  `limits.default_idle_pause_secs`, when the host runs out of memory, when their
  organisation is suspended, and when `noded` stops. After a stop the next start wakes
  them; otherwise only a request does, and background jobs stand still until then. Paused
  memory needs disk space.
  `limits.memory_overcommit_ratio` above 1 takes effect on this tier.
- `driver.allow_process` defaults to `false`. The `process` tier needs it, or
  `SUBSTRATE_INSECURE_DEV=1`.
- `driver.name: firecracker` needs `driver.experimental_firecracker: true`.
- Keys in the environment must have their prefix (`sk_`, `pk_`, `ak_`) and at
  least 32 characters.
- `limits.memory_overcommit_ratio` defaults to 1, and may be fractional.
- Removed settings that nothing read: `node.cache_dir`, `api.public_base_url`,
  `snapshots.*`, `SUBSTRATE_PUBLIC_BASE_URL`, `SUBSTRATE_CACHE_GB`.
- `mode: node` needs an `https://` cell URL unless `cell.allow_plaintext_dev` is
  set.
- **Images are registered by the operator.** Tenants name an image, never a path:
  `rootfs_path` and `kernel_path` in a template request get `403
  host_path_forbidden`. Images must be inside `driver.template_roots`; existing
  templates outside it no longer start.
- **Every node of a fleet must be enrolled again**, with a one-time token from
  `POST /v1/admin/enroll-tokens`. The cell needs a CA (`substrate-cell generate-ca`,
  which the installer runs), and nodes and cell use mutual TLS.
  `SUBSTRATE_NODE_API_KEY` and `SUBSTRATE_BYO` are refused.
  [`docs/CELL.md`](docs/CELL.md#upgrading-a-fleet-from-before-enrolment-tokens)
  lists the steps.
- `/metrics` moved off the public API to `api.metrics_listen`
  (`127.0.0.1:9090`).
- `network.bandwidth_mbit` is enforced now, 100 Mbit/s by default. It needs `tc`.
- `node.mem_total_mib` is a limit on standalone nodes too; `0` means the memory of
  the machine less a reserve.
- Old usage, events and logs are deleted: see `limits.retention_days`,
  `limits.usage_retention_days` and `limits.raw_usage_retention_days`.
- `limits.usage_retention_days` must be `0` or at least 93, except on a node of a fleet,
  and `limits.raw_usage_retention_days` on a cell `0` or at least 7.
- **Do not change prices in the same restart as this upgrade.** From now on changed
  prices apply only to later usage, but the first ones recorded count for all before.
- One address may open 256 connections to the gateway and 4096 to the API. List your
  proxy in `api.trusted_proxies`, or all your visitors share the limit of one:
  [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md#connection-limits).
- Building needs Go 1.26.12. Go 1.25 is out of support.
- `templates-build` installs a usable image by default. The chunk store it used
  to write needs `--out`.

### Changed: for clients

- A preview token is accepted in a header only, never in the URL (`401`). Browsers
  use the new session exchange, `POST /.substrate/session`. Preview URLs include the
  gateway's port when it is not the usual one.
- Creating a template or sandbox with an organisation key needs `project_id` when
  there is more than one project.
- Over the egress quota, creating a sandbox fails with `402
  egress_quota_exceeded`.
- Reusing an `Idempotency-Key` for another request fails with `422
  idempotency_key_reused`; a repeat while the first is still running gets `409
  idempotency_in_progress`.
- Lists are paged with `limit` and `cursor`.
- A killed command ends with state `killed`, not `exited`.
- Reading a sandbox's state no longer keeps it awake. A running command does.
- Without `ttl_absolute_secs`, a sandbox on a tier that cannot pause (`process`) gets
  `limits.max_ttl_absolute_secs`.
- Pause and resume work on the `kernel` tier, with processes, memory and files. Without
  room for the memory a pause fails with `503 node_full` and the sandbox runs on.
- Snapshots on tiers that cannot take them fail with `409 snapshot_unsupported`.
  They used to stop the sandbox.
- Failures to start or pause no longer name paths of the host; the log does.

### Changed: for operators

- Suspending an organisation takes effect at once and is reversible where the tier
  allows it. The disks are kept for `limits.suspend_grace_hours` (default 72). The
  previous version destroyed all sandboxes.
- Stopping a node gives requests and sandboxes separate time limits, so one open
  stream no longer leaves sandboxes running without an owner.
- After a crash of `noded`, sandboxes of the `kernel` tier run on, and the next `noded`
  takes them over if it starts within 10 minutes. What cannot be taken over is removed and
  starts from its disk.
- After an upgrade of `runsc`, sandboxes keep their memory by staying on a copy of the
  version they have, which also keeps its security bugs. `driver.gvisor_keep_old_runsc:
  false` gives up the memory instead.
- `node.data_dir` must not be mounted `noexec` on the `kernel` tier: `runsc` runs from
  a copy there.

### Added

- **An operator console**, a web page that `noded` and the cell serve on
  `api.console_listen`: machines, sandboxes, organisations, keys, quotas, plans,
  invoices, images and the audit log. It is off until the config names an address; the
  example configs do. See [`docs/CONSOLE.md`](docs/CONSOLE.md).
- **A Grafana dashboard**, `deploy/grafana/substrate.json`, and metrics of what
  sandboxes use together: CPU, memory, network, and memory promised.
- `GET /v1/admin/overview`, `GET /v1/admin/sandboxes` across all organisations, and
  `GET /v1/admin/orgs/{id}/quota`.
- The `route` label of the HTTP metrics names the admin and account routes, which all
  used to be `/v1/{var}/{var}`.
- **Files in sandboxes of the `kernel` tier persist** until the sandbox is destroyed:
  over restarts and crashes of the sandbox, of `noded` and of the host, and over a
  suspension. Running programs survive a restart or crash of `noded` and a suspension.
- `noded backup` and `noded restore`, which replace copying files by hand.
  `--allow-newer-schema`.
- Templates can be deleted once no sandbox uses them, and then their images too:
  `DELETE /v1/templates/{id}`, in every client.
- `subctl admin` covers plans, quotas, the audit log, enrolment tokens and nodes.
  `--quiet` prints only a new secret.
- The `hv` tier counts sandbox starts, stops and driver errors like the `kernel` tier.
- Per-organisation plans, monthly invoices and egress quotas; an audit log of admin
  changes; keys with an expiry date; `GET /livez` and `/readyz`.
- Tenants manage their own project keys (`/v1/keys`) and see their plan and traffic.
- Tokens of one sandbox can be revoked: `DELETE /v1/sandboxes/{id}/tokens`.
- Output streams carry binary data (`encoding=base64`) and resume with
  `Last-Event-ID`; standard input can be closed (`?close=1`).
- `GET /v1/sandboxes/{id}` lists the ports of the sandbox.
- Previews support WebSockets, serve TLS themselves, and wake paused sandboxes.
- Alarms for sustained CPU use, traffic and packets. They only alarm.
- `network.egress_policy: allowlist`, `network.dns_servers`.
- The cell: draining and removing nodes, giving up lost ones, previews for the whole
  fleet, scheduled `pg_dump` backups, several copies on one database.
- [`docs/GETTING-STARTED.md`](docs/GETTING-STARTED.md), which a test runs, and
  [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).
- Usage that arrives after its month was invoiced is charged on the next invoice, as an
  adjustment.
- Alerts for a fleet that has fallen silent, and for records of nodes that the cell
  dropped.
- Alerts for nodes that are down or cut off, lost sandboxes, failed starts and
  abuse alarms.
- `--config=FILE`, `--check-config` and `--version`; `--config -` reads
  standard input.
- `deploy/install.sh`, a systemd unit and examples for the cell, container
  files, Prometheus alert rules.
- `templates-build --from-oci-tar` and `--ext4`; pinned downloads of the guest
  kernel and of `runsc`.
- `make dev`, and `make conformance`, which runs every client against a real
  node.
- Release archives with checksums, an SBOM and build provenance.

- `SUBSTRATE_CA_CERT` makes `subctl` trust a private CA as well, which the nodes of a
  fleet need: their certificates come from the cell.

### Fixed

- **A request cancelled at the wrong moment could damage a node until its restart.** The
  SQLite driver left the connection inside its transaction. From then on some reads
  showed old data, so a destroyed sandbox could be started again and again and
  heartbeats failed, or every write waited for a lock that nobody released. The driver
  is now `modernc.org/sqlite` 1.64.0.
- **On newer kernels (seen with Linux 7.0) a sandbox of the `kernel` tier was killed when
  it wrote files faster than the disk.** Its disk now bypasses the host's cache, which
  also leaves it more memory, and writers wait for the disk. Large writes are faster, and
  many small synced ones up to a fifth slower. Sandboxes get this at their next start.
- The guest agent of the `hv` tier uses `serde_json` 1.0.158, which fixes
  RUSTSEC-2026-0649, -0650 and -0659.
- The cell limits connections per address, and open preview requests per visitor and
  sandbox, as nodes do. A few clients could use up those of the whole fleet.
- On a cell, a sandbox token no longer gets the stored answer to a request that a token
  with other scopes made with the same `Idempotency-Key`.
- The documented installation of the MCP server left out its dependencies. It is
  `npm install -g --install-links ./mcp` now.
- The nginx example refused uploads above 1 MiB to previews and buffered them. Add the
  new lines to a proxy made from it.
- The example configs of a node and a cell used the same port for metrics. New cells
  get 9091; an installed `cell.yaml` stays as it is.
- The backup alerts no longer fire where backups are turned off: load the new rules.
- The first key of a new node covers its organisation, as its prefix says. On existing
  nodes it stays limited to `prj_default`.
- `templates-build` prints `subctl` commands, not `curl` ones.
- Errors in logs are no longer written as `{}`.
- The systemd unit no longer breaks images that contain setuid programs, and
  keeps the data directory private.
- The restore procedure in `docs/OPERATING.md` was undone by a leftover
  write-ahead log.
- Traffic is metered, and usage of short-lived sandboxes is no longer lost.
- `make bin` stamps version, commit and date into `subctl`. The MCP container image started a
  program that did nothing.
- `LICENSE` contains the Apache License 2.0.

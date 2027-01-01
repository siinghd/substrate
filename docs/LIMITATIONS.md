# Limitations

What was never tried, what does not work, and what is missing. If something in
another document sounds better than it does here, this page is right; please
report the difference.

**No production use is known**, and there was no load test on the hardware it is designed
for.

**Nobody independent has tried to break out of a sandbox.** This version has had no
independent review of sandbox escapes and no penetration test of its isolation layer:
the drivers, the guest agents, the networking and the disks. The attacks in the test
suite were written by the project itself. Have both done before you host tenants
who may be hostile.

## What has been tested

| tier | `driver.name` | tested | never tested |
|---|---|---|---|
| `kernel` | `gvisor` | The driver and its networking, with real `runsc` sandboxes and real nftables: 52 and 14 tests, including escape attempts, write, memory and process limits, egress rules, crashes, the persistent disks (8 tests: restarts, a host crash, full disks), pausing (6), a killed `noded` (3) and an upgrade of `runsc` from 20260525 to 20261214 and back (2). They passed on one arm64 machine with Linux 6.8 and `runsc` 20261214 and, all but the two upgrades, in CI on amd64 with Ubuntu 24.04 and Linux 7.0. CI also installs a node there with the installer, starts it with systemd and runs `tools/ci/node-smoke.sh`. On the arm64 machine, by hand: a complete node, with the installer, `tools/ci/node-smoke.sh`, and [`GETTING-STARTED.md`](GETTING-STARTED.md) up to its backup check, then restarts and `kill -9` of `noded` in turn, with three sandboxes that kept their processes, memory and network, and uninstalling. | More under systemd than one start and one sandbox: no stop, restart or crash with sandboxes running. Other kernels than these two; 6.2 is the first with a setting that one of the fixes for 7.0 needs. A real reboot or power cut. More than a few sandboxes at once. |
| `hv` | `firecracker` | The driver, against test doubles of Firecracker and the jailer that follow the documented API of v1.18. | **Everything real.** No microVM has ever been started by this code: not booted, connected, networked, paused, restored or snapshotted. |
| `process` | `process` | The complete `noded`, all SDKs, the CLI, the MCP server, and a cell with nodes on Postgres 17, end to end. | It isolates nothing, so there is nothing more to test. Not for other people's code. |

CI runs the live tests and the installer on a clean machine, and builds the container
images and the release archives. The compose stack was only checked for valid syntax,
and the workflow for real Firecracker has never run. The nginx example in `INSTALL.md` is tested with a real nginx, but in front of
a stub, not of `noded`.

## Isolation

- **The `hv` tier is unvalidated.** `noded` refuses it unless you set
  `driver.experimental_firecracker`. See
  [`KVM-AVAILABILITY.md`](KVM-AVAILABILITY.md).
- **gVisor is a userspace kernel, not a virtual machine.** An escape from it ends in
  a process of the host, next to the other tenants. Use a dedicated machine.
- There are no defences against side channels between sandboxes on one CPU beyond
  the kernel's own. Core scheduling, which the
  [plan](../substrate-plan.md) describes, does not exist.
- Tenants' environment variables are stored in plain text, in the database and in
  every backup of it.

## Losing data

- **The `kernel` tier cannot take snapshots.** It can pause.
- **A pause on the `kernel` tier can still cost the memory.** The sandbox then starts
  from its disk, with its files but without its processes, and its `running` event
  says `memory_lost`, or `cold_restart` if no finished pause was on record. That happens
  - when the machine crashes while the sandbox runs, is being paused or is being
    resumed. Programs are then killed, not asked to stop
  - when `noded` crashes while it resumes the sandbox, or in the last moments of a pause,
    after the memory was saved and before that was recorded
  - when `noded` crashes and is not back within 10 minutes. Until then the sandbox runs
    on, and the next `noded` takes it over
  - when `noded` crashes and the next one cannot reach the sandbox within 30 seconds, or
    cannot take over all sandboxes within 90
  - after an upgrade of `runsc` with `driver.gvisor_keep_old_runsc: false`, because
    `runsc` does not load the memory saved by another version
  - when stopping the node takes longer than its time limit, or there is no disk space
    for the memory. A pause that a client asks for fails then, and the sandbox runs on
  - possibly after `network.dns_servers` changed from none to some or back.
- **After an upgrade of `runsc`, sandboxes stay on the old one** until they next start
  without saved memory. That also keeps the security bugs of the old version. `noded`
  only logs a warning with their number.
- **A paused sandbox does nothing**, and only a request wakes it: an API call or a
  visit to a preview. Its own timers and background jobs do not. The exception is
  sandboxes that were paused only because `noded` stopped: it wakes them when it starts
  again, a few at a time, and later if memory is short. After five failures it gives up,
  and they wait for a request. So does a sandbox if `noded` is killed during its stop just
  after it paused that one.
- **One sandbox can delay the start of a node** after a crash of `noded` by about 30
  seconds, if its owner keeps the agent from answering. Many cannot delay it by much more,
  but stopping them takes time too.
- Connections to other machines end with a pause, as do commands started through the
  API that are still running. A crash of `noded` ends them too. Processes they left in
  the background go on.
- The disk of a sandbox on the `kernel` tier cannot be resized.
- With `driver.gvisor_disk_overcommit_ratio` above 1, sandboxes can fill the node's
  volume together. Then all of them and the database get write errors.
- **Nothing backs up the files in sandboxes**, on any tier.
- Backups go to a local directory. Nothing copies them elsewhere or encrypts them.
- On the `hv` tier, a crash of `noded` in the middle of a pause loses the memory of
  that sandbox. Its disk is kept.
- On the `hv` tier a pause does not check for free disk space first; with a full disk
  it fails and the sandbox keeps running.

## Availability and scale

- **One region.** A cell is one Postgres database and the nodes that reach it. There
  is no replication between regions and no failover to another cell. `region` is
  only a label for placement.
- **A node is a single point of failure for its sandboxes.** They cannot move, not
  even from a node that is being drained. If a node is lost, so are they.
- A cell may run as several processes on one database, but its availability is that
  of the database. Only one process at a time was tested in depth.
- **Nodes behind NAT are not supported.** The cell opens connections to its nodes.
  A customer's machine that it cannot reach is refused with `node_unreachable`.
- Images are files on each node. The cell does not distribute them.
- Cell and nodes of different versions are not tested together.
- The headline numbers of the plan, 2,000 sandboxes on a host and a median start
  below 300 ms, are goals. A development run of the gVisor driver alone, without the API,
  measured a median of 84 ms and a 95th percentile of 93 ms over 15 starts. No density
  was ever measured: ten idle sandboxes used 10 MiB and 0.2 % of a CPU core each.
- Upgrading a large Postgres database blocks writes while indexes are built.

## Network

- IPv4 only. Sandboxes have no IPv6.
- `network.egress_policy: allowlist` takes addresses, not domain names, and applies
  to the whole node, not to one tenant.
- Sandboxes cannot use a resolver in a private network.
- `noded` adds two ACCEPT rules to the host's `iptables` FORWARD chain, because its
  own nftables table cannot override a firewall such as Docker's or ufw's. They
  cover only its own interfaces.
- **Connections are limited, and the limits are fixed**: from one address 256 to the
  gateway and 4096 to the API, and 8192 in all to each. One visitor may have 256 preview
  requests open, and one sandbox 1024.
  [`CONFIGURATION.md`](CONFIGURATION.md#connection-limits) says what that means behind a
  proxy. There is no limit per organisation, so a tenant with many sandboxes and
  addresses can still use up the gateway. Two addresses that hold connections open can
  use up the API, which on a cell the nodes share: a node that has to reconnect then
  cannot. Put a proxy or firewall with limits of its own in front of a public API.
- **WebSockets and other upgraded connections are never closed for being idle.** They
  count towards these limits until one side closes them.
- One `noded` per host. A sandbox network block must not overlap your VPN's.
- No ACME: you bring the certificates.

## Abuse

- **Alarms only.** Rules for CPU, traffic and packets write a log line and a metric.
  Nothing is suspended automatically, and no setting enables it.
- Port scans, brute force, and attempts on SMTP or the metadata address are blocked
  or not, but never reported.
- Egress quotas are checked about once a minute, so some traffic gets through. In a
  fleet they only stop new sandboxes.

## Billing

- **No payment processor.** Invoices are calculated and stored; nothing charges,
  mails or renders them.
- On the `process` tier traffic is not measured at all.
- Time, CPU and memory are sampled every 15 seconds. What is lost in a crash
  between two writes, up to about a minute, is not billed.

## Administration

- One admin key with every right, also in the [console](CONSOLE.md). There are no
  named operators or roles, and the audit log tells keys apart, not people.
- Customers have no web page of their own. They use the API, the SDKs or `subctl`.
- The audit log is never pruned, and there is no command to erase one customer's
  data.
- `readyz` does not check free disk space, the firewall rules, or whether the
  background work still makes progress. There is no systemd watchdog.
- In a fleet, a node that is down while a template is deleted may keep its copy; see
  [`CELL.md`](CELL.md#add-a-node).
- Building an image from a layered archive (`docker save`) is not supported.

## The project

- Before 1.0, any release may break compatibility.
- The client packages are not published, and their names on PyPI and npm are not
  reserved. Install them from a checkout.
- The hosted service, gateway fleet and build farm in the plan do not exist.

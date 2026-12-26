# Operating substrate as a service

What to do beyond running the binary: provisioning tenants, responding to
abuse, backups, upgrades, billing, and the decisions that are yours rather than
the software's.

First time here: [`GETTING-STARTED.md`](GETTING-STARTED.md) walks through all of
it once. Installing a node: [`INSTALL.md`](INSTALL.md). Several nodes:
[`CELL.md`](CELL.md). Config reference: [`CONFIGURATION.md`](CONFIGURATION.md).
Metrics and alerts: [`OBSERVABILITY.md`](OBSERVABILITY.md). What does not work or
was never tried: [`LIMITATIONS.md`](LIMITATIONS.md).

---

## Before the first customer

**Run it on its own machine.** Multi-tenant execution of untrusted code belongs
on a host where a sandbox escape costs you a rebuild, not your email, your
database, or your VPN. Do not co-locate it with anything you would miss.

**Pick a real isolation tier.** That is `driver.name: gvisor`. `firecracker` has
only been tested against a fake VMM: `noded` refuses it unless you set
`driver.experimental_firecracker: true`, and you should not do that before
`make kvm-test` has passed on that host. The `process` tier is not a boundary.
Leave `driver.allow_process` and `gateway.allow_process_tier_previews` at
`false`, so that no mistake can land there.

**Size the network block.** A /30 per sandbox means a block addresses a
**quarter** of its size. `/19` = 2,046 sandboxes. Undersizing fails at
allocation time, in production, when you are busy.

**Know what a restart costs.** Stopping `noded` pauses every sandbox, which writes the
memory of all of them to disk, and ends the commands that are running. The next start
wakes them. See [Upgrading](#upgrading).

**Size the data volume.** On the `kernel` tier each sandbox gets a disk of
`driver.gvisor_overlay_size_mib`, and the node accepts only as many as fit on the
volume of `node.data_dir` when all are full. With the default of 2 GiB that is
about 45 on 100 GB. Choose a smaller disk, a larger volume, or
[`driver.gvisor_disk_overcommit_ratio`](CONFIGURATION.md#driver). If you
overcommit, watch the free space: a full volume breaks every sandbox on it and the
database. Add as much as your sandboxes use memory, for paused ones. Without that
space they are not paused, and lose their memory when the node restarts.

**Set the secrets out of band.** `SUBSTRATE_JWT_SECRET` and
`SUBSTRATE_ADMIN_KEY` are environment-only and never in YAML, so the config can
be readable and version-controlled while these are not. `deploy/install.sh`
generates them. `SUBSTRATE_API_KEY` only matters on the first start, see
[Rotating keys](#rotating-keys).

---

## Onboarding a tenant

The admin API is off unless `SUBSTRATE_ADMIN_KEY` is set. Generate one with
`printf 'ak_%s\n' "$(openssl rand -hex 24)"`. `subctl admin` reads the same
variable. The [console](CONSOLE.md) does the same in a browser:

```sh
subctl admin orgs create --name "Acme Inc"
subctl admin projects create --org org_... --name production --max-sandboxes 200
subctl admin keys create --org org_... --project prj_...
```

The last command prints the tenant's API key **exactly once**; only its hash is
stored. With `--quiet` it prints the key and nothing else, to pipe into a secrets
manager. There is no "show me the key again": issue a new one and revoke the old
one with `subctl admin keys revoke key_...`. A revoked key stops working with the
next request.

A key made with `--project` (`pk_...`) sees that project only. Without it
(`sk_...`) the key covers the whole organisation, and its holder can make and
revoke project keys with `subctl keys`. On a node set up by an
earlier version the first key (`k_bootstrap`) is an exception: its prefix is `sk_`, but it
covers the project `prj_default` only. `max_sandboxes` is optional; the default
is `limits.max_sandboxes_per_project`.

Every change made through the admin API is recorded with who, when and from where,
and never deleted:

```sh
subctl admin audit --limit 20
subctl admin audit --org org_...
```

### Rotating keys

**The admin key**: edit `noded.env` and restart. It is not in the database, so a
database compromise cannot mint tenants and a database restore cannot resurrect
a rotated key.

**The first tenant key** (`SUBSTRATE_API_KEY`) is different. It is stored when
the database is empty and never read again, so editing `noded.env` changes
nothing. Issue a new key for its organisation, switch your clients, then revoke it:

| | organisation | project | key |
|---|---|---|---|
| a node | `org_local` | `prj_default` | `k_bootstrap` |
| a cell | `org_cell` | `prj_cell` | `k_cell` |

```sh
subctl admin keys create --org org_local   # a node; add --project for less
subctl admin keys revoke k_bootstrap
```

**A sandbox token** that leaked: `subctl tokens revoke SANDBOX_ID` ends all tokens
of that sandbox at once. Changing `SUBSTRATE_JWT_SECRET` ends all tokens of all
sandboxes.

---

## Responding to abuse

You are renting arbitrary code execution to strangers. Expect crypto mining,
outbound port scanning, spam relay attempts, and someone using you to attack a
third party. Plan the response before you need it.

### What the platform already blocks

These need `network.enabled: true` and a tier with networks of its own, so not
`process`.

- **Cloud metadata (IMDS)** - `169.254.0.0/16` and the IPv6 equivalents,
  dropped as forward rule #1. This is the one that turns a sandbox into your
  cloud account.
- **Peer isolation** - sandboxes cannot reach each other, nor the host.
- **RFC1918** - your own private networks are unreachable from a sandbox.
- **Outbound SMTP (25)** - dropped, so you are not a spam relay.
- **Bandwidth** - `network.bandwidth_mbit` per sandbox in each direction, and 500
  new connections per second, so one tenant cannot saturate the uplink.
- **Resource ceilings** - memory, vCPU, TTLs, per-project and per-end-user
  sandbox counts, a 512-process cap, and a per-sandbox disk write cap.

### Egress quotas

Outbound bytes are counted per organisation and calendar month (UTC). The quota
comes from the organisation's [plan](#billing), or from a setting of its own,
which wins:

```sh
subctl admin quotas set org_... --egress-bytes 500000000000
```

`0` returns to the plan's quota, `-1` means unlimited. **Without a plan or a
setting there is no quota.**

The node checks about once a minute. Over the quota, the organisation's sandboxes
lose their network and new ones are refused with `402 egress_quota_exceeded`,
until the month ends or the quota is raised. Traffic of the last minute or two
gets through; at 100 Mbit/s that is up to about 1.7 GB per sandbox. In a fleet
only the second half applies: the cell refuses new sandboxes, and running ones
keep their network.

### What raises an alarm

`noded` watches for three patterns. Each match is logged, counted in
`substrate_abuse_signals_total` and stored as an `abuse_signal` event, at most once
a day for each sandbox and rule. Tenants cannot see these events.

| rule | condition |
|---|---|
| `cpu` | 90% of its CPUs for an hour, with nobody using the sandbox |
| `egress` | 80 Mbit/s for 30 minutes |
| `packets` | `network.abuse_pps` for 5 minutes; off while that is `0` |

**An alarm only alarms.** Nothing is suspended for you, and no setting turns that
on. Thresholds other than `abuse_pps` are fixed. Port scans, attempts on port 25 or
the metadata address, and brute force are not recognised. Watch these as well:

- `substrate_driver_errors_total{op="agent_auth_failed"}`: someone probing the
  agent boundary from inside a sandbox
- `substrate_cell_cross_tenant_denied_total`: someone enumerating sandbox ids

### The lever: suspension

```sh
subctl admin orgs suspend org_... --reason "outbound port scanning"
subctl admin orgs unsuspend org_...
```

It takes effect at once. The organisation cannot create, resume or change
anything; it gets `403 org_suspended` with the reason, so give one that the tenant
may read. Previews stop. What happens to its sandboxes depends on the tier:

| tier | running sandboxes | after the suspension is lifted |
|---|---|---|
| `kernel`, `hv` | paused, with memory and disk | resume when they are used |
| `process` | stopped, files kept | start again |

What was kept is deleted `limits.suspend_grace_hours` (default 72) after the suspension. The events of the organisation say what happened to each sandbox and
until when its disk is kept (`org_suspended`). Keys, usage and audit records stay,
so a disputed bill can still be reconstructed.

In a fleet, suspend **at the cell**. A suspension set on a node lasts only until
its next heartbeat, within about 15 seconds.

---

## Serving a site from a sandbox

A tenant runs a server in their sandbox and exposes its port. The gateway
publishes it at `{port}-{sandbox_id}.{base_domain}`.

```sh
subctl exec sb_... -- sh -c 'python3 -m http.server 8080 >/dev/null 2>&1 &'
subctl ports expose sb_... 8080
```

The agent finds listening sockets by itself within about 2 seconds. `subctl
sandboxes get` lists them under `ports`, with `listening` and `exposed`. **Only an
exposed port is reachable**, and listeners bound to `127.0.0.1` never are: bind
`0.0.0.0`.

Previews are **private** unless exposed with `--public`:

- **Programs** send the port's token, which `ports expose` prints once, as
  `Authorization: Bearer ...` or `X-Sandbox-Token: ...`. Neither header reaches the
  sandbox.
- **Browsers** cannot do that. Your backend sends the token in a
  `POST https://8080-sb_....run.example.com/.substrate/session`, and gets a `url`
  to redirect the visitor to. The URL works once, for a minute, and turns into a
  cookie that lasts an hour. This needs HTTPS. Restarting the gateway signs
  everybody out.
- A token in the address of a page is refused with `401`.

A request to a paused sandbox wakes it, if the port is public or the request is
authorised.

Requirements on your side:

- a **wildcard DNS record** `*.run.example.com` pointing at the gateway
- a **wildcard TLS certificate** for the same. There is no ACME integration:
  terminate TLS in front, or set `gateway.tls_cert` and `gateway.tls_key`
- `gateway.base_domain`, and `gateway.public_url` with a proxy in front
- a domain that is used for nothing else. Script on one preview can set cookies
  for the domain above it, so do not use one that your own site is on. Adding it
  to the [Public Suffix List](https://publicsuffix.org/) closes that between
  tenants too.

On the `process` tier previews are refused unless explicitly enabled, because that
tier has no per-sandbox address to route to and every preview would point at the
node itself.

---

## Backups

### A node

On by default: when the node starts without a recent one, then hourly; 48 are
kept.

```yaml
backup:
  enabled: true
  dir: /var/backups/substrate   # a DIFFERENT volume from node.data_dir
  interval_mins: 60
  keep: 48
```

Each snapshot is a complete copy named `substrate-<time>.db`, which is **opened and
read back** before it counts. "The backup ran" and "the backup works" are
different claims; this collapses them. The log says `backup ok` or
`backup FAILED`, and a copy that cannot be read ends in `.bad`. After a failure the
next attempt follows in 5 minutes. Alert on
[`SubstrateBackupFailing` and `SubstrateBackupStale`](OBSERVABILITY.md#substratebackupfailing).

For a copy at a moment of your choice, with a name that rotation ignores:

```sh
sudo sh -c "set -a; . /etc/substrate/noded.env; noded backup --config /etc/substrate/noded.yaml /var/backups/substrate/manual.db"
```

This is safe while the node runs, and verifies the copy like the scheduled ones. It
does not overwrite an existing file, and does not upgrade the database.

A snapshot contains tenants' environment variables in plain text. Keep copies as
safe as the node.

**What a snapshot does not contain:**

- files in sandboxes, and the memory of paused ones. Nothing backs those up
- images, in `/var/lib/substrate/artifacts`. Keep what you built them from
- `/etc/substrate`. Without `SUBSTRATE_JWT_SECRET` all sandbox tokens end; without
  `SUBSTRATE_ADMIN_KEY` you set a new one

Snapshots stay on this machine. Copying them somewhere else is up to you.

### Restoring

Choose the snapshot in the second line, then run this as root:

```sh
systemctl stop substrate-noded
snapshot=/var/backups/substrate/substrate-....db
set -a; . /etc/substrate/noded.env; set +a
noded restore --config /etc/substrate/noded.yaml "$snapshot"
systemctl start substrate-noded
```

Use the command, not `cp`. SQLite keeps recent changes in files next to the
database. After a crash they are still there, and would be replayed over a copied
snapshot, which undoes or corrupts it without an error. `noded restore` refuses to
run beside a running node, checks the snapshot before it changes anything, and
moves the replaced files to `/var/lib/substrate/pre-restore-<time>/`. If it is
interrupted, `noded` does not start until you run it again.

What the node forgets, it removes: **sandboxes created after the snapshot are
destroyed with their disks** when it starts. The other way round, **sandboxes destroyed
after the snapshot come back**, without their files. They run, count towards quotas and
are billed, so they have to be destroyed again, with `subctl sandboxes destroy` and a
key of their tenant. Your tenants know best which those are: tell them the time of the
snapshot.

Usage since the snapshot is lost, and will not be billed. Keys and tenants created since are gone, and keys revoked since
**work again**: revoke them once more.

To undo a restore, stop the node and restore the `substrate.db` in the
`pre-restore-` directory the same way. Delete that directory once you are sure.

### A cell

The cell does it itself too, so there is no separate timer or service to install.
With `cell.backup_enabled: true` it runs `pg_dump` every
`cell.backup_interval_mins` and writes `substrate-cell-<time>` archives to
`cell.backup_dir`. Each is read back completely. It needs `pg_dump` and
`pg_restore` of at least the server's major version. Without them the cell runs, but
logs `backups cannot run` and raises the alert. With several copies of the cell on one database, one of them does it. The
same two alerts apply.

For a managed database, set `cell.backup_enabled: false` and use the provider's
point-in-time recovery.

To restore, stop every copy of the cell, make an **empty** database, load the
newest archive, and point `SUBSTRATE_DB_URL` in `cell.env` at it:

```sh
systemctl stop substrate-cell
createdb --maintenance-db "$OLD_DB_URL" substrate_restored
pg_restore --no-owner --exit-on-error --dbname "$NEW_DB_URL" ARCHIVE
systemctl start substrate-cell
```

The nodes keep running meanwhile, and so do the sandboxes. Those created after the
archive are unknown to the cell; it takes them over once a node has reported them
for 10 minutes. A node that joined after the archive has to be enrolled again, with a
token [for its node id](CELL.md#add-a-node). Back up `cell.env`, `node-ca.crt` and `node-ca.key` as well.
Without them no node is trusted, and every one must be enrolled again.

---

## Upgrading

1. Read [`CHANGELOG.md`](../CHANGELOG.md) for steps the version needs.
2. Take a copy of the database, on a node with [`noded backup`](#a-node). A node also
   makes one by itself before it changes the schema,
   `/var/lib/substrate/substrate.db.pre-upgrade-v<N>`, and needs as much free space
   as the database is large. **A cell does not:** back Postgres up
   first.
3. Keep the directory of the release you are running, for a rollback.
4. Run `sudo deploy/install.sh` from the new release. It checks your config with
   the new version, and changes nothing that is running.
5. Restart, and wait for `readyz`:

```sh
sudo systemctl restart substrate-noded
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8080/readyz
```

A node of a fleet answers with a certificate from the cell's CA, on the address in
`node.advertise_addr` only. Ask it with the
[CA's certificate](TEMPLATES.md#on-the-nodes-of-a-fleet):

```sh
curl --cacert node-ca.crt --retry 30 --retry-all-errors --retry-delay 1 -fsS https://10.0.0.12:8080/readyz
```

A stop takes up to two minutes: requests in flight end first, then the sandboxes.

**What a restart does to sandboxes.** They all stop. Commands that were running are
lost. Those that were paused before the stop stay paused.

| tier | files | memory and background processes | afterwards |
|---|---|---|---|
| `kernel` | kept | kept, by pausing | go on by themselves |
| `hv` | kept | kept, by pausing; never tried on real hardware | go on by themselves |
| `process` | kept | lost | start again by themselves |

`noded` is ready before they are all awake: it wakes four at a time, requests go first,
and it waits while memory is short. After a request that found too little memory it holds
back for 30 seconds, so that the next try can have what becomes free, and then goes on for
at least as long. Pausing can fail, for example without enough disk
space. Such a sandbox starts again by itself from its files.

**After a crash** of `noded`, `kernel` sandboxes run on. The next `noded` takes them over
with their memory and processes, if it starts within 10 minutes; systemd does that after
2 seconds. Running commands are lost. `noded` serves nobody until that is done. It waits
up to 30 seconds for sandboxes that do not answer, for all of them at the same time, and
after 90 seconds it stops those that are left. A sandbox that cannot be taken over starts again
from its files, which counts in `substrate_driver_errors_total{op="adopt"}`.

**An upgrade of `runsc`** does not cost memory either. Sandboxes that run or are paused
stay on a copy of the version they have, and change to the new one when they next start
without saved memory. That also keeps the old version's security bugs. `noded` logs at
each start how many sandboxes are on another version. To move them all, at the price of
their memory, set `driver.gvisor_keep_old_runsc: false` before the restart.
`tools/gvisor/fetch.sh` installs the release that the tests use, in a directory of its own
such as `/usr/local/bin/runsc-20261214`, and makes `runsc` a link into it. Delete the
directories of earlier releases when you like; `noded` does not need them. Do not go below
release 20261214: sandboxes that do nothing would use 5 % of a CPU core each, not 0.2 %.
Sandboxes that stay on an older copy after the upgrade do so too.

Upgrading from a version without disks on the `kernel` tier is the exception: what
the old version wrote is gone once `noded` stops, so those files are lost one last
time.

There is no live migration and no way to upgrade a single node without this. In a
fleet, [drain](CELL.md#when-a-node-fails) the node first so that nothing new
arrives, and wait for its sandboxes to end.

In a fleet, upgrade the cell first, then the nodes one at a time and without a
long pause: no test runs a cell and nodes of different versions together.
Migrations of a large Postgres database hold up writes while indexes are built.

### Rolling back

Run the installer of the *old* release while the node is stopped:

```sh
sudo systemctl stop substrate-noded
sudo deploy/install.sh
sudo systemctl start substrate-noded
```

If the database schema has changed since, the old version stops with
`database schema is newer than this binary`. Two ways out:

- **Go back to the copy from before the upgrade.** Everything since is lost. Do
  this while the *new* version is still installed, because it has the restore
  command: restore `substrate.db.pre-upgrade-v<N>` as
  [above](#restoring), then install the old release.
- **Let the old version use the new database**, with
  `noded --allow-newer-schema` in a `systemctl edit substrate-noded` drop-in. Only
  do this if the changelog says that it is safe for that version. Remove it with
  the next upgrade.

Versions without schema versions, from before `noded --version` existed, do *not*
notice a newer database and start on it, and they have no `deploy/install.sh`. So
save the old binaries, `/etc/systemd/system/substrate-noded.service` and
`/etc/substrate` before you upgrade from one. To go back, with the service stopped,
restore the `pre-upgrade-v0` copy with the *new* `noded` as [above](#restoring), then
put the saved files back by hand, run `sudo systemctl daemon-reload` and start it.

---

## A damaged sandbox disk

On the `kernel` tier a disk is checked before each start. A crash of the host is
repaired by its journal. If the check finds more, the sandbox does not start, its
state becomes `error`, and the log says `check sandbox disk`. Nothing is deleted.
Try a repair by hand, which may lose files, and start the sandbox again:

```sh
image=/var/lib/substrate/gvisor-disks/sb_.../disk.img
cp --sparse=always "$image" /somewhere/with/space/
e2fsck -fy "$image"
subctl sandboxes resume sb_...
```

---

## Billing

Usage is metered continuously and priced by
[`internal/billing`](../internal/billing). Prices are in **nano-cents** per unit
(1e-9 of a cent) so a per-second price does not round to zero. The `billing`
section of the config is the plan of every organisation that has no other:

```yaml
billing:
  currency: usd
  sandbox_second_nano_cents: 300           # residency
  cpu_second_nano_cents: 2000
  gib_hour_nano_cents: 1200000000          # $0.012 / GiB-hour
  egress_gb_nano_cents: 9000000000         # $0.09 / GB
  included_cents: 0                        # free tier
  minimum_cents: 0
```

Plans of your own have versions that never change. An organisation stays on the
version it was given until you move it:

```sh
subctl admin plans create --id pro --currency usd --included-cents 500 --egress-quota-bytes 1000000000000 \
  --price sandbox_second=300 --price egress_gb=9000000000
subctl admin plans assign org_... --plan pro --version 1
```

`subctl admin plans list` shows every version, and `subctl admin plans show org_...`
the one an organisation is on.

**From when a change counts:**

- Prices changed in the config apply from the restart on. Earlier usage keeps the price
  it had, also in a month that has no invoice yet. A changed `billing.currency` applies
  from the start of the next month, because an invoice has one currency.
- The first start of a version that records prices takes those in the config for all
  earlier usage. So do not change prices in the same restart as that upgrade.
- A plan that you assign, or any change inside an hour, counts from the next
  full hour.

**Prices recorded with a wrong clock.** If the clock was ahead when prices were
recorded, the next start with the right time corrects that by itself, unless usage was
recorded with the wrong time as well. Then a change of prices stops the start with
`the clock says ...`. Check the clock first. If it is right now, stop the service, back
the database up, and tell the database that the prices were recorded now:

```sql
-- SQLite; on Postgres use (extract(epoch FROM now()) * 1000)::bigint for the time.
DELETE FROM default_plans WHERE effective_from > unixepoch() * 1000;
UPDATE default_plans SET created_at = unixepoch() * 1000 WHERE created_at > unixepoch() * 1000;
```

An invoice for a month is written and frozen a day after the month ends (UTC), up
to three months back if the node was down. In a fleet it can take
[up to a week](CELL.md#invoices).

Usage that arrives after that is charged on the next invoice, as an entry under
`adjustments` with the month it belongs to, at that month's prices and credit. The
invoice of a month that is still running does not show adjustments. This works for as
long as the usage is kept (`limits.usage_retention_days`).

Tenants read theirs with
`subctl invoice` (`GET /v1/usage/invoice`), and their plan with `subctl plan`. You
read them at `/v1/admin/orgs/{id}/invoices`, and any period at
`/v1/admin/orgs/{id}/invoice?from=&to=`. In a fleet, only the cell does this.

**Unpriced deployments invoice zero.** The software does not guess a price. On the
`process` tier traffic cannot be measured, so a price for egress is refused there.

**No payment processor is wired.** `billing.PaymentProvider` is an interface that
nothing calls; invoices are numbers for you to collect. Charging real money is an
explicit decision requiring live credentials, and the interface requires
idempotency on retry because a retry that charges twice is the worst bug in that
package.

---

## What is still your decision

- Provisioning the separate host, and its firewall
- A reporting address in [`SECURITY.md`](../SECURITY.md)
- TLS certificates (there is no ACME integration; terminate in front)
- Where copies of the backups go
- Choosing and wiring a payment processor
- Legal review of [`ACCEPTABLE-USE.md`](ACCEPTABLE-USE.md) and your terms
- Whether your jurisdiction and your upstream provider's AUP permit what you
  are about to sell

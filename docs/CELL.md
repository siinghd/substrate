# Running a cell

A **cell** is the control plane for several nodes. It keeps organisations, keys
and placements in Postgres, decides which node runs a new sandbox, and forwards
later requests there. One node on its own does not need one.

Tested with several real nodes on Postgres 17, on the `process` tier and on one
machine. Never yet with gVisor nodes, or over a real network.
[`LIMITATIONS.md`](LIMITATIONS.md#availability-and-scale) has the rest.

The cell is its own program, `substrate-cell`. The nodes run `noded` in
`mode: node`. (`noded` with `mode: cell` is refused.)

## Install the cell

```sh
sudo deploy/install.sh --role cell
```

Then edit `/etc/substrate/cell.env`:

| variable | value |
|---|---|
| `SUBSTRATE_DB_URL` | A Postgres database of its own; 17 is what the tests use. Use `sslmode=verify-full` across a network. Keep the single quotes around the value: a URL with `&` breaks the check below without them. |
| `SUBSTRATE_ADMIN_KEY` | Generated. The operator's key: adds tenants and nodes. |
| `SUBSTRATE_NODE_SECRET`, `SUBSTRATE_JWT_SECRET`, `SUBSTRATE_API_KEY` | Generated. |

The installer has also made a CA for the traffic between the cell and its nodes,
`node-ca.crt` and `node-ca.key` in `/etc/substrate`. Without them no node can be
added or reached, so back them up with `cell.env`.

Settings are in `/etc/substrate/cell.yaml`; see the `cell` section of
[`CONFIGURATION.md`](CONFIGURATION.md#cell). Start it:

```sh
sudo sh -c 'set -a; . /etc/substrate/cell.env; sed s,/run/credentials/substrate-cell.service,/etc/substrate, /etc/substrate/cell.yaml | substrate-cell --config - --check-config'
sudo systemctl enable --now substrate-cell
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8090/readyz
```

The first line checks the config with the secrets loaded. It replaces the directory of
the certificates, because the one in `cell.yaml` exists only for the running service.

Metrics are on `127.0.0.1:9091`, not on 9090 as on a node, so that both can run on one
machine; [`OBSERVABILITY.md`](OBSERVABILITY.md#alerts) shows the scrape jobs.

The unit needs no privileges: it runs as a throwaway user with no capabilities
and a read-only system. It reads its files through systemd credentials, so
certificates need a `LoadCredential=` line; the unit has an example.

Put a TLS proxy in front, as in [`INSTALL.md`](INSTALL.md#5-dns-and-tls), with
port 8090 instead of 8080, and for [previews](#previews) the port of `gateway.listen`,
8443 in the example config, instead of 8081. The nodes use the same address as your
tenants. The proxy has to be in `api.trusted_proxies`: all nodes and tenants come from
its address, and one address may otherwise have only
[so many connections](CONFIGURATION.md#connection-limits).

## Trust between cell and nodes

- The transport is TLS in both directions with a private CA. The cell issues each
  node a certificate when it joins, and the node renews it by itself. Plaintext needs an explicit
  `cell.allow_plaintext_dev: true`. That setting is for one machine: these
  connections carry credentials.
- The cell tells a node which tenant a request belongs to in a signed assertion
  that lives for at most 60 seconds. A node takes tenant identity from nothing
  else.
- An enrolment token admits one machine, once, until it expires. Whoever uses a
  token for the shared fleet will be sent tenants' code, so treat it like a root
  password.
- A machine that belongs to one organisation runs only that organisation's
  sandboxes. Which one is decided by the token, not by the machine.
- The certificate of a node names the node, and in the shared fleet also its address.
  A customer's machine could claim the address of the cell, so its certificate has
  none, and tools that check the address (`curl --cacert`) do not accept it.

A customer's machine says what its owner likes, so the cell checks what nodes report:

- Usage has to be possible for the size of the sandbox, and an hour holds one hour of
  running time and at most 600 samples and 600 events per sandbox. An event has at
  most 4 KiB of data. Records older than the retention (`limits.raw_usage_retention_days`,
  `limits.retention_days`, 32 days at most) are not taken.
- What breaks these rules is dropped, logged, and counted by reason in
  `substrate_cell_node_records_dropped_total`.
- A machine with an owner may send messages of 4 MiB, and 64 KiB of reports per second
  on average and per copy of the cell. Beyond that it has to wait, and loses nothing.
- Of a node's templates and images 4096 each are kept.

## Add a node

Install it as in [`INSTALL.md`](INSTALL.md), then in `noded.yaml`:

```yaml
mode: node
node:
  region: eu-1
  advertise_addr: 10.0.0.12:8080   # a literal IP the cell can reach
  mem_total_mib: 64000
api:
  listen: 10.0.0.12:8080
```

and in `noded.env`:

```sh
SUBSTRATE_CELL_URL=https://cell.example.com
# Used once; see below. Nothing may follow a value on its line, not even a comment.
SUBSTRATE_ENROLL_TOKEN=...
```

The token comes from the cell. `subctl admin` reads the cell's admin key from
`SUBSTRATE_ADMIN_KEY`:

```sh
export SUBSTRATE_URL=https://cell.example.com
subctl admin enroll-tokens create --shared
```

The token is shown this once; `--quiet` prints it and nothing else. Use
`--org org_...` instead of `--shared` for a machine that belongs to a customer. To
replace a machine but keep its node id, add `--node nd_...`; the old machine
is locked out, and its own token cannot be repeated any more. Tokens last an hour unless `--ttl` says otherwise, at most a week
(604800 seconds). List and withdraw unused ones with `subctl admin enroll-tokens list`
and `delete`.

The node keeps its credentials in `{data_dir}/cell.json`, so the token can be
removed from `noded.env` afterwards.

The cell opens connections to its nodes, so the node's API must be reachable from
the cell, and from nobody else. Machines behind NAT are not supported yet: they are
refused with `node_unreachable`, and the token stays valid. The
clocks of cell and node must agree to within 10 seconds.

Images are files on the nodes. Register each one on every node that should offer it,
with that node's admin key and the same name. A joined node answers over HTTPS only,
with a certificate from the cell's private CA for its `node.advertise_addr`. Copy
`/etc/substrate/node-ca.crt` from the cell to where you run `subctl`, never
`node-ca.key`, and then:

```sh
export SUBSTRATE_CA_CERT=node-ca.crt
export SUBSTRATE_URL=https://10.0.0.12:8080   # node.advertise_addr
export SUBSTRATE_ADMIN_KEY=ak_...             # from this node's noded.env
subctl admin images create --name alpine --rootfs /var/lib/substrate/artifacts/templates/alpine-0123456789ab
```

With `curl` use `--cacert node-ca.crt`, also for `/readyz`.
[`TEMPLATES.md`](TEMPLATES.md#on-the-nodes-of-a-fleet) shows how to build an image.

The certificate of a customer's machine names no address, so `subctl` refuses it. Run
this **on that machine itself** instead, where nobody can stand between `curl` and the
node:

```sh
printf 'Authorization: Bearer %s\n' "$SUBSTRATE_ADMIN_KEY" |
  curl -k -fsS https://10.0.0.12:8080/v1/admin/images -H @- -H "Idempotency-Key: $(openssl rand -hex 16)" \
    -d '{"name":"alpine","rootfs_path":"/var/lib/substrate/artifacts/templates/alpine-0123456789ab"}'
```

The cell answers image requests with `501 not_on_cell`. Tenants, keys and plans belong to the cell; what you create
on a node is unknown to it.

Deleting a template on the cell deletes it on the nodes too. An active node that does
not answer makes the request fail with `503 node_unavailable`; repeat it. A node that is
already down is skipped, and may keep its copy, which keeps the image it uses from
being deleted there. Once the node is back, create the template again with the same id,
and delete it again.

## When a node fails

This shows every node, with its state, memory and last heartbeat:

```sh
subctl admin nodes list
```

After 45 seconds of silence a node gets no
new sandboxes, and after 60 requests for its sandboxes fail at once with
`node_unavailable`. If it comes back, everything on it is usable again. A create
whose answer was lost can take up to 2 minutes until a retry with the same
`Idempotency-Key` gets its result.

After `cell.node_lost_after_mins` (60) it is given up. Its sandboxes are reported
to their tenants as lost, and are destroyed should the node come back. Usage from
after that moment is not billed, as the tenant was told that the sandbox was gone;
`substrate_cell_usage_after_loss_seconds_total` counts it. Up to then it is billed,
including the time in which the node could not be reached.

If many nodes fall silent at once, the network or the cell's address is a likelier
cause than the machines. So no node is given up while every node is silent, or more
than half of those with the same owner (the shared fleet counts as one owner). A
single node among several is given up as usual. **A fleet of one node has no such
protection**: the cell cannot tell an outage from a dead machine, so raise
`cell.node_lost_after_mins` there. The cell logs `most of the fleet is silent`, and
`substrate_cell_node_losses_withheld` is above zero. If the machines really are gone,
remove them with `--force`.

After such an outage the nodes have 2 minutes to report before any of them is given up,
because they do not all come back at the same moment. The same holds after the cell has
started, after its own clock has jumped, and after it was suspended.

- `subctl admin nodes drain nd_...` stops new sandboxes from being placed on a node.
  Those on it stay, as their disks are there. `subctl admin nodes resume` undoes it.
- `subctl admin nodes remove nd_...` removes a node and ends its credentials. While it
  has sandboxes this needs `--force`, which gives them up as lost.

## Invoices

The invoices of a month are written at the earliest a day after it has ended and 30
minutes after the cell started. An organisation that had sandboxes on a node which has
not yet delivered its usage up to the end of the month waits for that node, at most
until 7 days after the end of the month. The others get their invoices without waiting.
The log names the nodes (`invoices wait for usage`). Removing a node that is gone for
good ends the wait earlier.

An invoice is never changed. Usage that arrives later is charged on the organisation's
next invoice, as an [adjustment](OPERATING.md#billing). It is logged, and counted in
`substrate_cell_usage_after_invoice_seconds_total`. Do not bill it by hand as well.

## Previews

With `gateway.enabled: true` the cell serves the previews of all nodes under one
wildcard domain. Give the nodes the same `gateway.base_domain`, and the public
address of the cell's gateway as `gateway.public_url`.

A node counts as `down` in `substrate_cell_nodes` after a minute, which raises
[`SubstrateNodeDown`](OBSERVABILITY.md#substratenodedown).

## Several copies of the cell

Several `substrate-cell` processes may share one database, with the same `cell.env`
and CA, behind one load balancer. Any of them can answer any request. They divide up
backups and other periodic work through locks in the database.

## Backups

The cell backs its database up with `pg_dump` when `cell.backup_enabled` is true,
so `pg_dump` and `pg_restore` of at least the server's major version must be
installed. For a managed database, turn this off and use the provider's
point-in-time recovery instead: a dump loses everything since the last one.
[`OPERATING.md`](OPERATING.md#a-cell) describes restoring one.

## Upgrading a fleet from before enrolment tokens

**Sandboxes do not survive this upgrade.** The old cell created them all under one key
of the node and did not record their projects, so afterwards no tenant can reach them,
and they are neither listed nor billed. Have your tenants copy out what they need, and
end the sandboxes, while the old version still runs. Those that are left keep running:
the cell logs each one, and `GET /v1/admin/nodes` lists them as `unclaimed_sandboxes`.
To end them, remove their node with `--force` and enrol it again with a token for its
node id; the cell then has it destroy them.

A node that has not joined again `cell.node_lost_after_mins` (60) after the old cell last
heard of it may be given up, and whatever was on it is destroyed when it returns. Raise
the setting if the steps below will take longer.

1. Back up Postgres.
2. Run `deploy/install.sh --role cell` on the cell; it also makes the node CA. Remove
   `SUBSTRATE_ENROLL_TOKEN` from `cell.env`. Restart the cell.
3. Remove `SUBSTRATE_NODE_API_KEY` and `SUBSTRATE_BYO` from each `noded.env`, set
   `SUBSTRATE_CELL_URL` to an `https://` address, and give each node a token of its
   own. A node whose id looks like `nd_` and 13 characters keeps it with a token for
   that `node_id`; others join as new nodes.

## Try it on one machine

```sh
docker compose -f deploy/docker/compose.dev.yaml up --build
```

This starts Postgres, a cell and one process-tier node with public secrets. The
node waits for a token; the first lines of the file show how to give it one. It is
for evaluation only. There is no production image of `noded`: it needs the
host's namespaces, nftables and KVM.

`deploy/docker/` also has images for the cell and for the MCP server. The cell
image has no `pg_dump`, so set `cell.backup_enabled: false` there.

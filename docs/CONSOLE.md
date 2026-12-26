# The operator console

A web page for running Substrate: what is running and how full it is, machines,
sandboxes, organisations with their projects, keys, quotas, plans and invoices,
images, and the audit log. `noded` and the cell serve it themselves; there is nothing
to install.

It is for you, the operator, and not for your customers: whoever has the admin key can
do everything in it. It uses the same [admin API](openapi.yaml) as `subctl admin`, so
every change is in the audit log.

## Open it

The example configs turn it on, on loopback only. A config from an earlier version
needs this line and a restart:

```yaml
api:
  console_listen: 127.0.0.1:8082   # 8092 on a cell, so that both fit on one machine
```

From your own computer, open an SSH tunnel and leave it running:

```sh
ssh -L 8082:127.0.0.1:8082 you@your-server
```

Then open <http://127.0.0.1:8082> and sign in with `SUBSTRATE_ADMIN_KEY`, which is in
`/etc/substrate/noded.env` on a node and in `cell.env` on a cell. `make dev` runs a
console too and prints its address and key.

In a private network or a VPN you can put it on the server's private address instead.
The console has no TLS, so the config check refuses public addresses, names, and
`0.0.0.0`: the admin key would cross the network for anyone to read. Many clouds
forward a public address to the private one of a server. The check cannot see that, so
block the port in the cloud's firewall there.

## In a fleet

Use the console of the cell. It has the machines and the tokens that new ones join
with. The console of a single node shows what that node knows: its sandboxes and
images. Images are files on the nodes, so they are registered there.

## What it does not do

- It does not look into sandboxes. You see what a sandbox takes and why it failed, not
  its files, commands or environment. To stop a tenant's sandboxes, suspend the
  organisation.
- It has no accounts. Everybody signs in with the same key, and the audit log tells
  keys apart, not people.
- It has no history. Charts over time are in the
  [Grafana dashboard](OBSERVABILITY.md#dashboard).

## Security

- The key stays in the browser tab, in `sessionStorage`. Sign out when you are done:
  browsers can bring a closed tab back with everything in it, and a duplicated tab has
  a copy of its own. The key is sent as a header, never as a cookie, so another website cannot make
  your browser use it.
- The listener answers `/v1/admin/*` and `/readyz` and nothing else of the API.
- The page loads nothing from other servers, and its content security policy forbids
  scripts that are not part of it. What tenants enter is shown as text only.
- Sandboxes of the `kernel` and `hv` tiers cannot reach the listener, and previews cannot be pointed at its port.

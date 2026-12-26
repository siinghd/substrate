# Getting started as an operator

From an empty machine to a working node, with a tenant, a sandbox, a public
preview, a backup that you have restored, an upgrade and a rollback.

`deploy/getting_started_test.go` runs the commands of this page, as
written, but without root. It uses the `process` tier and a throwaway directory,
and replaces only the lines that need the internet. What nobody has tested yet is
in [`LIMITATIONS.md`](LIMITATIONS.md). Read that before you let a stranger in.

You need a **dedicated** Linux machine with systemd and cgroup v2, the tools
`curl`, `openssl`, `jq`, `zstd`, `ip` (iproute2), `nft` (nftables) and
`iptables`, and Go 1.26.12 if you build from a checkout. Run everything in one
shell, as a user who may use `sudo`.

## 1. Install

In a checkout:

```sh
make bin
```

Or unpack a release archive instead; [`INSTALL.md`](INSTALL.md#2-get-the-files)
shows how to check it. Either way, go on in its top directory:

```sh
sudo tools/gvisor/fetch.sh /usr/local/bin/runsc
sudo deploy/install.sh
```

## 2. Configure

Set `gateway.base_domain` and `gateway.public_url` to a domain of yours. The rest
of the example config suits a machine with more than 16 GiB of memory; otherwise
lower `node.mem_total_mib`, or set it to `0` to use what the machine has, less a
reserve.

```sh
sudoedit /etc/substrate/noded.yaml
```

The check loads the secrets too, because they are part of what it checks:

```sh
sudo sh -c 'set -a; . /etc/substrate/noded.env; noded --config /etc/substrate/noded.yaml --check-config'
sudo systemctl enable --now substrate-noded
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8080/readyz
```

`readyz` answers once the database can be written and the isolation tier works. If
it never does, `journalctl -u substrate-noded` says why.

## 3. Register an image

Sandboxes start from an image, a root filesystem on the node. This one is Alpine.
[`TEMPLATES.md`](TEMPLATES.md) covers container images.

```sh
work=$(mktemp -d)
image=alpine-minirootfs-3.25.1-$(uname -m).tar.gz
curl -fsSL -o "$work/$image" "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/$(uname -m)/$image"
(cd "$work" && sha256sum --check --ignore-missing <<'SUMS'
b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53  alpine-minirootfs-3.25.1-x86_64.tar.gz
ec3045bc27d4fdb0a6f4405f7f8a71058477832225c03f853f062e949d442964  alpine-minirootfs-3.25.1-aarch64.tar.gz
SUMS
)
rootfs=$(sudo templates-build --name alpine --from-oci-tar "$work/$image" | sed -n 's/^==> installed //p')
```

`subctl admin` reads the operator's key from the environment:

```sh
export SUBSTRATE_URL=http://127.0.0.1:8080
export SUBSTRATE_ADMIN_KEY=$(sudo sed -n 's/^SUBSTRATE_ADMIN_KEY=//p' /etc/substrate/noded.env)
subctl admin images create --name alpine --rootfs "$rootfs"
```

## 4. Create the first tenant

A tenant is an organisation. It has projects, and keys that belong to one project
or to the whole organisation.

```sh
org=$(subctl admin orgs create --name "Acme Inc" | jq -r .id)
project=$(subctl admin projects create --org "$org" --name production --max-sandboxes 20 | jq -r .id)
export SUBSTRATE_KEY=$(subctl admin keys create --org "$org" --project "$project" | jq -r .key)
```

The key is shown this once; the node keeps only a hash. From here on `subctl` acts
as the tenant. The tenant makes a template from your image:

```sh
subctl templates create --name alpine --image alpine --mem-mib 512 --vcpus 1
```

## 5. Run the first sandbox

```sh
sb=$(subctl sandboxes create --template alpine | jq -r .id)
subctl exec "$sb" -- uname -r
```

On the `kernel` tier the answer ends in `gvisor`. Anything else means that the
sandbox runs on your own kernel: stop, and check `driver.name`.

## 6. Open a preview URL

Start a web server in the sandbox, and expose its port:

```sh
subctl exec "$sb" -- apk add --no-cache busybox-extras
subctl exec "$sb" -- sh -c 'mkdir -p site && echo "hello from the sandbox" > site/index.html'
subctl exec "$sb" -- httpd -p 8000 -h site
preview=$(subctl ports expose "$sb" 8000)
echo "$preview" | jq -r .url
```

The port is private: a request needs the port's token, which was printed this
once. Before DNS and TLS are in place, ask the gateway directly:

```sh
host=$(echo "$preview" | jq -r .url | sed 's|^[a-z]*://||; s|[:/].*||')
token=$(echo "$preview" | jq -r .token)
curl --retry 5 --retry-all-errors -fsS http://127.0.0.1:8081/ -H "Host: $host" -H "Authorization: Bearer $token"
```

For the URL to work from outside you need a TLS proxy, a wildcard DNS record and a
wildcard certificate: [`INSTALL.md`](INSTALL.md#5-dns-and-tls).
`subctl ports expose "$sb" 8000 --public` lets everybody in without a token.
[`OPERATING.md`](OPERATING.md#serving-a-site-from-a-sandbox) explains how a
browser signs in to a private one.

## 7. Back up, and restore

The node backs its database up when it starts and then every hour, and reads each
copy back. This must print `1`:

```sh
curl -fsS http://127.0.0.1:9090/metrics | sed -n 's/^substrate_backup_ok //p'
```

Take one more copy by hand, now that there is a tenant in it:

```sh
snapshot=/var/backups/substrate/manual-$(date -u +%Y%m%dT%H%M%SZ).db
sudo sh -c "set -a; . /etc/substrate/noded.env; noded backup --config /etc/substrate/noded.yaml $snapshot"
```

A backup counts when it has been restored. Make a change that the copy does not
have, go back, and see that the change is gone:

```sh
subctl admin orgs create --name "Created after the backup"
sudo systemctl stop substrate-noded
sudo sh -c "set -a; . /etc/substrate/noded.env; noded restore --config /etc/substrate/noded.yaml $snapshot"
sudo systemctl start substrate-noded
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8080/readyz
subctl admin orgs list | jq -r '.orgs[].name'
```

Copy three things off the machine, again and again: the newest snapshot,
`/etc/substrate`, and your images. A backup does **not** contain the files inside
sandboxes. [`OPERATING.md`](OPERATING.md#backups) has the details.

## 8. Upgrade

Read [`CHANGELOG.md`](../CHANGELOG.md) for steps the new version needs. Then
install from the new release, or the new checkout after `make bin`:

```sh
sudo deploy/install.sh
sudo systemctl restart substrate-noded
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8080/readyz
noded --version
```

**A restart pauses every sandbox** and then wakes it again, with its files and background
programs. Commands that are running are lost. Tell your tenants before you do it.

## 9. Roll back

Keep the directory of the version you ran before. To return to it, stop the node
and run the installer of the *old* release:

```sh
sudo systemctl stop substrate-noded
sudo deploy/install.sh
sudo systemctl start substrate-noded
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8080/readyz
```

If the upgrade changed the database schema, the old version refuses to start and
says so. [`OPERATING.md`](OPERATING.md#rolling-back) has the two ways out. A version
from before `noded --version` existed neither refuses nor has an installer: follow
the steps for it on that page instead.

## Next

- [`INSTALL.md`](INSTALL.md): firewall, TLS proxy, DNS
- [`OPERATING.md`](OPERATING.md): suspending a tenant, quotas, plans, invoices
- [`OBSERVABILITY.md`](OBSERVABILITY.md): alerts
- [`CELL.md`](CELL.md): more than one node

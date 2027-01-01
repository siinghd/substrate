# Installing a node

One machine running `noded` with the `kernel` (gVisor) tier, in detail.
[`GETTING-STARTED.md`](GETTING-STARTED.md) is the short way from here to a first
sandbox. For several nodes behind one API add a control plane:
[`CELL.md`](CELL.md).

> CI follows this procedure on amd64 with gVisor and systemd, up to one command in a
> sandbox. On arm64 it was done once by hand, without systemd. [`LIMITATIONS.md`](LIMITATIONS.md) says what is known to work.

## 1. Prerequisites

- A **dedicated** Linux machine, amd64 or arm64, with systemd and cgroup v2.
  Untrusted code runs here; keep nothing else on it that you would miss. Linux 5.14
  or later is better: it can end a whole sandbox at once.
- `nft` (nftables), `ip` and `tc` (iproute2), `iptables` and `sysctl`, and for this
  guide `curl` and `openssl`. Limiting bandwidth uses the kernel modules
  `sch_tbf`, `sch_ingress`, `cls_matchall` and `act_police`; without them set
  `network.bandwidth_mbit: 0`.
- One `noded` per machine. Its sandbox network, `100.64.0.0/19` by default, must not
  overlap other routes such as a VPN's.
- For the `kernel` tier, Linux 5.8 or later with loop devices and overlayfs, and
  `mkfs.ext4` and `e2fsck` (e2fsprogs). Every distribution has them; many containers
  do not. `noded` names what is missing and does not start.
- `runsc`, also for the `kernel` tier. This fetches the release the tests run
  against and checks its SHA-512. It needs `zstd`:

  ```sh
  sudo tools/gvisor/fetch.sh /usr/local/bin/runsc
  ```

- For the `hv` tier, see [below](#hv-tier) instead.

## 2. Get the files

**A release archive.** Check it, then unpack it:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify substrate_VERSION_amd64.tar.gz --repo OWNER/REPOSITORY
tar -xzf substrate_VERSION_amd64.tar.gz && cd substrate_VERSION_amd64
```

Archives are on the repository's releases page. If there is none, build from a checkout.

**Or a checkout.** Build as an ordinary user with Go 1.26.12, not as root:

```sh
make bin
```

## 3. Install

```sh
sudo deploy/install.sh --dry-run
sudo deploy/install.sh
```

The installer verifies the checksum of every binary, then creates:

| path | mode | what |
|---|---|---|
| `/usr/local/bin/{noded,subctl,templates-build}` | 0755 | binaries |
| `/usr/local/lib/substrate/substrate-shim` | 0755 | guest agent |
| `/etc/substrate/noded.yaml` | 0640 | config, from the example |
| `/etc/substrate/noded.env` | 0600 | generated secrets |
| `/etc/systemd/system/substrate-noded.service` | 0644 | unit |
| `/var/lib/substrate`, `/var/backups/substrate` | 0700 | data, backups |

It never starts, stops or restarts a service. Run it again to upgrade: an
existing config or secrets file is left alone. [Upgrading](OPERATING.md#upgrading)
says what else to think of. Change the unit with
`systemctl edit substrate-noded`, because the installer replaces the file.

## 4. Configure

Edit `/etc/substrate/noded.yaml`. At least:

- `gateway.base_domain` and `gateway.public_url`: your domain
- `node.mem_total_mib`: memory for sandboxes, leaving some for the host. `0` works it
  out: all of it, less 10% and at least 512 MiB
- `backup.dir`: a different volume from `node.data_dir`
- `driver.gvisor_overlay_size_mib`: the disk of each sandbox. The volume of
  `node.data_dir` has to [hold them all](OPERATING.md#before-the-first-customer)

`node.data_dir` must be a directory of its own, with mode 0700. `noded` takes a lock
in it and cleans up what it does not know.

[`CONFIGURATION.md`](CONFIGURATION.md) lists every key. Check the result with
the secrets loaded:

```sh
sudo sh -c 'set -a; . /etc/substrate/noded.env; noded --config /etc/substrate/noded.yaml --check-config'
```

## 5. DNS and TLS

`noded` listens on loopback. Put a TLS proxy in front, and point two DNS records
at it: one for the API and a **wildcard** for previews.

```
api.example.com.     A  203.0.113.10
*.run.example.com.   A  203.0.113.10
```

An nginx example. It forwards `/v1/` and nothing else, so `/metrics` and other
operator endpoints stay private:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }

server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_certificate     /etc/ssl/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/api.example.com/privkey.pem;

    location /v1/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        # Overwrite, never append: a client could have sent its own.
        proxy_set_header X-Forwarded-For $remote_addr;
        # Command output and uploads are streamed. noded has limits of its own.
        proxy_buffering off;
        proxy_request_buffering off;
        client_max_body_size 0;
        proxy_read_timeout 1h;
    }
    location / { return 404; }
}

server {
    listen 443 ssl;
    server_name *.run.example.com;
    ssl_certificate     /etc/ssl/run.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/run.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        # How large an upload may be is up to the tenant's program.
        proxy_buffering off;
        proxy_request_buffering off;
        client_max_body_size 0;
        proxy_read_timeout 1h;
    }
}
```

`api.trusted_proxies` must contain the proxy's address. Without it all clients share
one rate limit and the [connections of one address](CONFIGURATION.md#connection-limits). A wildcard certificate needs a DNS challenge.

Use a domain for previews that serves nothing else; see
[`OPERATING.md`](OPERATING.md#serving-a-site-from-a-sandbox).

Firewall the machine so that only the proxy and your own SSH are reachable. `noded`
manages one nftables table of its own and adds two ACCEPT rules for its interfaces
to the `iptables` FORWARD chain, because a firewall such as Docker's would drop the
sandboxes' traffic otherwise. Reloading your firewall must not flush either.

## 6. Start

```sh
sudo systemctl enable --now substrate-noded
curl --retry 30 --retry-all-errors --retry-delay 1 -fsS http://127.0.0.1:8080/readyz
```

If it does not answer, `journalctl -u substrate-noded` says why.

`/readyz` fails while the database cannot be written, the isolation tier does not
work, or the node is stopping; point a load balancer at it. `/livez` (also
`/healthz`) only says that the process answers. Neither needs a key.

## 7. Smoke test

This builds an image from Alpine, registers it, and runs a command in a sandbox.
It passes only if the sandbox runs on gVisor's kernel and can resolve names. It needs
`python3`, and the first tenant key, `SUBSTRATE_API_KEY` in `noded.env`, still valid:

```sh
sudo tools/ci/node-smoke.sh   # from a checkout
```

[`TEMPLATES.md`](TEMPLATES.md) explains the same steps for your own images, and
[`OPERATING.md`](OPERATING.md#onboarding-a-tenant) how to add the first tenant.

## `hv` tier

The Firecracker tier has not been validated on real hardware. `noded` refuses it
until you set `driver.experimental_firecracker: true`. Before you do:

1. Check that the host can run it: [`KVM-AVAILABILITY.md`](KVM-AVAILABILITY.md).
2. Install `firecracker` and `jailer` from the same v1.18 release into
   `/usr/local/bin`, checking the published SHA-256. Keep those names.
3. Fetch a kernel and build a disk: [`TEMPLATES.md`](TEMPLATES.md#hv-tier).
4. In a checkout, run `make kvm-test` on **that** host. If it does not pass, do not enable the
   tier.

## Uninstall

```sh
sudo systemctl disable --now substrate-noded
sudo deploy/install.sh --uninstall
```

`/etc/substrate`, `/var/lib/substrate` and `/var/backups/substrate` are kept.
Delete them yourself once you are sure.

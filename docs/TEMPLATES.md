# Building template images

An **image** is a root filesystem on the node. A **template** is what a tenant
creates sandboxes from; it names an image. Tenants can never name a path on the
host, so only the operator adds images.

## From a container image

`templates-build` reads the flat filesystem that `docker export` writes. Do not
use `docker save`: that is an archive of layers, and it is refused.

```sh
id=$(docker create python:3.13-slim)   # on any machine with Docker
docker export "$id" | sudo templates-build --name python --from-oci-tar -
docker rm "$id"
```

Or without Docker, from a pinned Alpine root filesystem:

```sh
# amd64; GETTING-STARTED.md has the checksum for arm64
curl -fsSLO https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz
echo 'b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53  alpine-minirootfs-3.25.1-x86_64.tar.gz' | sha256sum --check
sudo templates-build --name alpine --from-oci-tar alpine-minirootfs-3.25.1-x86_64.tar.gz
```

A directory works too: `--dir ./rootfs`.

The image goes to `/var/lib/substrate/artifacts/templates/NAME-DIGEST`. The
digest is of the content, so building the same thing twice changes nothing, and
a new version never replaces one that sandboxes are using. `--dest` selects
another directory, which must be listed in `driver.template_roots`.

What it changes on the way:

- refuses any archive member that would land outside the image
- strips setuid and setgid bits, which do nothing in a sandbox
- makes every file belong to root, and drops device nodes and extended attributes
- writes `/etc/resolv.conf` if the image has none (`--dns`)

## Registering it

The tool prints both commands with the values filled in:

```sh
# the operator, with SUBSTRATE_ADMIN_KEY set, adds the image
subctl admin images create --name alpine --rootfs /var/lib/substrate/artifacts/templates/alpine-0123456789ab

# a tenant, with SUBSTRATE_KEY set, creates a template from it
subctl templates create --name alpine --image alpine
```

Treat an installed image as immutable. The gVisor tier prepares one copy per
image and would not notice an edit in place.

To replace an image, build and register the new one under another name, and create
templates from that. Then the old one can go:

```sh
subctl templates delete tpl_...      # the tenant; refused while a sandbox made from it exists
subctl admin images delete img_...   # the operator; refused while a template uses it
```

The second command removes the image from the register, not from the disk. A paused or
failed sandbox still counts as one that exists; only a destroyed one does not.

Images are not part of the backups.

### On the nodes of a fleet

Build and register an image on every node that should offer it, under the same name
and with that node's own admin key. The cell does not take image requests.

Once a node has joined, its API is HTTPS with a certificate from the cell's private
CA, for the address in `node.advertise_addr` and no other. Not even
`127.0.0.1` works on the machine itself. Copy the CA's certificate,
`/etc/substrate/node-ca.crt` on the cell, to where you run `subctl`:

```sh
export SUBSTRATE_CA_CERT=node-ca.crt
export SUBSTRATE_URL=https://10.0.0.12:8080   # node.advertise_addr
export SUBSTRATE_ADMIN_KEY=ak_...             # from this node's noded.env
subctl admin images create --name alpine --rootfs /var/lib/substrate/artifacts/templates/alpine-0123456789ab
```

For `curl` it is `--cacert node-ca.crt`. For a machine that belongs to a customer
neither works; [`CELL.md`](CELL.md#add-a-node) has the command for it. **Only the `.crt` file may leave the cell.**
Whoever has `node-ca.key` can pose as any node, and as the cell.

## `hv` tier

Not validated on real hardware yet; see [`INSTALL.md`](INSTALL.md#hv-tier).

A microVM boots a kernel and an ext4 disk that contains the guest agent:

```sh
rustup target add "$(uname -m)-unknown-linux-musl"
make bin guestd-static
sudo tools/kernel/fetch.sh /var/lib/substrate/artifacts/vmlinux
sudo tools/rootfs/build-hv.sh alpine alpine-minirootfs-3.25.1-x86_64.tar.gz
```

`build-hv.sh` runs `templates-build --ext4`, which installs `guestd` at
`/usr/local/sbin/guestd` and **replaces `/sbin/init`** with a small script. That
script mounts the kernel filesystems, raises the file limit, and starts `guestd`
again whenever it exits. The image needs `/bin/sh` and `/bin/mount`. The disk
holds the content plus 512 MiB of free space unless you pass `--size-mib`.

`tools/kernel/fetch.sh` downloads Firecracker's own CI kernel, pinned by SHA-256.
It is meant for testing. For production, build and patch your own with at least:

| option | why |
|---|---|
| `CONFIG_VIRTIO_VSOCKETS` | the connection to the guest agent |
| `CONFIG_IP_PNP` | the kernel sets the network address from its command line |
| `CONFIG_EXT4_FS`, `CONFIG_VIRTIO_BLK` | the root disk |
| `CONFIG_VIRTIO_NET` | networking |
| `CONFIG_DEVTMPFS`, `CONFIG_UNIX98_PTYS` | `/dev` and terminals |
| `CONFIG_VMGENID` | reseeds the random generator after a snapshot is restored |

Register the disk like any other image, with `rootfs_path` naming the `.ext4`
file. Add `kernel_path` to use a kernel other than `driver.kernel_image`; it must
also be inside `driver.template_roots`.

## Development

`make dev` needs no image: on the `process` tier sandboxes run the programs of
the host. `tools/rootfs/build-demo.sh` builds a tree with a few files for that
tier. It has no shell, so it is of no use to the others.

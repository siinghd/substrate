#!/usr/bin/env bash
# Install or upgrade Substrate on this machine. See docs/INSTALL.md.
#
#   sudo deploy/install.sh [--role node|cell|both] [--dry-run]
#   sudo deploy/install.sh --uninstall [--role node|cell|both] [--dry-run]
#
# Runs from an unpacked release archive, or from a checkout after `make bin`.
# Safe to run again: binaries and units are replaced; an existing config,
# secret or data file is never touched. Services are never started, stopped or
# restarted. Uninstalling keeps /etc/substrate and all data.
#
# DESTDIR=/some/dir installs into a staging tree and needs no root.
set -euo pipefail

role=node dry_run=0 uninstall=0
usage() { sed -n '2,14s/^# \{0,1\}//p' "$0"; }
die() { echo "install: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) [[ $# -ge 2 ]] || die "--role needs a value"; role=$2; shift ;;
    --role=*) role=${1#*=} ;;
    --dry-run) dry_run=1 ;;
    --uninstall) uninstall=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done
case "$role" in
  node) roles=(node) ;;
  cell) roles=(cell) ;;
  both) roles=(node cell) ;;
  *) die "--role must be node, cell or both" ;;
esac

src=$(cd "$(dirname "$0")/.." && pwd)
dest=${DESTDIR:-}
[[ -z "$dest" || "$dest" == /* ]] || die "DESTDIR must be an absolute path"
if [[ -z "$dest" && $dry_run -eq 0 && $EUID -ne 0 ]]; then
  die "run as root, or try --dry-run"
fi

bindir=$dest/usr/local/bin
libdir=$dest/usr/local/lib/substrate
unitdir=$dest/etc/systemd/system
etcdir=$dest/etc/substrate

has_role() { [[ " ${roles[*]} " == *" $1 "* ]]; }
# run performs one change, or only prints it. No secret is ever an argument.
run() {
  if [[ $dry_run -eq 1 ]]; then echo "would run: $*"; else "$@"; fi
}

# What each role installs, as "source|destination|mode".
artifacts=("bin/subctl|$bindir/subctl|0755")
units=()
if has_role node; then
  artifacts+=(
    "bin/noded|$bindir/noded|0755"
    "bin/templates-build|$bindir/templates-build|0755"
    "bin/substrate-shim|$libdir/substrate-shim|0755"
  )
  # Only the hv tier needs it, and it needs a Rust toolchain to build.
  [[ ! -e "$src/bin/guestd" ]] || artifacts+=("bin/guestd|$libdir/guestd|0755")
  units+=(substrate-noded.service)
fi
if has_role cell; then
  artifacts+=("bin/cell|$bindir/substrate-cell|0755")
  units+=(substrate-cell.service)
fi

if [[ $uninstall -eq 1 ]]; then
  # subctl serves both roles, so it goes only when neither is left.
  if [[ -z "$dest" ]] && command -v systemctl >/dev/null; then
    for unit in "${units[@]}"; do
      ! systemctl is-active --quiet "$unit" || die "$unit is running; stop it first"
    done
  fi
  for unit in "${units[@]}"; do
    [[ ! -e "$unitdir/$unit" ]] || run rm -f "$unitdir/$unit"
  done
  for a in "${artifacts[@]}"; do
    IFS='|' read -r from to _ <<<"$a"
    if [[ "$from" == bin/subctl ]] && compgen -G "$unitdir/substrate-*.service" >/dev/null; then
      continue
    fi
    [[ ! -e "$to" ]] || run rm -f "$to"
  done
  [[ -n "$dest" ]] || ! command -v systemctl >/dev/null || run systemctl daemon-reload
  echo "kept: $etcdir, /var/lib/substrate and /var/backups/substrate"
  exit 0
fi

# Verify everything before changing anything.
sums=$src/bin/SHA256SUMS
[[ -f "$sums" ]] || die "$sums is missing: use a release archive, or run 'make bin' first"
for a in "${artifacts[@]}"; do
  from=${a%%|*}
  [[ -f "$src/$from" ]] || die "$src/$from is missing"
  # Checked one by one: a file absent from the list must fail, not be skipped.
  line=$(awk -v f="${from#bin/}" '$2 == f || $2 == "*" f' "$sums")
  [[ -n "$line" ]] || die "$from has no entry in $sums"
  (cd "$src/bin" && sha256sum --check --status <<<"$line") || die "checksum mismatch: $from"
done
echo "checksums ok"

ensure_dir() { # mode path
  [[ -d "$2" ]] || run install -d -m "$1" "$2"
}
place() { # source destination mode
  if [[ -f "$2" ]] && cmp -s "$1" "$2"; then
    echo "unchanged: $2"
    return
  fi
  # Renamed into place, so a running program keeps the file it has open.
  run install -m "$3" "$1" "$2.new"
  run mv -f "$2.new" "$2"
}
keep_or_place() { # source destination mode
  if [[ -e "$2" ]]; then echo "kept: $2"; else run install -m "$3" "$1" "$2"; fi
}
random() { openssl rand -hex "$1"; }

# fill_secrets copies an env example and gives values to the variables named as
# NAME=PREFIX. Values go through a private file, never a command line.
fill_secrets() { # example destination NAME=PREFIX...
  local example=$1 target=$2 tmp spec
  shift 2
  if [[ -e "$target" ]]; then echo "kept: $target"; return; fi
  if [[ $dry_run -eq 1 ]]; then echo "would create: $target (0600) with generated secrets"; return; fi
  command -v openssl >/dev/null || die "openssl is needed to generate secrets"
  tmp=$(mktemp "$target.XXXXXX") # mktemp creates it 0600
  local line name
  while IFS= read -r line || [[ -n "$line" ]]; do
    for spec in "$@"; do
      name=${spec%%=*}
      if [[ "$line" == "$name=" ]]; then line="$name=${spec#*=}$(random 32)"; fi
    done
    printf '%s\n' "$line"
  done <"$example" >"$tmp"
  mv -n "$tmp" "$target"
  rm -f "$tmp" # only left if someone else created the target meanwhile
  echo "created: $target (0600)"
}

ensure_dir 0755 "$bindir"
ensure_dir 0755 "$unitdir"
ensure_dir 0750 "$etcdir"
if has_role node; then
  ensure_dir 0755 "$libdir"
  ensure_dir 0700 "$dest/var/lib/substrate"
  ensure_dir 0700 "$dest/var/backups/substrate"
fi

for a in "${artifacts[@]}"; do
  IFS='|' read -r from to mode <<<"$a"
  place "$src/$from" "$to" "$mode"
done
for unit in "${units[@]}"; do
  place "$src/deploy/systemd/$unit" "$unitdir/$unit" 0644
done

examples=$src/deploy/systemd
if has_role node; then
  keep_or_place "$examples/substrate-noded.yaml.example" "$etcdir/noded.yaml" 0640
  fill_secrets "$examples/substrate-noded.env.example" "$etcdir/noded.env" \
    SUBSTRATE_JWT_SECRET= SUBSTRATE_ADMIN_KEY=ak_ SUBSTRATE_API_KEY=sk_
fi
if has_role cell; then
  keep_or_place "$examples/substrate-cell.yaml.example" "$etcdir/cell.yaml" 0640
  fill_secrets "$examples/substrate-cell.env.example" "$etcdir/cell.env" \
    SUBSTRATE_JWT_SECRET= SUBSTRATE_NODE_SECRET= SUBSTRATE_ADMIN_KEY=ak_ SUBSTRATE_API_KEY=sk_
  if [[ $dry_run -eq 1 ]]; then
    [[ -e "$etcdir/node-ca.key" ]] || echo "would create: $etcdir/node-ca.key and node-ca.crt"
  elif [[ ! -e "$etcdir/node-ca.key" ]]; then
    "$bindir/substrate-cell" generate-ca "$etcdir"
  fi
fi
if [[ $dry_run -eq 1 ]]; then
  echo "dry run: nothing was changed"
  exit 0
fi
if [[ -z "$dest" ]] && command -v systemctl >/dev/null; then
  systemctl daemon-reload
fi

if has_role node; then
  # An upgrade can bring stricter rules, so an existing config is checked too.
  if ! (
    set -a
    # shellcheck disable=SC1091
    . "$etcdir/noded.env"
    set +a
    exec timeout 20 "$bindir/noded" --config "$etcdir/noded.yaml" --check-config
  ); then
    die "installed, but the node config is not valid; fix $etcdir/noded.yaml or noded.env before starting"
  fi
  cat <<MSG

Node installed. Nothing was started. Next:
  1. Edit /etc/substrate/noded.yaml: gateway.base_domain, node.mem_total_mib, driver.
  2. noded --config /etc/substrate/noded.yaml --check-config   (with noded.env loaded)
  3. systemctl enable --now substrate-noded
  4. docs/GETTING-STARTED.md, from step 3: first image, tenant and sandbox.
  5. docs/INSTALL.md: firewall, TLS proxy, wildcard DNS.
The generated keys are in /etc/substrate/noded.env. Back that file up safely.
If the service was already running, it still runs the old version. A restart
pauses every sandbox and wakes it again. Commands that are running are lost.
MSG
fi
if has_role cell; then
  cat <<MSG

Cell installed. Nothing was started. Next:
  1. Set SUBSTRATE_DB_URL in /etc/substrate/cell.env.
  2. Follow docs/CELL.md, then: systemctl enable --now substrate-cell
MSG
fi
